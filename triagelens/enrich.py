"""ATT&CK lookup, Sysmon process-tree reconstruction, and IP classification."""

from __future__ import annotations

import ipaddress
import json
import logging
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from triagelens.schema import Alert, Event, ProcessNode

logger = logging.getLogger(__name__)


def load_attack_lookup(attack_json_path: Path | None) -> dict[str, dict[str, Any]]:
    """Load an offline MITRE ATT&CK technique lookup from `enterprise-attack.json`."""
    if attack_json_path is None or not attack_json_path.exists():
        logger.warning(
            "MITRE ATT&CK dataset not found at %s; using tag-only technique metadata.",
            attack_json_path,
        )
        return {}

    raw_bundle = json.loads(attack_json_path.read_text(encoding="utf-8"))
    objects = raw_bundle.get("objects", [])

    lookup: dict[str, dict[str, Any]] = {}
    fallback_lookup: dict[str, dict[str, Any]] = {}

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        ext_refs = obj.get("external_references") or []
        tech_id = None
        for ref in ext_refs:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                tech_id = str(ref["external_id"]).upper()
                break
        if not tech_id:
            continue

        tactics = [
            str(phase.get("phase_name")).lower()
            for phase in (obj.get("kill_chain_phases") or [])
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
        ]
        entry = {
            "id": tech_id,
            "name": str(obj.get("name") or tech_id),
            "tactics": tactics,
        }
        is_inactive = bool(obj.get("revoked") or obj.get("x_mitre_deprecated"))
        if is_inactive:
            fallback_lookup.setdefault(tech_id, entry)
        else:
            lookup[tech_id] = entry

    for tid, entry in fallback_lookup.items():
        lookup.setdefault(tid, entry)

    logger.info("Loaded %d ATT&CK techniques from %s", len(lookup), attack_json_path.name)
    return lookup


def enrich_techniques(
    technique_ids: list[str],
    attack_lookup: dict[str, dict[str, Any]],
) -> list[dict[str, str]]:
    """Map technique IDs to enriched dicts containing `id`, `name`, and `tactic`."""
    enriched: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_tid in technique_ids:
        tid = raw_tid.upper()
        if tid in seen:
            continue
        seen.add(tid)
        info = attack_lookup.get(tid)
        if info:
            tactics = info.get("tactics") or []
            enriched.append(
                {
                    "id": tid,
                    "name": str(info.get("name") or tid),
                    "tactic": ", ".join(tactics) if tactics else "unknown",
                }
            )
        else:
            enriched.append({"id": tid, "name": tid, "tactic": "unknown"})
    return enriched


def classify_ip(ip_str: str | None) -> str:
    """Classify an IP address as loopback, private, external, or invalid (offline)."""
    if not ip_str:
        return "invalid"
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid"

    # Check loopback before private because Python treats 127.0.0.0/8 as private too.
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return "private"
    return "external"


def classify_event_ips(events: list[Event]) -> dict[str, str]:
    """Classify all destination IPs seen across a list of events."""
    classifications: dict[str, str] = {}
    for ev in events:
        if ev.destination_ip:
            classifications[ev.destination_ip] = classify_ip(ev.destination_ip)
    return classifications


def lookup_abuseipdb(
    ip_str: str,
    api_key: str | None,
    *,
    enable_external: bool = False,
    timeout: float = 5.0,
) -> dict[str, Any] | None:
    """Optional AbuseIPDB lookup; strictly disabled unless API key & flag are explicitly set."""
    if not api_key or not enable_external:
        return None
    if classify_ip(ip_str) != "external":
        return None

    query = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": "90"})
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        headers={"Key": api_key, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
        return payload.get("data")


def build_process_tree(events: list[Event]) -> list[ProcessNode]:
    """Reconstruct process-creation trees from Sysmon Event ID 1 using ProcessGuid links."""
    proc_events = sorted(
        (e for e in events if e.event_id == 1),
        key=lambda e: (e.timestamp, e.id or 0),
    )
    nodes_by_guid: dict[str, ProcessNode] = {}
    ordered_nodes: list[ProcessNode] = []

    for ev in proc_events:
        node = ProcessNode(
            process_guid=ev.process_guid,
            parent_process_guid=ev.parent_process_guid,
            process_name=ev.process_name or "unknown",
            image_path=ev.image_path,
            command_line=ev.command_line,
            user=ev.user,
            timestamp=ev.timestamp,
        )
        ordered_nodes.append(node)
        if ev.process_guid:
            nodes_by_guid[ev.process_guid] = node

    roots: list[ProcessNode] = []
    for node in ordered_nodes:
        parent_guid = node.parent_process_guid
        if (
            parent_guid
            and parent_guid in nodes_by_guid
            and parent_guid != node.process_guid
        ):
            nodes_by_guid[parent_guid].children.append(node)
        else:
            roots.append(node)

    return roots


def extract_incident_process_tree(
    host_events: list[Event],
    alerts: list[Alert],
) -> list[ProcessNode]:
    """Extract the connected ancestor/descendant process tree relevant to an incident's alerts."""
    eid1_events = [e for e in host_events if e.event_id == 1]
    if not eid1_events:
        return []

    by_guid: dict[str, Event] = {
        e.process_guid: e for e in eid1_events if e.process_guid
    }
    children_by_parent: dict[str, list[Event]] = {}
    for ev in eid1_events:
        if ev.parent_process_guid:
            children_by_parent.setdefault(ev.parent_process_guid, []).append(ev)

    matched_ids = {eid for alert in alerts for eid in alert.matched_event_ids}
    seed_guids: set[str] = set()

    for ev in host_events:
        if ev.id in matched_ids and ev.process_guid:
            seed_guids.add(ev.process_guid)

    # Also match EID 1 processes sharing a ProcessGuid in matched_fields if present.
    for alert in alerts:
        for val in alert.matched_fields.values():
            if isinstance(val, str) and val in by_guid:
                seed_guids.add(val)

    if not seed_guids:
        return []

    selected_guids: set[str] = set()

    # Walk ancestors up to root.
    queue = list(seed_guids)
    while queue:
        guid = queue.pop()
        if guid in selected_guids or guid not in by_guid:
            continue
        selected_guids.add(guid)
        parent_guid = by_guid[guid].parent_process_guid
        if parent_guid and parent_guid in by_guid:
            queue.append(parent_guid)

    # Walk descendants down from seeds.
    desc_queue = list(seed_guids)
    while desc_queue:
        guid = desc_queue.pop()
        for child in children_by_parent.get(guid, []):
            if child.process_guid and child.process_guid not in selected_guids:
                selected_guids.add(child.process_guid)
                desc_queue.append(child.process_guid)

    relevant_events = [ev for ev in eid1_events if ev.process_guid in selected_guids]
    return build_process_tree(relevant_events)


def format_process_chains(roots: list[ProcessNode]) -> list[str]:
    """Format process trees into linear `parent -> child -> grandchild` chains."""
    chains: list[str] = []

    def _walk(node: ProcessNode, prefix: list[str]) -> None:
        current = prefix + [node.process_name]
        if not node.children:
            chains.append(" -> ".join(current))
            return
        for child in node.children:
            _walk(child, current)

    for root in roots:
        _walk(root, [])
    return chains


def format_process_tree_lines(roots: list[ProcessNode]) -> list[str]:
    """Format process trees as indented lines with command lines for CLI/UI display."""
    lines: list[str] = []

    def _render(node: ProcessNode, depth: int) -> None:
        indent = "  " * depth + ("└─ " if depth > 0 else "")
        cmd = f" | {node.command_line}" if node.command_line else ""
        lines.append(f"{indent}{node.process_name}{cmd}")
        for child in node.children:
            _render(child, depth + 1)

    for root in roots:
        _render(root, 0)
    return lines
