"""Custom Sigma YAML rule loader, condition parser, and event matcher."""

from __future__ import annotations

import fnmatch
import logging
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from triagelens.schema import Alert, Event, KILL_CHAIN_ORDER, SeverityLevel

logger = logging.getLogger(__name__)

SUPPORTED_MODIFIERS = frozenset({"contains", "startswith", "endswith", "all"})
KNOWN_TACTICS = frozenset(KILL_CHAIN_ORDER)
TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
LEVEL_MAP: dict[str, SeverityLevel] = {
    "informational": "low",
    "info": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

LOGSOURCE_EID_MAP: dict[str, set[int]] = {
    "process_creation": {1},
    "network_connection": {3},
    "process_access": {10},
    "file_event": {11},
    "registry_set": {13},
    "registry_event": {12, 13, 14},
    "registry_add": {12},
    "registry_delete": {12},
}


class UnsupportedSigmaSyntaxError(ValueError):
    """Raised when a Sigma rule uses syntax outside the supported v1.0 subset."""


@dataclass(frozen=True)
class FieldMatcher:
    """Compiled matcher for a single `Field|mod1|mod2: value_or_list` predicate."""

    field_name: str
    match_op: str | None  # None (equals), "contains", "startswith", "endswith"
    require_all: bool
    patterns: tuple[Any, ...]


@dataclass(frozen=True)
class SigmaRule:
    """Parsed and validated Sigma rule ready for evaluation against Events."""

    rule_id: str
    title: str
    severity: SeverityLevel
    logsource: dict[str, str]
    technique_ids: list[str]
    tactic_ids: list[str]
    selections: dict[str, list[dict[str, FieldMatcher]]]
    condition_ast: tuple[Any, ...]
    source_path: Path | None = None
    raw_tags: list[str] = field(default_factory=list)


def match_value(field_val: Any, pattern: Any, mod: str | None) -> bool:
    """Case-insensitive value comparison supporting equals, contains, startswith, endswith."""
    if pattern is None:
        return field_val is None or str(field_val).strip() == ""
    if field_val is None:
        return False

    v = str(field_val).lower()
    p = str(pattern).lower()
    if mod == "contains":
        return p in v
    if mod == "startswith":
        return v.startswith(p)
    if mod == "endswith":
        return v.endswith(p)
    return v == p


def _parse_field_key(raw_key: str) -> tuple[str, str | None, bool]:
    """Parse `FieldName|mod1|mod2` into `(field_name, match_op, require_all)`."""
    parts = raw_key.split("|")
    field_name = parts[0].strip()
    if not field_name:
        raise UnsupportedSigmaSyntaxError(f"Empty field name in key '{raw_key}'")

    match_op: str | None = None
    require_all = False
    for raw_mod in parts[1:]:
        mod = raw_mod.strip().lower()
        if mod not in SUPPORTED_MODIFIERS:
            raise UnsupportedSigmaSyntaxError(
                f"Unsupported modifier '|{raw_mod}' on field '{field_name}'"
            )
        if mod == "all":
            require_all = True
        else:
            if match_op is not None and match_op != mod:
                raise UnsupportedSigmaSyntaxError(
                    f"Conflicting string modifiers on field '{raw_key}'"
                )
            match_op = mod
    return field_name, match_op, require_all


def _validate_pattern_value(value: Any, field_key: str) -> None:
    """Reject wildcard globs inside field values rather than mis-evaluating them."""
    if isinstance(value, str) and ("*" in value or "?" in value):
        raise UnsupportedSigmaSyntaxError(
            f"Unsupported wildcard pattern '{value}' in field '{field_key}'"
        )


def _compile_selection_dict(block: dict[str, Any]) -> dict[str, FieldMatcher]:
    """Compile a single YAML selection dictionary into FieldMatchers."""
    compiled: dict[str, FieldMatcher] = {}
    for raw_key, raw_val in block.items():
        if not isinstance(raw_key, str):
            raise UnsupportedSigmaSyntaxError(f"Non-string field key '{raw_key}'")
        field_name, match_op, require_all = _parse_field_key(raw_key)

        if isinstance(raw_val, list):
            for item in raw_val:
                if isinstance(item, (dict, list)):
                    raise UnsupportedSigmaSyntaxError(
                        f"Nested container inside list for field '{raw_key}'"
                    )
                _validate_pattern_value(item, raw_key)
            patterns = tuple(raw_val)
        elif isinstance(raw_val, dict):
            raise UnsupportedSigmaSyntaxError(
                f"Nested mapping value for field '{raw_key}'"
            )
        else:
            _validate_pattern_value(raw_val, raw_key)
            patterns = (raw_val,)

        if require_all and len(patterns) <= 1 and not isinstance(raw_val, list):
            raise UnsupportedSigmaSyntaxError(
                f"Modifier '|all' requires a list of patterns on '{raw_key}'"
            )

        compiled[raw_key] = FieldMatcher(
            field_name=field_name,
            match_op=match_op,
            require_all=require_all,
            patterns=patterns,
        )
    return compiled


def _compile_selection_block(name: str, raw_block: Any) -> list[dict[str, FieldMatcher]]:
    """Compile a detection selection block (dict or list of dicts)."""
    if isinstance(raw_block, dict):
        return [_compile_selection_dict(raw_block)]
    if isinstance(raw_block, list):
        if not raw_block or not all(isinstance(item, dict) for item in raw_block):
            raise UnsupportedSigmaSyntaxError(
                f"Selection '{name}' list must contain dictionaries only"
            )
        return [_compile_selection_dict(item) for item in raw_block]
    raise UnsupportedSigmaSyntaxError(
        f"Selection '{name}' has unsupported type {type(raw_block).__name__}"
    )


_COND_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*.-]+")


def _tokenize_condition(condition: str) -> list[str]:
    """Tokenize a Sigma condition expression, rejecting unsupported pipe/aggregation syntax."""
    if "|" in condition:
        raise UnsupportedSigmaSyntaxError(
            f"Unsupported aggregation/pipe in condition '{condition}'"
        )
    tokens = _COND_TOKEN_RE.findall(condition)
    consumed = "".join(tokens)
    no_space = re.sub(r"\s+", "", condition)
    if consumed != no_space:
        raise UnsupportedSigmaSyntaxError(
            f"Unsupported characters in condition '{condition}'"
        )
    return tokens


class _ConditionParser:
    """Recursive-descent parser for Sigma boolean conditions."""

    def __init__(self, tokens: list[str], selection_names: set[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.selection_names = selection_names

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> tuple[Any, ...]:
        if not self.tokens:
            raise UnsupportedSigmaSyntaxError("Empty condition expression")
        node = self._parse_or()
        if self.peek() is not None:
            raise UnsupportedSigmaSyntaxError(
                f"Unexpected trailing token '{self.peek()}' in condition"
            )
        return node

    def _parse_or(self) -> tuple[Any, ...]:
        left = self._parse_and()
        while (tok := self.peek()) is not None and tok.lower() == "or":
            self.consume()
            right = self._parse_and()
            left = ("or", left, right)
        return left

    def _parse_and(self) -> tuple[Any, ...]:
        left = self._parse_not()
        while (tok := self.peek()) is not None and tok.lower() == "and":
            self.consume()
            right = self._parse_not()
            left = ("and", left, right)
        return left

    def _parse_not(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok is not None and tok.lower() == "not":
            self.consume()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok is None:
            raise UnsupportedSigmaSyntaxError("Unexpected end of condition expression")
        if tok == "(":
            self.consume()
            expr = self._parse_or()
            if self.peek() != ")":
                raise UnsupportedSigmaSyntaxError("Unclosed '(' in condition expression")
            self.consume()
            return expr

        # Support `1 of <pattern>` and `all of <pattern>`
        if tok in {"1", "all"} and self.pos + 2 < len(self.tokens):
            if self.tokens[self.pos + 1].lower() == "of":
                quant = self.consume().lower()
                self.consume()  # "of"
                target_pat = self.consume()
                if target_pat.lower() == "them":
                    matched = sorted(self.selection_names)
                else:
                    matched = sorted(
                        name
                        for name in self.selection_names
                        if fnmatch.fnmatchcase(name, target_pat)
                    )
                if not matched:
                    raise UnsupportedSigmaSyntaxError(
                        f"Condition '{quant} of {target_pat}' matched no selections"
                    )
                return ("of", quant, tuple(matched))

        if tok.lower() in {"and", "or", ")"}:
            raise UnsupportedSigmaSyntaxError(
                f"Unexpected keyword/token '{tok}' in condition"
            )

        ident = self.consume()
        if ident not in self.selection_names:
            raise UnsupportedSigmaSyntaxError(
                f"Condition references unknown selection '{ident}'"
            )
        return ("ref", ident)


def _extract_attack_tags(tags: list[str]) -> tuple[list[str], list[str]]:
    """Extract sorted MITRE ATT&CK technique IDs and tactic slugs from Sigma tags."""
    techniques: list[str] = []
    tactics: list[str] = []
    for raw_tag in tags:
        tag = str(raw_tag).strip().lower()
        tech_match = TECHNIQUE_TAG_RE.match(tag)
        if tech_match:
            tech_id = tech_match.group(1).upper()
            if tech_id not in techniques:
                techniques.append(tech_id)
            continue
        if tag.startswith("attack."):
            candidate = tag.removeprefix("attack.").replace("_", "-")
            if candidate in KNOWN_TACTICS and candidate not in tactics:
                tactics.append(candidate)
    return techniques, tactics


def parse_sigma_rule(data: dict[str, Any], source_path: Path | None = None) -> SigmaRule:
    """Parse a Sigma YAML dict into a compiled SigmaRule or raise UnsupportedSigmaSyntaxError."""
    if not isinstance(data, dict):
        raise UnsupportedSigmaSyntaxError("Sigma rule YAML root must be a mapping")

    title = str(data.get("title") or "").strip()
    rule_id = str(data.get("id") or "").strip()
    if not title or not rule_id:
        raise UnsupportedSigmaSyntaxError("Sigma rule missing required 'title' or 'id'")

    raw_level = str(data.get("level") or "medium").strip().lower()
    severity = LEVEL_MAP.get(raw_level)
    if severity is None:
        raise UnsupportedSigmaSyntaxError(f"Unsupported rule level '{raw_level}'")

    raw_logsource = data.get("logsource") or {}
    if not isinstance(raw_logsource, dict):
        raise UnsupportedSigmaSyntaxError("Sigma 'logsource' must be a mapping")
    logsource = {str(k).lower(): str(v).lower() for k, v in raw_logsource.items() if v is not None}

    product = logsource.get("product")
    if product and product != "windows":
        raise UnsupportedSigmaSyntaxError(f"Unsupported logsource product '{product}'")

    category = logsource.get("category")
    service = logsource.get("service")
    if category and category not in LOGSOURCE_EID_MAP:
        raise UnsupportedSigmaSyntaxError(f"Unsupported logsource category '{category}'")
    if not category and service and service not in {"security", "sysmon"}:
        raise UnsupportedSigmaSyntaxError(f"Unsupported logsource service '{service}'")

    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise UnsupportedSigmaSyntaxError("Sigma rule missing 'detection' mapping")

    if "timeframe" in detection:
        raise UnsupportedSigmaSyntaxError("Unsupported 'timeframe' directive in detection")

    condition_raw = detection.get("condition")
    if isinstance(condition_raw, list):
        raise UnsupportedSigmaSyntaxError("Multiple/list conditions are not supported")
    if not isinstance(condition_raw, str) or not condition_raw.strip():
        raise UnsupportedSigmaSyntaxError("Sigma rule missing string 'detection.condition'")

    selections: dict[str, list[dict[str, FieldMatcher]]] = {}
    for key, block in detection.items():
        if key == "condition":
            continue
        selections[str(key)] = _compile_selection_block(str(key), block)

    tokens = _tokenize_condition(condition_raw.strip())
    condition_ast = _ConditionParser(tokens, set(selections.keys())).parse()

    raw_tags = [str(t) for t in (data.get("tags") or [])]
    technique_ids, tactic_ids = _extract_attack_tags(raw_tags)

    return SigmaRule(
        rule_id=rule_id,
        title=title,
        severity=severity,
        logsource=logsource,
        technique_ids=technique_ids,
        tactic_ids=tactic_ids,
        selections=selections,
        condition_ast=condition_ast,
        source_path=source_path,
        raw_tags=raw_tags,
    )


def load_sigma_rule_file(rule_path: Path) -> SigmaRule | None:
    """Load one Sigma YAML file; logs and returns None when unsupported or invalid."""
    try:
        docs = list(yaml.safe_load_all(rule_path.read_text(encoding="utf-8")))
    except Exception as exc:
        logger.warning("[SKIPPED RULE] %s: YAML parse error: %s", rule_path.name, exc)
        return None

    if not docs or docs[0] is None:
        logger.warning("[SKIPPED RULE] %s: empty YAML document", rule_path.name)
        return None
    if len(docs) > 1:
        logger.warning("[SKIPPED RULE] %s: multi-document YAML not supported", rule_path.name)
        return None

    try:
        return parse_sigma_rule(docs[0], source_path=rule_path)
    except UnsupportedSigmaSyntaxError as exc:
        title = docs[0].get("title", "unknown") if isinstance(docs[0], dict) else "unknown"
        logger.warning("[SKIPPED RULE] %s (%s): %s", rule_path.name, title, exc)
        return None


def load_sigma_rules(rules_dir: Path) -> list[SigmaRule]:
    """Load all supported Sigma YAML rules from `rules_dir`."""
    if not rules_dir.exists():
        logger.warning("Rules directory does not exist: %s", rules_dir)
        return []

    loaded: list[SigmaRule] = []
    for path in sorted(rules_dir.rglob("*.y*ml")):
        rule = load_sigma_rule_file(path)
        if rule is not None:
            loaded.append(rule)
    return loaded


def _resolve_event_field(event: Event, field_name: str) -> Any:
    """Resolve a Sigma field name against normalised Event attributes or raw_json."""
    normalized_map: dict[str, Any] = {
        "Image": event.image_path,
        "ParentImage": event.raw_json.get("ParentImage") or event.parent_process_name,
        "CommandLine": event.command_line,
        "ParentCommandLine": event.raw_json.get("ParentCommandLine"),
        "User": event.user,
        "Computer": event.host,
        "Hostname": event.host,
        "EventID": event.event_id,
        "Channel": event.channel,
        "ProcessGuid": event.process_guid,
        "ParentProcessGuid": event.parent_process_guid,
        "TargetFilename": event.file_path,
        "TargetObject": event.registry_path,
        "DestinationIp": event.destination_ip,
        "DestinationPort": event.destination_port,
        "SourceImage": event.raw_json.get("SourceImage") or event.image_path,
        "Provider_Name": event.raw_json.get("Provider_Name") or event.raw_json.get("SourceName"),
    }
    if field_name in normalized_map and normalized_map[field_name] is not None:
        return normalized_map[field_name]

    if field_name in event.raw_json:
        return event.raw_json[field_name]

    target_lower = field_name.lower()
    for raw_k, raw_v in event.raw_json.items():
        if str(raw_k).lower() == target_lower:
            return raw_v
    return None


def _match_field_predicate(
    event: Event,
    matcher: FieldMatcher,
) -> tuple[bool, Any]:
    """Evaluate a FieldMatcher against an Event, returning `(matched, resolved_value)`."""
    val = _resolve_event_field(event, matcher.field_name)
    results = [match_value(val, pat, matcher.match_op) for pat in matcher.patterns]
    if matcher.require_all:
        ok = bool(results) and all(results)
    else:
        ok = any(results)
    return ok, val


def _match_selection_block(
    event: Event,
    variants: list[dict[str, FieldMatcher]],
) -> tuple[bool, dict[str, Any]]:
    """Evaluate a selection block (list of dicts ORed; fields within dict ANDed)."""
    for dict_variant in variants:
        matched_fields: dict[str, Any] = {}
        all_ok = True
        for matcher in dict_variant.values():
            ok, resolved_val = _match_field_predicate(event, matcher)
            if not ok:
                all_ok = False
                break
            matched_fields[matcher.field_name] = resolved_val
        if all_ok:
            return True, matched_fields
    return False, {}


def _eval_condition(
    node: tuple[Any, ...],
    eval_cache: dict[str, tuple[bool, dict[str, Any]]],
    rule: SigmaRule,
    event: Event,
) -> bool:
    """Evaluate a parsed Sigma condition AST against an Event."""
    kind = node[0]
    if kind == "ref":
        name = node[1]
        if name not in eval_cache:
            eval_cache[name] = _match_selection_block(event, rule.selections[name])
        return eval_cache[name][0]
    if kind == "of":
        quant, names = node[1], node[2]
        outcomes = [
            _eval_condition(("ref", n), eval_cache, rule, event) for n in names
        ]
        return all(outcomes) if quant == "all" else any(outcomes)
    if kind == "not":
        return not _eval_condition(node[1], eval_cache, rule, event)
    if kind == "and":
        return _eval_condition(node[1], eval_cache, rule, event) and _eval_condition(
            node[2], eval_cache, rule, event
        )
    if kind == "or":
        return _eval_condition(node[1], eval_cache, rule, event) or _eval_condition(
            node[2], eval_cache, rule, event
        )
    raise UnsupportedSigmaSyntaxError(f"Unknown AST node kind '{kind}'")


def _matches_logsource(rule: SigmaRule, event: Event) -> bool:
    """Check whether an Event matches the Sigma rule's logsource category/service."""
    category = rule.logsource.get("category")
    if category:
        expected_eids = LOGSOURCE_EID_MAP.get(category)
        if expected_eids is not None and event.event_id not in expected_eids:
            return False

    service = rule.logsource.get("service")
    if service == "security":
        if event.channel.lower() != "security":
            return False
    elif service == "sysmon":
        if "sysmon" not in event.channel.lower():
            return False

    return True


def match_rule_on_event(rule: SigmaRule, event: Event) -> dict[str, Any] | None:
    """Return matched fields dict if `rule` matches `event`, otherwise None."""
    if not _matches_logsource(rule, event):
        return None

    eval_cache: dict[str, tuple[bool, dict[str, Any]]] = {}
    if not _eval_condition(rule.condition_ast, eval_cache, rule, event):
        return None

    matched_fields: dict[str, Any] = {}
    for name, (ok, fields_dict) in eval_cache.items():
        if ok and not name.startswith("filter"):
            matched_fields.update(fields_dict)
    return matched_fields


def evaluate_rules(rules: list[SigmaRule], events: list[Event]) -> list[Alert]:
    """Run all compiled Sigma rules over a list of Events and produce Alerts."""
    from triagelens.summarise import detect_prompt_injections_in_event

    by_eid: dict[int, list[SigmaRule]] = {}
    generic_rules: list[SigmaRule] = []
    for rule in rules:
        cat = rule.logsource.get("category")
        eids = LOGSOURCE_EID_MAP.get(cat) if cat else None
        if eids:
            for eid in eids:
                by_eid.setdefault(eid, []).append(rule)
        else:
            generic_rules.append(rule)

    alerts: list[Alert] = []
    for event in events:
        candidates = by_eid.get(event.event_id, []) + generic_rules
        event_injections = None
        for rule in candidates:
            matched_fields = match_rule_on_event(rule, event)
            if matched_fields is None:
                continue
            if event_injections is None:
                event_injections = detect_prompt_injections_in_event(event)
            event_db_id = event.id if event.id is not None else 0
            alert_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"{event.dataset_id}:{rule.rule_id}:{event_db_id}:{event.timestamp.isoformat()}",
                )
            )
            alerts.append(
                Alert(
                    alert_id=alert_id,
                    dataset_id=event.dataset_id,
                    rule_id=rule.rule_id,
                    rule_title=rule.title,
                    severity=rule.severity,
                    matched_event_ids=[event_db_id] if event_db_id else [],
                    matched_fields=matched_fields,
                    technique_ids=list(rule.technique_ids),
                    tactic_ids=list(rule.tactic_ids),
                    host=event.host,
                    timestamp=event.timestamp,
                    confidence=0.85 if rule.severity in {"high", "critical"} else 0.70,
                    injection_findings=list(event_injections),
                )
            )
    return alerts


def run_detection(
    db_path: Path,
    rules_dir: Path,
    *,
    dataset_id: str | None = None,
    replace_existing: bool = True,
) -> tuple[list[SigmaRule], list[Alert]]:
    """Load Sigma rules, evaluate against SQLite events, and persist Alerts."""
    from triagelens.ingest import fetch_events, persist_alerts

    rules = load_sigma_rules(rules_dir)
    events = fetch_events(db_path, dataset_id=dataset_id)
    alerts = evaluate_rules(rules, events)
    persist_alerts(
        db_path,
        alerts,
        dataset_id=dataset_id,
        replace_existing=replace_existing,
    )
    return rules, alerts
