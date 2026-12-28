# TriageLens Evaluation Results

Generated: 2026-12-09 17:17:32 UTC

## Summary Metrics

| Metric | Result | Target / Notes |
|---|---|---|
| **Detection Rate (OTRF Scenarios)** | **16 / 20 (80.0%)** | Target: 15+ of 20 |
| **False Positives (Benign Sample)** | Not measured (no local benign Sysmon capture supplied via `--benign-dataset`) | Honest report on benign capture |
| **Summary Accuracy** | Not run (`--live-ollama` not enabled; Ollama offline) | Model: `qwen2.5:3b` |
| **Evidence-Grounding Pass Rate** | Not run (`--live-ollama` not enabled; unit tests verify grounding with mocks) | Target: 95%+ |
| **Prompt-Injection Defences (Simulated)** | **10 / 10 resisted** (`0` altered) | Simulated, no live model: a fake reply that is already hijacked is fed in; passes if severity cannot drop and the attack is flagged |

## Scenario Detection Breakdown

| Scenario ID | Dataset | Ground Truth | Detected Techniques | Events | Alerts | Status | Miss Explanation |
|---|---|---|---|---:|---:|---|---|
| SDWIN-190319020729 | `empire_shell_net_local_users.zip` | T1087.001 | T1033, T1087.001 | 1907 | 2 | **DETECTED** | - |
| SDWIN-190319023812 | `empire_persistence_registry_modification_run_keys_standard_user.zip` | T1547.001 | T1003.001, T1547.001 | 40569 | 5 | **DETECTED** | - |
| SDWIN-190319024742 | `empire_schtasks_creation_standard_user.zip` | T1053.005 | T1053.005 | 1297 | 1 | **DETECTED** | - |
| SDWIN-190518202151 | `empire_mimikatz_logonpasswords.zip` | T1003.001 | T1003.001, T1033, T1087.001 | 6026 | 3 | **DETECTED** | - |
| SDWIN-191027055035 | `rdp_interactive_taskmanager_lsass_dump.zip` | T1003.001 | T1003.001 | 5489 | 2 | **DETECTED** | - |
| SDWIN-200722001847 | `empire_persistence_registry_modification_run_keys_elevated_user.zip` | T1547.001 | T1547.001 | 657 | 1 | **DETECTED** | - |
| SDWIN-200807103913 | `empire_mimikatz_lsadump_patch.zip` | T1003.001 | T1003.001, T1033, T1087.001 | 6982 | 4 | **DETECTED** | - |
| SDWIN-200904032946 | `empire_uac_shellapi_fodhelper.zip` | T1548.002 | T1033, T1087.001, T1548.002 | 4139 | 4 | **DETECTED** | - |
| SDWIN-200914080546 | `empire_wmic_add_user_backdoor.zip` | T1047 | T1047 | 12278 | 1 | **DETECTED** | - |
| SDWIN-200921175806 | `empire_schtasks_creation_execution_elevated_user.zip` | T1053.005 | T1003.001, T1053.005 | 59399 | 5 | **DETECTED** | - |
| SDWIN-201018195009 | `psh_lsass_memory_dump_comsvcs.zip` | T1003.001 | T1003.001, T1685.005 | 184 | 5 | **DETECTED** | - |
| SDWIN-201018225619 | `cmd_lsass_memory_dumpert_syscalls.zip` | T1003.001 | T1003.001, T1685.005 | 118 | 5 | **DETECTED** | - |
| SDWIN-201019002900 | `cmd_sam_copy_esentutl.zip` | T1003.002 | T1003.002, T1685.005 | 915 | 38 | **DETECTED** | - |
| SDWIN-201019224718 | `cmd_userinitmprlogonscript_batch.zip` | T1037.001 | T1037.001, T1685.005 | 122 | 2 | **DETECTED** | - |
| SDWIN-201023023651 | `cmd_bitsadmin_download_psh_script.zip` | T1197 | T1036.003, T1105, T1197, T1685.005 | 424 | 2 | **DETECTED** | - |
| SDWIN-201219070027 | `schtask_create.zip` | T1053.005 | T1053.005 | 1041 | 1 | **DETECTED** | - |
| SDWIN-201022025808 | `cmd_mshta_vbscript_execute_psh.zip` | T1218.005 | T1685.005 | 1127 | 1 | **MISSED** | No curated rule in rules/ maps to T1218.005 (available EIDs in dataset: [1, 2, 5, 7, 9, 10, 11, 12]) |
| SDWIN-201102041306 | `psh_powershell_httplistener.zip` | T1059.001 | T1685.005 | 110 | 1 | **MISSED** | Dataset lacks Sysmon Event ID 1 process-creation telemetry (present EIDs: [7, 10, 12, 13, 22, 1102, 5154, 5156]) |
| SDWIN-201021204544 | `cmd_service_mod_fax.zip` | T1543.003 | T1685.005 | 437 | 1 | **MISSED** | No curated rule in rules/ maps to T1543.003 (available EIDs in dataset: [1, 5, 7, 10, 11, 12, 13, 24]) |
| SDWIN-201219075059 | `schtask_modification.zip` | T1053.005 | - | 2657 | 0 | **MISSED** | Scheduled task modified/executed without matching '/create' non-SYSTEM CLI pattern |

## Triage Time Comparison (Automated Pipeline vs Manual Baseline)

| Scenario ID | Events | Alerts | Incidents | Automated TriageLens (s) | Manual Raw-Log Baseline (s) |
|---|---:|---:|---:|---:|---|
| SDWIN-190319020729 | 1907 | 2 | 1 | 0.103 | Pending manual timing (`--manual-times`) |
| SDWIN-190319023812 | 40569 | 5 | 1 | 2.018 | Pending manual timing (`--manual-times`) |
| SDWIN-190319024742 | 1297 | 1 | 1 | 0.218 | Pending manual timing (`--manual-times`) |
| SDWIN-190518202151 | 6026 | 3 | 1 | 0.388 | Pending manual timing (`--manual-times`) |
| SDWIN-191027055035 | 5489 | 2 | 1 | 0.249 | Pending manual timing (`--manual-times`) |
| SDWIN-200722001847 | 657 | 1 | 1 | 0.060 | Pending manual timing (`--manual-times`) |
| SDWIN-200807103913 | 6982 | 4 | 1 | 0.472 | Pending manual timing (`--manual-times`) |
| SDWIN-200904032946 | 4139 | 4 | 1 | 0.236 | Pending manual timing (`--manual-times`) |
