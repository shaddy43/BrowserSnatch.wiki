# Detection Coverage Matrix

Maps each observable behavior to the detections that cover it, the telemetry required, the ATT&CK technique, and a confidence rating.

| Behavior | ATT&CK | Detection(s) | Telemetry required | Confidence |
|----------|--------|--------------|--------------------|------------|
| Tool executed by name | T1555.003 | [Sigma 9.1](Sigma-Rules#91--browsersnatch-execution), [Hunt 1](Hunting-Queries#hunt-1--execution-by-name-or-flags-kql) | Process creation (Sysmon 1 / 4688 / EDR) | High |
| Tool executed by flag | T1555.003 | [Sigma 9.1](Sigma-Rules#91--browsersnatch-execution), [Hunt 1](Hunting-Queries) | Process creation w/ command line | Med–High* |
| Non-browser reads credential store | T1555.003 / T1552.001 | [Sigma 9.2](Sigma-Rules#92--non-browser-process-accessing-browser-credential-store), [Hunt 2](Hunting-Queries#hunt-2--non-browser-access-to-credential-stores-kql) | File access (Sysmon 11/23, 4663, EDR file events) | Med–High |
| Session cookie theft | T1539 | [Sigma 9.2](Sigma-Rules), [IOCs](Indicators-of-Compromise) | File access to `Cookies` store | Med |
| Stealer DB / copied store in odd path | T1074.001 | [Sigma 9.3](Sigma-Rules#93--stealer-db--copied-store-in-non-standard-path), [Hunt 3](Hunting-Queries#hunt-3--stealer-db--copied-store-creation-splunk) | File create (Sysmon 11) | Med |
| `C:\Users\Public\NTUSER.dat` drop | T1074.001 | [Sigma 9.4](Sigma-Rules#94--anomalous-ntuserdat-dropped-in-public-profile), [Hunt 4](Hunting-Queries#hunt-4--ntuserdat-dropped-in-public-profile-kql) | File create (Sysmon 11) | **Very High** |
| Masquerade as browser binary | T1036.005 | [Sigma 9.5](Sigma-Rules#95--browsersnatch-masquerading-as-a-browser-binary), [Hunt 5](Hunting-Queries#hunt-5--browser-binary-from-non-standard-path--unsigned-kql) | Process creation w/ signature fields | **Very High** |
| Scheduled-task persistence (`shaddy43`) | T1053.005 | [Sigma 9.6](Sigma-Rules#96--scheduled-task-persistence-author-shaddy43), [Hunt 6](Hunting-Queries#hunt-6--scheduled-task-persistence-shaddy43-splunk) | Security 4698/4699, TaskScheduler 106/141 | **Very High** |
| Binary on disk / in memory | T1555.003 | [YARA](YARA-Rule) | File or memory scanning | High |
| DPAPI / AES-GCM decryption | T1140 | [Behavioral](Behavioral-Detections#api--technique-indicators) | API telemetry / EDR | Low–Med |
| Exfiltration of stealer DB | T1041 | [IOCs — Network](Indicators-of-Compromise#network-iocs) | Network (Sysmon 3, proxy, NetFlow) | Low (variant-dependent) |

\* Confidence depends on tuning, see the [flag tuning note](Behavioral-Detections#tuning-note).

---

## Telemetry prerequisites

To get full coverage, ensure the following are enabled:

- **Process creation with command line** — Sysmon Event ID 1, or Windows Security 4688 with command-line auditing enabled (`Include command line in process creation events` GPO), or EDR process telemetry.
- **File create / file access** — Sysmon Event ID 11 (create) and 23/26 (delete); Windows 4663 requires SACLs on the target files.
- **Process image signature fields** — Sysmon config with `<HashAlgorithms>` and signature capture, or EDR that records signer/signature status (paired with [9.5](Sigma-Rules#95--browsersnatch-masquerading-as-a-browser-binary), high confidence).
- **Scheduled task auditing** — Windows Security 4698/4699 (enable "Audit Other Object Access Events"), plus the TaskScheduler Operational log (106/141).
- **Network connection** — Sysmon Event ID 3 and/or proxy/DNS logs for the exfil hunts.

---

## Deployment priority

If you can only deploy a few detections first, start with the **Very High** confidence items, they have near-zero false positives:

1. [Sigma 9.4 — Public NTUSER.dat](Sigma-Rules#94--anomalous-ntuserdat-dropped-in-public-profile)
2. [Sigma 9.6 — Scheduled task author `shaddy43`](Sigma-Rules#96--scheduled-task-persistence-author-shaddy43)
3. [Sigma 9.5 — Browser masquerade](Sigma-Rules#95--browsersnatch-masquerading-as-a-browser-binary)
4. [YARA rule](YARA-Rule) + [Sigma 9.1 execution](Sigma-Rules#91--browsersnatch-execution)

Continue to → [Validation & Lab Testing](Validation-and-Lab-Testing)
