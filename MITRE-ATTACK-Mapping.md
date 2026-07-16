# MITRE ATT&CK Mapping

Techniques exhibited by BrowserSnatch, with the wiki pages that provide detection coverage for each.

| Tactic | Technique | Sub-technique | Description | Detection |
|--------|-----------|---------------|-------------|-----------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/003/) | T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | [Sigma 9.2](Sigma-Rules#92--non-browser-process-accessing-browser-credential-store), [Hunt 2](Hunting-Queries) |
| Credential Access | [T1539](https://attack.mitre.org/techniques/T1539/) | — | Steal Web Session Cookie (session-token theft / replay) | [Sigma 9.2](Sigma-Rules), [IOCs](Indicators-of-Compromise) |
| Credential Access | [T1552](https://attack.mitre.org/techniques/T1552/001/) | T1552.001 | Unsecured Credentials: Credentials in Files (browser SQLite stores) | [Sigma 9.2](Sigma-Rules) |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | — | Data from Local System (bookmarks, history aggregation) | [Behavioral](Behavioral-Detections) |
| Collection / Staging | [T1074](https://attack.mitre.org/techniques/T1074/001/) | T1074.001 | Local Data Staging: drop to `C:\Users\Public\NTUSER.dat` | [Sigma 9.4](Sigma-Rules#94--anomalous-ntuserdat-dropped-in-public-profile), [Hunt 4](Hunting-Queries) |
| Defense Evasion | [T1140](https://attack.mitre.org/techniques/T1140/) | — | Deobfuscate/Decode: DPAPI + AES-GCM + app-bound decryption | [Behavioral](Behavioral-Detections) |
| Defense Evasion | [T1036](https://attack.mitre.org/techniques/T1036/005/) | T1036.005 | Masquerading: self-copy as `chrome.exe` / `msedge.exe` / `brave.exe` | [Sigma 9.5](Sigma-Rules#95--browsersnatch-masquerading-as-a-browser-binary), [Hunt 5](Hunting-Queries) |
| Persistence | [T1053](https://attack.mitre.org/techniques/T1053/005/) | T1053.005 | Scheduled Task/Job: Scheduled Task (author `shaddy43`); `-service` routine | [Sigma 9.6](Sigma-Rules#96--scheduled-task-persistence-author-shaddy43), [Hunt 6](Hunting-Queries) |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | — | Exfiltration Over C2 Channel (operator-staged, if weaponized) | [IOCs — Network](Indicators-of-Compromise#network-iocs) |

---

## ATT&CK Navigator layer

You can paste the following minimal layer JSON into the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to visualize coverage.

```json
{
  "name": "BrowserSnatch",
  "versions": { "layer": "4.5", "navigator": "4.9.1" },
  "domain": "enterprise-attack",
  "description": "BrowserSnatch browser data extraction tool coverage",
  "techniques": [
    { "techniqueID": "T1555.003", "score": 100, "comment": "Browser credential theft" },
    { "techniqueID": "T1539",     "score": 100, "comment": "Session cookie theft" },
    { "techniqueID": "T1552.001", "score": 75,  "comment": "Credentials in files" },
    { "techniqueID": "T1005",     "score": 50,  "comment": "Local data collection" },
    { "techniqueID": "T1074.001", "score": 90,  "comment": "Public\\NTUSER.dat staging" },
    { "techniqueID": "T1140",     "score": 60,  "comment": "DPAPI/AES/app-bound decryption" },
    { "techniqueID": "T1036.005", "score": 90,  "comment": "Masquerade as browser binary" },
    { "techniqueID": "T1053.005", "score": 90,  "comment": "Scheduled task persistence (shaddy43)" },
    { "techniqueID": "T1041",     "score": 30,  "comment": "Operator-staged exfil" }
  ],
  "gradient": {
    "colors": ["#ffe766", "#ff6666"],
    "minValue": 0,
    "maxValue": 100
  }
}
```

Continue to → [Indicators of Compromise](Indicators-of-Compromise)
