<div align="center">

# 🛡️ Windows Security Event Log Triage Tool

### Turn raw Windows security logs into a clear, SOC-style investigation report, entirely in your browser.

![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black)
![Privacy](https://img.shields.io/badge/Privacy-100%25%20local-2ea44f)
![Dependencies](https://img.shields.io/badge/Dependencies-none-blue)
![Backend](https://img.shields.io/badge/Backend-none-lightgrey)
![Purpose](https://img.shields.io/badge/Purpose-educational-8957e5)
![Version](https://img.shields.io/badge/Version-1.0-orange)

**🔒 Your logs never leave your browser. No uploads, no tracking, no servers.**

[▶ Live demo](https://YOUR-USERNAME.github.io/windows-event-log-triage-tool/) · [Quick start](#-quick-start) · [Detection rules](#-detection-and-correlation-rules) · [Limitations](#-limitations)

</div>

> ⚠️ **A detection is a reason to investigate, not proof that an attacker is present.** This tool never claims a single event proves compromise.

---

## 📸 See it in action

*All screenshots use fictional demo data.*

<table>
  <tr>
    <td align="center"><b>Home page</b><br><img src="Screenshots/home.png" width="420" alt="Home page"></td>
    <td align="center"><b>Normal activity: no alerts</b><br><img src="Screenshots/normal1.png" width="420" alt="Normal sample dashboard"></td>
  </tr>
  <tr>
    <td align="center"><b>Normal activity: event table</b><br><img src="Screenshots/normal2.png" width="420" alt="Normal sample events"></td>
    <td align="center"><b>Password guessing then success</b><br><img src="Screenshots/passguess.png" width="420" alt="Password guessing alert"></td>
  </tr>
  <tr>
    <td align="center"><b>Privilege escalation (1 of 2)</b><br><img src="Screenshots/prev1.png" width="420" alt="Privilege escalation sample part 1"></td>
    <td align="center"><b>Privilege escalation (2 of 2)</b><br><img src="Screenshots/prev2.png" width="420" alt="Privilege escalation sample part 2"></td>
  </tr>
  <tr>
    <td align="center" colspan="2"><b>Mixed SOC scenario</b><br><img src="Screenshots/mixed.png" width="560" alt="Mixed SOC sample"></td>
  </tr>
</table>

---

## 🎯 What it does

Windows quietly records logins, failed passwords, new accounts and more in its **Security Event Log**. A real machine produces thousands of entries, and most are routine. Analysts need to decide quickly what deserves attention first. That first look is called **triage**.

This tool teaches that skill. Upload a CSV export and it will:

| Step | What happens |
|:---:|---|
| 1️⃣ | **Reads** the CSV safely, locally in your browser |
| 2️⃣ | **Recognises** important Windows Event IDs and explains them in plain English |
| 3️⃣ | **Correlates** related events (for example, failed logins followed by a success) |
| 4️⃣ | **Raises alerts** with severity, the reasoning, harmless explanations and next steps |
| 5️⃣ | **Scores** each finding with visible, explainable points (never fake probabilities) |
| 6️⃣ | **Shows** a dashboard, timeline, filters and search |

```mermaid
flowchart LR
    A[Windows Event Viewer / PowerShell] --> B[CSV export]
    B --> C[Upload in browser]
    C --> D[Parse and recognise Event IDs]
    D --> E[Correlate related events]
    E --> F[Triage report: alerts, score, timeline]
```

---

## 🚀 Quick start

1. Download or clone this repository.
2. Double-click **`index.html`** (Edge, Chrome or Firefox). Nothing to install.
3. Click a **Demo Data** button, or upload your own CSV.

### 🎬 Demo order

| # | Button | You should see |
|:---:|---|---|
| 1 | **Load Normal Sample** | No alerts, only ordinary activity |
| 2 | **Load Password Guessing Sample** | Repeated Failed Logons, then Possible Password Guessing Followed By Success |
| 3 | **Load Privilege Escalation Sample** | New Account Granted Privileges |
| 4 | **Load Mixed SOC Sample** | Four correlated alerts, including Security Audit Log Cleared |

> *The individual events matter, but the real value comes from understanding how they relate to one another.*

---

## 🔎 Detection and correlation rules

| Alert | Trigger | Severity | Score points |
|---|---|:---:|---|
| **Repeated Failed Logons** | 5 or more Event 4625 for one account (default, adjustable), within 10 minutes when timestamps are reliable | 🟡 Medium | +10 |
| **Possible Password Guessing Followed By Success** | Repeated 4625, then a 4624 for the same account **within the success window** (default 10 min after the last failure). A success before the failures, or long after them, is not linked | 🔴 High if the source IP matches, 🟡 Medium otherwise | +10, +20 |
| **New Account Granted Privileges** | 4720, then 4728 or 4732 for the **same account** within the privilege window (default 60 min). Accounts are matched by SID when both events have one, otherwise by normalised name (case, `DOMAIN\` and `@domain` ignored). Events with no readable member identity are never linked | 🔴 High if the group looks privileged, 🟡 Medium otherwise | +15, +25 |
| **Security Audit Log Cleared** | Any Event 1102 | 🔴 High | +30 |
| **Encoded or Obfuscated PowerShell Content** | A 4104 script block containing `-enc`, `FromBase64String` or a long base64 string | 🟡 Medium | +15 |
| **Administrative / Privilege Activity** | Account, group, service or log-clearing events summarised together (different users are not assumed to be related) | summary | none |

Privileged group names that raise priority: Administrators, Domain Admins, Enterprise Admins, Schema Admins, Backup Operators, Account Operators, Server Operators, Remote Desktop Users.

> The score is an **educational prioritisation aid built from visible points**. It is not a probability of compromise.

<details>
<summary><b>📘 Supported Event IDs (click to expand)</b></summary>

| Event ID | Meaning | Default severity |
|:---:|---|:---:|
| **4624** | Successful logon | ⚪ Informational |
| **4625** | Failed logon | 🟢 Low |
| **4688** | Process created (context only) | ⚪ Informational |
| **4720** | User account created | 🟡 Medium |
| **4726** | User account deleted | 🟢 Low |
| **4728** | Member added to global security group | 🟡 Medium |
| **4732** | Member added to local security group | 🟡 Medium |
| **1102** | Security audit log cleared | 🔴 High |
| **4104** | PowerShell script block logging | ⚪ Informational |
| **7045** | Service installed | 🟢 Low |

Other Event IDs are counted but marked "not covered by this tool".
</details>

<details>
<summary><b>🧠 How to think like a SOC analyst (click to expand)</b></summary>

1. Identify the event.
2. Understand what happened.
3. Identify the affected user or system.
4. Determine whether the activity is expected.
5. Look for related events.
6. Correlate authentication and privilege activity.
7. Gather additional evidence.
8. Decide whether escalation is required.

**One security event rarely tells the entire story. Analysts build context by correlating multiple events.**
</details>

---

## 📥 Exporting your own logs

Only analyse logs from systems you own or are authorised to investigate.

<details>
<summary><b>Option A: Event Viewer (limited detail)</b></summary>

1. Open **Event Viewer**, then **Windows Logs**, then **Security**.
2. Choose **Save All Events As…** and pick CSV.

This export has no Message text, so the tool can count and classify events but cannot link them to accounts or IPs.
</details>

<details open>
<summary><b>Option B: PowerShell (recommended, full detail)</b></summary>

Run PowerShell **as Administrator**:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4688,4720,4726,4728,4732,1102} -MaxEvents 5000 | Select TimeCreated,Id,LevelDisplayName,ProviderName,Message | Export-Csv events.csv -NoTypeInformation
```

Then upload `events.csv`. Do not publish real exports.
</details>

---

## 🧪 Sample datasets

All fictional: made-up users, computers and private IP addresses.

| Button | File in `samples/` | Expected result |
|---|---|---|
| Load Normal Sample | `normal-windows-events.csv` | No alerts |
| Load Password Guessing Sample | `password-guessing.csv` | Failed-logon alert plus password-guessing-then-success alert |
| Load Privilege Escalation Sample | `account-persistence.csv` | New Account Granted Privileges |
| Load Mixed SOC Sample | `suspicious-admin-activity.csv` | Four correlated alerts |

---

## 🔐 Privacy and security design

| Principle | How it is done |
|---|---|
| **Local only** | The CSV is read in the browser. There is no server. |
| **No tracking** | No analytics, cookies, ads or telemetry |
| **No outside requests** | A Content Security Policy blocks external connections |
| **Untrusted input** | Uploaded values are inserted as plain text, never as HTML |
| **Nothing kept** | Data lives in memory and disappears when the tab closes |
| **Safe failure** | Malformed or incomplete CSVs produce clear messages, not crashes |
| **Strict Event IDs** | Only whole numbers 0 to 65535 are accepted; values like `4624abc`, `4624.5`, `1e3` or `-4624` are skipped and counted |
| **Upload limit** | Files over 10 MB are refused before they are read, with a clear message |

Tested with empty files, missing columns, unterminated quotes, junk rows, invalid Event IDs, oversized files, ambiguous dates, and HTML/script text planted in account and group names.

---

## ⚙️ Settings

| Setting | Default | Notes |
|---|:---:|---|
| Failed login threshold | 5 | Adjustable. Use **Reset Defaults** to restore. |
| Failed login time window | 10 min | Applied only when timestamps are reliable. 0 turns it off. |
| Success-after-failure window | 10 min | A successful logon must follow the last failure within this time to be linked |
| Account-created to group-change window | 60 min | A group change must follow account creation within this time to be linked |

Security thresholds vary by environment. These values are educational defaults rather than universal SOC detection rules.

---

## 🤔 False positives

Every alert lists a harmless explanation too. Common examples:

| Alert | Often innocent because |
|---|---|
| Repeated Failed Logons | A forgotten password or a service with stale credentials |
| Failures then success | The real user eventually typed the right password |
| New account then privileges | Authorised IT onboarding |
| Log cleared | Planned maintenance |
| Encoded PowerShell | Management tools and installers use it |

---

## 🚧 Limitations

<details>
<summary><b>Click to expand</b></summary>

- CSV exports differ between Windows configurations and regions (date order can be ambiguous, which disables the time window).
- If any timestamp is missing or ambiguous, time windows are ignored, events are treated as newest-first file order, and password-guessing and privilege alerts are capped at Medium because their timing cannot be verified.
- CSV files over 10 MB are rejected. Export fewer events (filter by Event ID, or lower `-MaxEvents`).
- Local group changes (4732) often show `-` as the member name; the tool then relies on the SID, so an export without Message text cannot link them.
- Plain Event Viewer CSV exports lack Message text, which limits correlation.
- Not every event contains a source IP.
- Logging configuration decides which events exist. For example, process creation (4688) is often off by default.
- The absence of an event does not prove an activity did not occur.
- Static browser analysis provides limited correlation.
- Windows Event IDs alone cannot determine intent.
- This tool does not replace an EDR, SIEM or professional SOC platform.
- Very large exports (hundreds of thousands of rows) may be slow.
</details>

---

## 🗺️ Roadmap (not in Version 1)

| Idea | Status |
|---|:---:|
| Raw `.evtx` parsing | 💡 |
| Sysmon support | 💡 |
| Deeper 4104 PowerShell analysis | 💡 |
| Process-tree visualisation | 💡 |
| MITRE ATT&CK mapping | 💡 |
| Login-time baselining | 💡 |
| Service-creation and scheduled-task detection | 💡 |
| Windows Defender event analysis | 💡 |
| Exportable incident report | 💡 |
| SIEM integration | 💡 |

---

## 📁 Project structure

```text
├── index.html          # page structure
├── styles.css          # dark theme
├── script.js           # parser, rules, scoring, UI
├── samples-data.js     # embedded demo datasets
├── samples/            # fictional CSV examples
├── Screenshots/        # README images
└── README.md
```

---

<div align="center">

**Educational SOC triage tool.** Findings indicate activity that may deserve investigation and do not prove malicious behaviour.

</div>
