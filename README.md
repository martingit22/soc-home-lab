# SOC Analyst Home Lab

**Defensive security monitoring platform** for portfolio demonstration.

A complete, offline SOC-style workflow: ingest synthetic Windows & Linux security logs, run detection rules, triage alerts in an interactive dashboard, investigate incidents, map to MITRE ATT&CK, and export reports.

> **Educational / portfolio use only.** This project does **not** attack or scan any external systems. All data is synthetic and local.

---

## Features

| Capability | Description |
|------------|-------------|
| Log ingestion | Parse sample Windows Security CSV + Linux auth-style logs |
| Detections | Repeated failed logins, unusual login activity, suspicious account activity |
| Alerts | Severity levels, MITRE ATT&CK technique mapping |
| Dashboard | Streamlit UI: overview, alerts, investigation, reports |
| Triage | Mark alerts as false positive, confirmed, investigating, resolved |
| Reports | Downloadable Markdown incident reports |
| Quality | Modular Python code, SQLite, unit tests |

---

## Architecture

```
sample_logs/  →  parsers  →  detection engine  →  SQLite
                                                   ↓
                                         Streamlit dashboard
```

- **`src/soc_lab/parsers/`** — Normalize Windows & Linux logs into a common event schema  
- **`src/soc_lab/detections/`** — Modular rules (easy to add more)  
- **`src/soc_lab/db.py`** — SQLite storage for events + alerts  
- **`src/soc_lab/engine.py`** — Orchestrates ingest → detect → store  
- **`app/streamlit_app.py`** — Analyst-facing UI  

---

## Detection Rules (purpose)

### 1. Repeated failed login attempts
**Purpose:** Identify brute-force or password-spraying behavior. Multiple failures against one account (or many accounts from one IP) in a short window are classic credential-attack indicators.  
**MITRE:** [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) (T1110.001 Password Guessing, T1110.003 Password Spraying)

### 2. Unusual login activity
**Purpose:** Flag successful logins outside normal hours and successful logins that follow a burst of failures (possible successful brute force). Helps prioritize high-risk authentication events.  
**MITRE:** [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/), T1110

### 3. Suspicious account activity
**Purpose:** Surface account creation, group membership changes, password resets, and elevated privilege use so analysts can verify whether the activity was authorized.  
**MITRE:** [T1136 Create Account](https://attack.mitre.org/techniques/T1136/), [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/)

---

## Quick start

### Requirements
- Python 3.10+
- pip

### Setup

```bash
git clone https://github.com/<YOUR_USERNAME>/soc-home-lab.git
cd soc-home-lab

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### Load sample data (CLI)

```bash
python scripts/load_and_detect.py
```

### Launch the dashboard

```bash
streamlit run app/streamlit_app.py
```

Open the URL shown in the terminal (usually `http://localhost:8501`).

### Run tests

```bash
pytest tests/ -v
```

---

## Example investigation walkthrough

1. **Overview** — Note severity distribution and open alerts.  
2. **Alerts** — Filter by severity `high`. Look for “Repeated failed logins” or “Possible password spray”.  
3. **Investigate** — Select the alert about failed logins for `admin` from `203.0.113.50`.  
   - Review the related events timeline (failures then a success).  
   - This pattern matches a successful brute-force.  
   - Set status to **confirmed**, add a note: “Credential compromise likely; recommend password reset and MFA check.”  
4. **Reports** — Generate and download the Markdown incident report for documentation or ticket attachment.  
5. **False positive example** — An off-hours login by a known backup service account may be marked **false_positive** after verification.

---

## Project layout

```
soc-home-lab/
├── README.md
├── requirements.txt
├── data/
│   └── sample_logs/
│       ├── windows_security.csv
│       └── linux_auth.log
├── src/soc_lab/
│   ├── config.py
│   ├── models.py
│   ├── db.py
│   ├── engine.py
│   ├── reports.py
│   ├── parsers/
│   └── detections/
├── app/
│   └── streamlit_app.py
├── scripts/
│   └── load_and_detect.py
└── tests/
```

---

## Extending the lab

- **New detection:** Add a function in `src/soc_lab/detections/`, register it in `ALL_RULES`.  
- **New log source:** Write a parser that returns `List[SecurityEvent]` and call it from `engine.load_sample_logs`.  
- **Thresholds:** Adjust values in `src/soc_lab/config.py`.

---

## Disclaimer

This is a **defensive, educational** project intended for cybersecurity portfolio demonstrations. It uses only synthetic log data and never communicates with external systems. Do not treat generated alerts as production incident response without independent validation.

---

## License

MIT — free to use and adapt for learning and portfolio purposes.
