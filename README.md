# SIEM Log Analyzer & Security Dashboard

A Python-based security event log analysis tool that ingests Windows Security
Event Log data, runs automated threat detection rules, and visualizes findings
in an interactive Streamlit dashboard.

## Features

- **Log Ingestion** — Parses Windows Security Event Log data (real or synthetic)
- **Threat Detection** — 5 automated detection rules: brute force, off-hours access,
  privilege escalation, account changes, lateral movement
- **Interactive Dashboard** — 4-tab Streamlit UI covering alert feed, event analysis,
  user behavior, and compliance reporting
- **Compliance Reporting** — Log ingestion gap tracking, asset coverage summary,
  and CSV export for audit support

## Project Structure

```
siem-log-analyzer/
├── src/
│   ├── generator.py     # Synthetic log data generation
│   ├── parser.py        # Log ingestion and feature engineering
│   ├── detector.py      # Threat detection rules engine
│   └── charts.py        # Reusable Matplotlib chart functions
├── data/
│   └── security_events.csv   # Auto-generated on first run
├── dashboard.py         # Streamlit app entry point
├── requirements.txt
└── README.md
```

## Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Run the dashboard
streamlit run dashboard.py
```

Synthetic log data (5,000 records, 30-day window) is auto-generated on first
run and saved to `data/security_events.csv`. To regenerate fresh data, delete
the CSV and restart.

## Tech Stack

Python · Pandas · NumPy · Streamlit · Matplotlib

## Detection Rules

| Rule | Severity | Logic |
|------|----------|-------|
| Brute Force | HIGH | 5+ failed logins within 10-minute window |
| Off-Hours Access | MEDIUM | Successful login before 06:00 or after 20:00 |
| Privilege Escalation | HIGH | Event ID 4672 — special privileges assigned |
| Account Changes | MEDIUM | Event ID 4720/4726 — account created/deleted |
| Lateral Movement | CRITICAL | 3+ unique hosts accessed within 1 hour |
