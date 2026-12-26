# AI-Powered SOC Analyst

A Python + Streamlit educational prototype demonstrating security-event grouping, rule-based risk scoring, analyst summaries, and an analyst decision audit trail.

## Important scope note

This version uses **synthetic sample events** with Wazuh/Suricata-style source labels. It does not connect to live Wazuh or Suricata instances, and it does not autonomously block hosts or perform incident response. Risk scoring and summaries are deterministic demo logic, not a trained AI model.

## Features

- Streamlit dashboard for sample security events
- Groups events by source IP within a 30-minute rolling window
- Simple, explainable risk score
- Rule-based analyst summary
- Approve/reject decisions recorded in `data/audit.json`
- Severity filtering and event overview

## Run locally

Python 3.10+ recommended.

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Install dependencies and launch:

```bash
pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit (usually http://localhost:8501).

## Project layout

```text
AI-Powered-SOC-Analyst/
├── app.py
├── soc_engine.py
├── requirements.txt
├── README.md
├── .gitignore
└── data/
    ├── events.json
    └── audit.json
```

## Quick verification

From this project directory, run:

```bash
python -c "from soc_engine import load_events, correlate_events; e=load_events('data/events.json'); c=correlate_events(e); print(f'{len(e)} events, {len(c)} clusters')"
```

Expected sample output: `6 events, 3 clusters`.

## Next development steps

- Add parsers for real Wazuh alert JSON and Suricata EVE JSON
- Add authenticated ingestion and configuration for lab instances
- Add tests for correlation edge cases and malformed input
- Add asset criticality and analyst feedback evaluation
- Add a validated ML/LLM component only when implemented and tested

## Author

Jatin Singh
