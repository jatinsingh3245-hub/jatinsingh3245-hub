# AI-Powered SOC Analyst

A student project exploring how security-event analysis and alert correlation can help reduce repetitive work in a Security Operations Center (SOC).

> **Project status:** Working Streamlit demo was previously launched locally. The exact implementation, data sources, and live integrations must be verified against the current source code before describing them as production features.

## Overview

Security teams can receive many alerts for related activity. This project explores a workflow for reviewing security events, grouping related alerts, and presenting useful context to an analyst.

## Intended workflow

1. **Event input** — load security events or sample logs.
2. **Normalization** — convert incoming records into a consistent structure.
3. **Correlation** — identify related events using available fields such as source IP, destination host, event type, and time.
4. **Prioritization** — help an analyst review events using severity and asset context, where implemented.
5. **Dashboard** — present event information and investigation context in a Streamlit interface.

## Technology

- Python
- Streamlit
- Wazuh and Suricata are part of the project's intended security-tool ecosystem; verify live connectivity in the code/configuration before claiming an active integration.

## Run locally

The demo was previously launched with:

```bash
python -m streamlit run app.py
```

Then open the local Streamlit URL shown in the terminal (commonly `http://localhost:8501`).

### Prerequisites

- Python installed
- Project dependencies installed in your virtual environment

If the repository includes a `requirements.txt`, install dependencies with:

```bash
pip install -r requirements.txt
```

## Verification checklist

Before presenting this as a live SOC integration, verify and document:

- [ ] Which log sources are actually connected.
- [ ] Whether Wazuh events are ingested from a real Wazuh instance or sample data.
- [ ] Whether Suricata EVE JSON logs are parsed from a real sensor or sample data.
- [ ] How alerts are normalized and correlated.
- [ ] What the dashboard displays for a known test event.
- [ ] What happens for malformed or missing log fields.
- [ ] Screenshots of the running application and representative test results.

## Current limitations

This README intentionally does not claim production deployment, autonomous incident response, measured detection accuracy, or live Wazuh/Suricata connectivity. Those claims should be added only after they are verified in the implementation.

## Author

Jatin Singh — Computer Science Engineering student interested in AI, cybersecurity, and security automation.
