# NetSentinel — Unsupervised ML Network Intrusion Prevention System

NetSentinel is a real-time **Network Intrusion Prevention System (N-IPS)** that detects anomalous traffic with an **unsupervised Isolation Forest** model and automatically blocks the offending hosts at the firewall. Because the model is trained only on benign traffic, it can flag previously unseen (zero-day) behaviour that signature-based tools such as Snort and Suricata miss.

> Senior graduation project (CSE 492 — Engineering Project), Yeditepe University, Department of Computer Engineering, 2026.

## Architecture

```
 Network traffic
       │
       ▼
 ┌────────────┐   conn.log   ┌──────────────┐  Redis Streams  ┌──────────────────────┐
 │    Zeek    │ ───────────▶ │ Zeek Monitor │ ──────────────▶ │   Analysis Worker    │
 │ (capture)  │              │ (ingestion)  │                 │ features + Isolation │
 └────────────┘              └──────────────┘                 │ Forest inference     │
                                                              └──────────┬───────────┘
                                                                         │ alerts
                                     ┌───────────────────────────────────┼──────────────────┐
                                     ▼                                   ▼                  ▼
                            ┌──────────────────┐             ┌───────────────────┐  ┌──────────────┐
                            │   Rule Manager   │             │ Streamlit         │  │ Email alerts │
                            │ iptables / pfctl │             │ dashboard         │  │   (SMTP)     │
                            │ block + TTL      │             └───────────────────┘  └──────────────┘
                            └──────────────────┘
```

- **Ingestion:** Zeek parses live traffic into connection logs; a monitor tails `conn.log` and publishes records to Redis Streams.
- **Detection:** A Python worker extracts features (duration, byte/packet counts and ratios, one-hot protocol) and scores each connection with Isolation Forest.
- **Mitigation:** Anomalous source IPs are blocked through `iptables` (Linux) or `pfctl` (macOS), with automatic unblocking after a configurable TTL and a `dry_run` safety mode.
- **Monitoring:** A Streamlit dashboard shows live connections, alerts, blocked IPs and anomaly rate; optional email notifications via SMTP.

## Results (CIC-IDS2017)

| Model | Precision | Recall | F1-Score |
|---|---|---|---|
| **Isolation Forest (selected)** | **0.927** | **0.685** | **0.788** |
| Local Outlier Factor | 0.896 | 0.291 | 0.439 |
| One-Class SVM | 0.394 | 0.019 | 0.037 |
| Autoencoder (MLP) | 0.364 | 0.000 | 0.001 |
| DBSCAN | 0.103 | 0.000 | 0.001 |

Isolation Forest was selected after comparing five unsupervised algorithms. The model favours precision (few false blocks) over recall, which suits an automated blocking system where false positives disrupt legitimate users.

## Tech Stack

Python · Scikit-learn · Pandas · NumPy · Zeek · Redis Streams · Streamlit · iptables / pfctl · SQLite · YAML

## Project Structure

```
src/
  ingestion/    Zeek log monitor and parser
  analysis/     feature extraction, anomaly detector, worker
  mitigation/   firewall abstraction (iptables/pfctl) and rule manager
  dashboard/    Streamlit dashboard
  storage/      event database
  utils/        email notifier, baseline generation
scripts/        training, evaluation, model comparison, traffic and attack simulation
config.yaml     all tunable parameters
main.py         orchestrator (starts ingestion, analysis and mitigation threads)
```

## Getting Started

Requirements: Python 3.10+, Redis, Zeek.

```bash
git clone https://github.com/houdinirebourne/NetSentinel.git
cd NetSentinel
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# start Redis, then run Zeek from the project directory
sudo zeek -i <interface> -C netsentinel.zeek

# train on benign traffic and start the pipeline
python scripts/train_from_live.py
export NETSENTINEL_SMTP_PASSWORD="<app-password>"   # only if email alerts are enabled
python main.py

# dashboard
streamlit run src/dashboard/app.py
```

Evaluate on CIC-IDS2017: `python scripts/evaluate_model.py` · Compare models: `python scripts/compare_models.py`

> ⚠️ The attack simulation scripts are for testing on networks you own or are authorized to test only.

## Author

**Onur Akkaya** — [LinkedIn](https://www.linkedin.com/in/onurakkaya-cse) · [GitHub](https://github.com/houdinirebourne)
