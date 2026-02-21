# Lateral Movement Graph Detection (Tier 3–4)

A graph-based detection engineering project that models **user ↔ device** authentication and **device ↔ device** remote access
(RDP/SSH/SMB) as a directed multigraph, learns baseline movement patterns, and flags anomalous multi-hop pivot paths.

## What this repo includes
- **CSV demo dataset generator** (normal + 3 attack scenarios)
- **Graph builder** using NetworkX `MultiDiGraph`
- **Baseline learner** (frequency-based normal model)
- **Detector** that:
  - builds a time-window subgraph
  - finds multi-hop pivot paths (user→device→device…)
  - flags rare edges, sudden spread, privilege + movement combos, cross-segment jumps
  - outputs **explainable risk scoring** + **MITRE mapping (T1021, T1550)**
- **CLI runner** that writes alerts to `output/alerts.jsonl`

> Start with the demo CSV flow. Later, replace `ingest/csv_ingest.py` with real log parsers (Windows EVTX, Sysmon, Linux auth.log, VPN).

---

## Quick start

### 1) Create a virtual env + install deps
```bash
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2) Generate demo data (normal + attacks)
```bash
python -m demo.generate_demo_data --out data/events.csv --days 14 --seed 7
```

### 3) Train baseline (normal movement model)
```bash
python -m scripts.train_baseline --events data/events.csv --out models/baseline.json --lookback-days 14
```

### 4) Run detection (time-window subgraph + path anomalies)
```bash
python -m scripts.run_detector --events data/events.csv --baseline models/baseline.json --out output/alerts.jsonl --window-min 60 --hop-limit 4
```

### 5) View alerts
```bash
cat output/alerts.jsonl
```

---

## Data schema (CSV)
Required columns in `data/events.csv`:
- `ts` ISO timestamp (UTC recommended)
- `src_user` (empty if not applicable)
- `src_device` (empty if not applicable)
- `dst_device`
- `protocol` one of: `AUTH`, `RDP`, `SSH`, `SMB`
- `auth_type` optional (e.g., Kerberos/NTLM/Password/Key)
- `is_admin` optional (`0/1`)
- `dst_sensitivity` optional (0–3)
- `dst_segment` optional (e.g., `corp`, `prod`, `dc`)

---

## Detection logic (high-level)
1. Build a directed multigraph from events.
2. Learn baseline frequencies:
   - `P(user→device AUTH)`
   - `P(device→device RDP/SSH/SMB)`
3. For each time window:
   - construct a subgraph
   - for each user, find reachable devices within N hops
   - score suspicious paths by:
     - hop length
     - rare edges
     - admin involvement
     - sensitive destinations
     - cross-segment traversal
4. Emit JSON alerts with explainable reasons + MITRE mapping.

---

## MITRE mapping used
- **T1021** Remote Services (RDP/SMB/SSH)
- **T1550** Use Alternate Authentication Material (credential reuse signals in demo)

You can expand mapping in `detect/mitre.py`.

---

## Next steps (when you have time)
- Add real parsers:
  - Windows Security Event IDs (4624, 4648) and RDP telemetry
  - Sysmon (NetworkConnect, ProcessCreate)
  - Linux `auth.log` SSH sessions
- Enrich nodes with asset inventory (criticality, owner, OS, tags)
- Replace frequency baseline with:
  - time-of-day seasonal baseline
  - Markov chain transition probabilities
  - graph embeddings (node2vec) + anomaly score

---

## Repo layout
```
demo/                  # dataset generator
ingest/                # input normalization
graph/                 # NetworkX graph build helpers
baseline/              # normal model training + load
detect/                # path search + anomaly scoring + MITRE mapping
scripts/               # CLI entry points
output/                # generated alerts
models/                # saved baselines
data/                  # events.csv (generated)
```
