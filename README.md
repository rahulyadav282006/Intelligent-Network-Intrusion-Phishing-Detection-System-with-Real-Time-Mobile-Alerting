# Intelligent Network Intrusion & Phishing Detection System with Real-Time Mobile Alerting

A full-stack, Machine Learning-driven Cybersecurity SOC monitoring dashboard that inspects live network packet flows and suspicious URLs in real time, explains phishing risk signals, logs events to SQLite, and sends cooldown-protected mobile push alerts via `ntfy.sh`.

---

## Key Features

- **Dual-Mode Network Intrusion Detection (`Random Forest` + `SMOTE`)**
  - Trained on `CIC-IDS2017` (`63,832` flows across `Normal`, `DDoS`, `Port Scan`, and `Brute Force`) with `StandardScaler` and `SMOTE` applied strictly on the training split (**`99.94%` test accuracy**, `0.9994` Macro F1).
  - **Live Mode (`Scapy` + `Npcap`):** Groups live TCP/UDP/IP packets into bidirectional flows and extracts **19 real-time flow features** (`Flow Duration`, packet lengths, byte/packet rates, `SYN/ACK/FIN/RST/PSH` flags).
  - **Replay & Simulation Modes:** Streams recorded `CIC-IDS2017` flows and supports one-click `DDoS`, `Port Scan`, and `Brute Force` simulations without flooding live networks.

- **3-Layer Explainable Phishing URL Scanner (`XGBoost`)**
  - Trained on `UCI PhiUSIIL` + `OpenPhish` (`29,787` URLs) using **15 lexical & structural features** (**`96.27%` accuracy**, **`98.61%` precision**).
  - **Hybrid Pipeline:** Active `OpenPhish` blacklist lookup → Anti-spoofing Trusted Domain & Localhost allowlist → `XGBoost` ML classification.
  - Displays a **0–100% Phishing Risk Meter**, feature signal tags, and human-readable warning reasons.

- **Asynchronous Mobile Alerting & Anti-Spam Cooldown (`ntfy.sh`)**
  - Background `queue.Queue` worker dispatches push alerts for high-confidence threats (`>= 90%` confidence, `>= 2` packets in live mode).
  - **5-Minute IP Cooldown Cache:** Throttles duplicate alerts from the same IP (`SENT` vs `THROTTLED`) to prevent alert fatigue.

- **SOC Telemetry Dashboard (`FastAPI` + `React` + `Chart.js` + `SQLite`)**
  - Dynamic Threat Posture badge (`SECURE` / `ELEVATED` / `CRITICAL`).
  - Live `Normal` vs `Threat` confidence wave timeline, center-stat `Threat %` doughnut chart, and Top Targeted Ports breakdown.
  - Thread-safe `SQLite` audit logs (`intrusion_logs`, `phishing_logs`, `alert_logs`).

---

## System Architecture

```mermaid
flowchart LR
    A["Packet Capture (Scapy/Npcap) + URL Input"] --> B["Feature Extraction (19 Flow / 15 URL Features)"]
    B --> C["ML Inference (Random Forest + XGBoost)"]
    C --> D["SQLite DB + FastAPI + React SOC Dashboard"]
    C --> E["Async Queue + 5-Min IP Cooldown -> ntfy.sh Alert"]
```

---

## Tech Stack

- **ML & Data:** Python 3.10+, `scikit-learn`, `XGBoost`, `imbalanced-learn` (`SMOTE`), `Pandas`, `NumPy`, `joblib`
- **Networking:** `Scapy`, `Npcap` (Windows live packet capture)
- **Backend & DB:** `FastAPI`, `Uvicorn`, `SQLite`
- **Frontend:** `React` (Vite), `Chart.js`
- **Mobile Alerts:** `ntfy.sh` REST Webhooks

---

## Project Structure

```text
├── app/
│   └── main.py                         # FastAPI REST API & lifespan manager
├── frontend/                           # React + Chart.js SOC Dashboard
├── models/                             # Pre-trained Random Forest & XGBoost .joblib models
├── src/
│   ├── alerting/notifier.py            # Async ntfy.sh worker + 5-min IP cooldown
│   ├── capture/packet_monitor.py       # Background Live (Npcap) & Replay monitor
│   ├── database/db.py                  # Thread-safe SQLite logger & dashboard queries
│   ├── features/
│   │   ├── flow_features.py            # 19-feature bidirectional flow aggregator
│   │   └── url_features.py             # 15-feature URL extractor + risk explanations
│   ├── inference/predictor.py          # Unified 3-layer URL & IDS predictor
│   └── training/                       # Data prep & model training scripts
├── .env.example                        # Environment variable template
├── requirements.txt                    # Python dependencies
└── DOCUMENTATION.md                    # Detailed project documentation
```

---

## Setup & Run Locally

### 1. Backend Setup (Python)
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure Mobile Alerts (Optional)
Copy `.env.example` to `.env` and add your random `ntfy.sh` topic:
```env
NTFY_TOPIC=your_random_secret_topic
ALERT_COOLDOWN_SECONDS=300
```
Subscribe to the same topic in the **ntfy** mobile app or at `https://ntfy.sh/app`.

*(For **Live Mode** on Windows, install [Npcap](https://npcap.com/#download) with loopback support enabled. Replay & Simulation modes work without Npcap.)*

### 3. Start Backend & Frontend
**Terminal 1 (FastAPI Backend):**
```powershell
.\venv\Scripts\Activate.ps1
uvicorn app.main:app --port 8000
```

**Terminal 2 (React Frontend):**
```powershell
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser (API docs at `http://127.0.0.1:8000/docs`).

---

## Model Performance Summary

| Task | Dataset | Winning Model | Accuracy | Key Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Network Intrusion (4-Class)** | `CIC-IDS2017` (`63,832` flows) | `Random Forest` + `SMOTE` | `99.94%` | `0.9994` Macro F1 (`Normal`, `DDoS`, `Port Scan`, `Brute Force`) |
| **Phishing URL Detection** | `UCI PhiUSIIL` + `OpenPhish` (`29,787` URLs) | `XGBoost` | `96.27%` | `98.61%` Precision, layered with allowlist & explainable reasons |