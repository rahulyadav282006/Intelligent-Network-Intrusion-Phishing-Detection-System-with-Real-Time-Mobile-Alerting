# Project 1: Intelligent Network Intrusion & Phishing Detection System with Real-Time Mobile Alerting
//ok-098-==0o9i8u7-0opl-ids-kr
> **Source Proposal:** `d:\sem6projects.txt` (Lines 1–46)  
> **Project Type:** Cybersecurity + Machine Learning + Web Dashboard + Mobile Alerting  
> **Code Status:** Not Started (Documentation & Planning Phase)

---

## 1. Simple Overview (What This Project Does)

This project acts like an **automated security guard** for a computer network and browser links. It does three main jobs:

1. **Checks Live Network Traffic:** Watches incoming and outgoing network packets and uses Machine Learning (`Random Forest` / `XGBoost`) to detect attacks such as:
   - **Normal** (safe traffic)
   - **DDoS** (flooding the network to crash it)
   - **Port Scan** (someone scanning open ports like `Nmap`)
   - **Brute Force** (repeated login/password guessing)
2. **Checks Suspicious URLs (Phishing Detection):** Takes a website link/URL and checks its text/structure patterns to tell if it is **Safe** or **Phishing (Fake)**.
3. **Shows Dashboard & Sends Phone Alerts:** Saves all threats in a database, shows live graphs on a web dashboard, and sends an instant alert to the admin's mobile phone via **Telegram Bot API** or **ntfy.sh** — with a **cooldown timer** (e.g., 1 alert per IP every 5 minutes) so the phone does not get spammed.

---

## 2. Why We Need This Project (Problem Statement)

- **Static Rules Miss New Attacks:** Old firewalls only block known attack signatures or known blacklisted links. New (zero-day) phishing URLs and changing attack patterns bypass them.
- **Slow Response Time:** Most college/basic IDS projects only show charts on a screen. If the admin is away from the laptop, they miss the attack.
- **Alert Fatigue (Too Many Messages):** During a DDoS flood, thousands of packets arrive per second. Without throttling, the system sends hundreds of identical alerts and hides real threats.

---

## 3. Project Objectives (Acceptance Goals)

To mark this project as **100% accepted**, it must achieve all 5 objectives:

1. **Real-Time Traffic & URL Inspection:** Capture live packets (`Scapy` / `PyShark`) and extract features from suspicious URLs.
2. **ML Threat Classification:** Train and deploy `Random Forest` / `XGBoost` models to classify traffic (`Normal`, `DDoS`, `Port Scan`, `Brute Force`) and phishing links with high accuracy and low false positives.
3. **Interactive Monitoring Dashboard:** Web dashboard showing live packet stats, attack types, source IP logs, and threat confidence scores.
4. **Instant Mobile Push Alerting:** Send attacker IP, attack type, confidence, and timestamp to a mobile phone via Telegram Bot API or `ntfy.sh`.
5. **Anti-Spam Cooldown Mechanism:** IP-based throttling (e.g., max 1 alert per IP per 5 minutes) to prevent alert flooding.

---

## 4. System Architecture (5 Modular Stages)

```mermaid
flowchart LR
    A["1. Data Acquisition<br/>(Scapy / PyShark + URL Input)"] --> B["2. Feature Engineering<br/>(Flow Stats + URL Features)"]
    B --> C["3. ML Inference Engine<br/>(Random Forest / XGBoost)"]
    C --> D["4. Storage & Dashboard<br/>(SQLite/PostgreSQL + Streamlit/Flask)"]
    C --> E["5. Mobile Alerting & Cooldown<br/>(IP Cooldown Cache -> Telegram / ntfy.sh)"]
```

### Stage-by-Stage Explanation (Simple Words)

1. **Data Acquisition Layer:**
   - Captures live TCP/UDP/ICMP packets using `Scapy` / `PyShark` (on Linux VM or Windows using `Npcap`), plus a **Replay Mode** option for reliable offline testing/demo.
   - Accepts URLs from the web dashboard for phishing checks.
2. **Feature Engineering Layer:**
   - **Network Flow Features:** Converts packets into flow numbers — packet length, flow duration, SYN/ACK flag counts, byte rates. *(Important: Live extracted features must match the training dataset schema.)*
   - **URL Lexical Features:** Extracts domain length, special character count (`@`, `-`, `.`, etc.), subdomain depth, and HTTPS presence.
3. **ML Inference Engine:**
   - Loads saved `scikit-learn` / `XGBoost` models (`.pkl` / `.joblib`).
   - Predicts class label and threat probability/confidence score in real time.
4. **Storage & Dashboard Layer:**
   - Logs detected threats into `SQLite` (simple/local) or `PostgreSQL`.
   - Displays live charts, metrics, IP logs, and URL scanner on `Streamlit` or `Flask`/`FastAPI` + `Chart.js`.
5. **Mobile Alerting & Throttling Layer:**
   - If confidence >= threshold (e.g. 75%–80%), an async worker checks the cooldown cache (`last_alert_time[ip]`).
   - If cooldown (e.g. 5 minutes) has passed, sends formatted alert to Telegram or `ntfy.sh`.

---

## 5. Technology Stack

| Component | Tools / Libraries |
| :--- | :--- |
| **Language** | Python 3.10+ |
| **Packet Capture** | `Scapy`, `PyShark`, `Wireshark (tshark)` (Windows: `Npcap`; Linux: VM / `WSL2`) |
| **Machine Learning** | `scikit-learn` (Random Forest), `XGBoost`, `Pandas`, `NumPy`, `imbalanced-learn` (`SMOTE`) |
| **Datasets** | `CIC-IDS2017` / `NSL-KDD` (Network Intrusion), `PhishTank` (Phishing URLs) |
| **Backend & UI** | `Streamlit` or `Flask` / `FastAPI` + `Chart.js` |
| **Database** | `SQLite` (recommended for easy setup) or `PostgreSQL` |
| **Mobile Alerts** | `Telegram Bot API` or `ntfy.sh` REST Webhooks |

---

## 6. Recommended Folder Structure (For Later Coding Phase)

```text
Project1_Intrusion_Phishing_IDS/
├── DOCUMENTATION.md
├── CHECKLIST.md
├── requirements.txt
├── data/
│   ├── raw/                  # Downloaded CIC-IDS2017 / NSL-KDD & PhishTank CSVs
│   └── processed/            # Cleaned & SMOTE-balanced datasets
├── models/                   # Saved trained .joblib / .pkl models & scalers
├── src/
│   ├── training/             # Scripts to train & evaluate IDS and Phishing models
│   ├── capture/              # Live Scapy/Npcap sniffer + PCAP/Flow replay simulator
│   ├── features/             # Flow feature extractor + URL lexical feature extractor
│   ├── inference/            # Real-time predictor wrapper
│   ├── alerting/             # Telegram / ntfy.sh sender + 5-min IP cooldown manager
│   └── database/             # SQLite/PostgreSQL logger & queries
├── app/                      # Streamlit or Flask/FastAPI web dashboard
└── tests/                    # Attack simulation (Nmap / Python flood) & unit tests
```

---

## 7. Expected Demo & Future Scope

- **Live Demo Plan:**
  1. Test 2–3 safe URLs and 2–3 phishing URLs on the dashboard -> show instant classification + confidence.
  2. Run a simulated Port Scan (`Nmap`) or flood (`hping3` / Python packet simulator / Replay stream) -> show live threat detection on the dashboard.
  3. Show instant alert arriving on smartphone (Telegram / `ntfy.sh`) with IP, attack type, and timestamp.
  4. Repeat the attack within 5 minutes -> prove cooldown blocks duplicate spam alerts.
- **Future Scope (Mentioned in Proposal):**
  - Automated firewall blocking (`iptables`) for malicious IPs.
  - Deep learning models for encrypted traffic analysis.
