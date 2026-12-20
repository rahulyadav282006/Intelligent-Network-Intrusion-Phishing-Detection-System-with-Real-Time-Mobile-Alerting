# Project 1 Checklist: Network Intrusion & Phishing Detection System

Use this checklist to track exact progress. Mark `[x]` when a step is completed and verified.

**Legend:** `[ ]` = Remaining | `[x]` = Done

---

## Phase 0: Planning & Documentation
- [x] Finalize Project 1 proposal details (`d:\sem6projects.txt`, Lines 1–46)
- [x] Create project folder in `D:\Sem6_Projects\Project1_Intrusion_Phishing_IDS\`
- [x] Create `DOCUMENTATION.md` and `CHECKLIST.md`

---

## Phase 1: Environment & Tools Setup (No Coding Yet)
- [ ] Verify Python 3.10+ is installed (`python --version`)
- [ ] Decide capture environment:
  - [ ] **Option A (Recommended without VM):** Install **Npcap** (with loopback traffic support) + **Nmap** on Windows
  - [ ] **Option B:** Setup Ubuntu / Kali Linux VM or WSL2
- [ ] Setup mobile alert channel:
  - [ ] Create a Telegram Bot via `@BotFather` (save `BOT_TOKEN` & `CHAT_ID`) **OR** pick an `ntfy.sh` topic name
  - [ ] Test sending one sample push message to phone
- [ ] Create Python virtual environment (`venv`) and prepare `requirements.txt`

---

## Phase 2: Datasets & Model Training (Phishing URL + Network Intrusion)
- [ ] **Phishing Model:**
  - [ ] Download/prepare `PhishTank` dataset (+ safe URL samples)
  - [ ] Write URL lexical feature extractor (domain length, special chars, subdomain depth, HTTPS, IP-in-URL, etc.)
  - [ ] Train `Random Forest` and `XGBoost` models
  - [ ] Evaluate accuracy, precision, recall, F1-score, confusion matrix
  - [ ] Save best Phishing model + feature config to `models/`
- [ ] **Network Intrusion Model:**
  - [ ] Download/prepare `CIC-IDS2017` (or `NSL-KDD`) subset covering `Normal`, `DDoS`, `Port Scan`, `Brute Force`
  - [ ] Select a clean set of flow features that can **also be computed live** (packet length, flow duration, SYN/ACK counts, byte rates, etc.)
  - [ ] Handle class imbalance using `SMOTE` (`imbalanced-learn`)
  - [ ] Train `Random Forest` and `XGBoost`, compare metrics, save best IDS model + scaler to `models/`

---

## Phase 3: Live Capture, Replay & Feature Extraction
- [ ] Build flow aggregator (`Scapy` / `PyShark`) that groups packets into flows and computes the **exact same features** as Phase 2
- [ ] Build **Traffic Replay / Simulator mode** (feeds test attack flows/packets at real-time speed as a reliable demo backup)
- [ ] Verify live predictions work without feature mismatch errors

---

## Phase 4: Database & Web Dashboard
- [ ] Setup `SQLite` (or `PostgreSQL`) tables for:
  - [ ] Network intrusion logs (timestamp, src_ip, dst_ip, attack_type, confidence)
  - [ ] Phishing URL scan history (timestamp, url, prediction, confidence)
  - [ ] Alert dispatch logs (timestamp, ip, status/throttled)
- [ ] Build `Streamlit` or `Flask`/`FastAPI` + `Chart.js` dashboard:
  - [ ] Live traffic metrics & attack distribution chart
  - [ ] Recent intrusion logs table with source IPs & confidence scores
  - [ ] Interactive URL Phishing Scanner tab
  - [ ] Start/Stop Live Monitor & Replay Mode controls

---

## Phase 5: Mobile Alerting & Anti-Spam Cooldown
- [ ] Implement async alert worker (so alerting never slows down packet capture)
- [ ] Implement IP-based cooldown cache (e.g., 1 alert per IP every 5 minutes)
- [ ] Integrate Telegram Bot API / `ntfy.sh` webhook with attacker IP, attack type, confidence, and timestamp
- [ ] Verify cooldown behavior: 1st alert delivers, duplicate alerts within 5 minutes are throttled and logged

---

## Phase 6: End-to-End Testing & Viva Preparation
- [ ] Run Phishing URL test suite (known safe + simulated/known phishing patterns)
- [ ] Run simulated attacks (`Nmap` port scan + Python flood/`hping3` + Replay stream)
- [ ] Capture screenshots of:
  - [ ] Model evaluation metrics (confusion matrix, precision/recall/F1)
  - [ ] Live dashboard during attack
  - [ ] Mobile phone notification screenshot
- [ ] Prepare final academic report, architecture diagram, and viva Q&A notes
