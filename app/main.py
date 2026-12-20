import sys
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.alerting.notifier import AlertManager
from src.capture.packet_monitor import PacketMonitor
from src.database.db import (
    get_dashboard_stats,
    get_recent_alerts,
    get_recent_intrusions,
    get_recent_phishing,
    init_db,
    log_intrusion,
    log_phishing,
)
from src.inference.predictor import ThreatPredictor

IDS_DATA_PATH = PROJECT_ROOT / "data" / "processed" / "ids_flows.csv"
ATTACK_TO_LABEL_ID = {"Normal": 0, "DDoS": 1, "Port Scan": 2, "Brute Force": 3}
ATTACK_DEMO_IPS = {
    "Normal": "192.168.1.20",
    "DDoS": "45.33.32.156",
    "Port Scan": "172.16.0.23",
    "Brute Force": "185.220.101.4",
}

predictor: ThreatPredictor
alert_manager: AlertManager
monitor: PacketMonitor


def handle_monitor_event(event: dict):
    """Save detected flow to SQLite and trigger cooldown-protected mobile alert."""
    log_intrusion(event)
    alert_manager.handle_intrusion_event(event)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global predictor, alert_manager, monitor
    init_db()
    predictor = ThreatPredictor()
    alert_manager = AlertManager()
    monitor = PacketMonitor(predictor=predictor, on_event=handle_monitor_event)
    yield
    if monitor.running:
        monitor.stop()


app = FastAPI(
    title="Intelligent Intrusion & Phishing Detection API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class UrlScanRequest(BaseModel):
    url: str


class MonitorStartRequest(BaseModel):
    mode: str = "replay"
    interval_sec: float = 1.0


class SimulateAttackRequest(BaseModel):
    attack_type: str = "DDoS"


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "monitor_running": monitor.running,
        "monitor_mode": monitor.mode,
        "last_error": monitor.last_error,
        "ntfy_configured": bool(alert_manager.ntfy_topic),
    }


@app.get("/api/dashboard")
def dashboard_data():
    return {
        "stats": get_dashboard_stats(),
        "intrusions": get_recent_intrusions(limit=40),
        "phishing": get_recent_phishing(limit=25),
        "alerts": get_recent_alerts(limit=25),
        "monitor": {
            "running": monitor.running,
            "mode": monitor.mode,
            "last_error": monitor.last_error,
            "ntfy_configured": bool(alert_manager.ntfy_topic),
        },
    }


@app.post("/api/scan-url")
def scan_url(req: UrlScanRequest):
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    result = predictor.predict_url(url)
    log_phishing(result)
    return result


@app.post("/api/monitor/start")
def start_monitor(req: MonitorStartRequest):
    if req.mode not in ("replay", "live"):
        raise HTTPException(status_code=400, detail="Mode must be 'replay' or 'live'")
    monitor.start(mode=req.mode, interval_sec=max(0.5, req.interval_sec))
    return {
        "message": f"Monitor started in {req.mode} mode",
        "running": monitor.running,
        "mode": monitor.mode,
    }


@app.post("/api/monitor/stop")
def stop_monitor():
    monitor.stop()
    return {
        "message": "Monitor stopped",
        "running": monitor.running,
        "mode": monitor.mode,
    }


@app.post("/api/simulate-attack")
def simulate_attack(req: SimulateAttackRequest):
    label_id = ATTACK_TO_LABEL_ID.get(req.attack_type)
    if label_id is None:
        raise HTTPException(status_code=400, detail="Invalid attack_type")

    df = pd.read_csv(IDS_DATA_PATH)
    sample_row = df[df["label"] == label_id].sample(n=1).iloc[0]
    features = sample_row.drop(labels=["label"]).to_dict()
    pred = predictor.predict_flow(features)

    event = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mode": "simulation",
        "src_ip": ATTACK_DEMO_IPS[req.attack_type],
        "dst_ip": "192.168.1.1",
        "dst_port": int(features.get("Destination Port", 80)),
        "prediction": pred["prediction"],
        "is_threat": pred["is_threat"],
        "confidence": pred["confidence"],
        "probabilities": pred["probabilities"],
        "flow_summary": {
            "total_packets": int(
                features.get("Total Fwd Packets", 0)
                + features.get("Total Backward Packets", 0)
            ),
            "flow_duration_us": round(float(features.get("Flow Duration", 0.0)), 1),
            "bytes_per_sec": round(float(features.get("Flow Bytes/s", 0.0)), 1),
        },
    }
    handle_monitor_event(event)
    return event