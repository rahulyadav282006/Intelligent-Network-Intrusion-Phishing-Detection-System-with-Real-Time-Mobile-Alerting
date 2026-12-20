import os
import queue
import sys
import threading
import time
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.database.db import init_db, log_alert

ENV_PATH = PROJECT_ROOT / ".env"


def load_env_file():
    """Read key=value pairs from local .env file without extra dependencies."""
    if not ENV_PATH.exists():
        return
    for line in ENV_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip())


class AlertManager:
    """Async mobile alert dispatcher with IP-based anti-spam cooldown."""

    def __init__(
        self,
        cooldown_seconds: int | None = None,
        min_confidence: float = 0.90,
        min_live_packets: int = 2,
    ):
        load_env_file()
        self.ntfy_topic = os.getenv("NTFY_TOPIC", "").strip()
        env_cd = os.getenv("ALERT_COOLDOWN_SECONDS", "300").strip()
        self.cooldown_seconds = cooldown_seconds if cooldown_seconds is not None else int(env_cd or 300)
        self.min_confidence = min_confidence
        self.min_live_packets = min_live_packets

        self._last_sent: dict[str, float] = {}
        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue()
        self._worker = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker.start()

    def handle_intrusion_event(self, event: dict) -> str:
        """Check threshold, live packet count & cooldown, then enqueue alert."""
        if not event.get("is_threat") or float(event.get("confidence", 0.0)) < self.min_confidence:
            return "IGNORED"

        total_packets = int(event.get("flow_summary", {}).get("total_packets", 0))
        if event.get("mode") == "live" and total_packets < self.min_live_packets:
            return "IGNORED"

        src_ip = event["src_ip"]
        attack_type = event["prediction"]
        confidence = float(event["confidence"])
        now = time.time()

        with self._lock:
            last_time = self._last_sent.get(src_ip)
            if last_time is not None and (now - last_time) < self.cooldown_seconds:
                remaining = int(self.cooldown_seconds - (now - last_time))
                log_alert(
                    src_ip=src_ip,
                    attack_type=attack_type,
                    confidence=confidence,
                    status="THROTTLED",
                    detail=f"Cooldown active ({remaining}s remaining)",
                )
                return "THROTTLED"

            self._last_sent[src_ip] = now

        if not self.ntfy_topic:
            log_alert(
                src_ip=src_ip,
                attack_type=attack_type,
                confidence=confidence,
                status="SKIPPED",
                detail="NTFY_TOPIC not configured in .env",
            )
            return "SKIPPED"

        title = f"IDS Alert: {attack_type}"
        body = (
            f"Attack: {attack_type}\n"
            f"Attacker IP: {src_ip}\n"
            f"Target Port: {event.get('dst_port')}\n"
            f"Confidence: {confidence:.1%}\n"
            f"Time: {event.get('timestamp')}"
        )
        self._queue.put((src_ip, attack_type, confidence, title, body))
        return "QUEUED"

    def _worker_loop(self):
        while True:
            item = self._queue.get()
            src_ip, attack_type, confidence, title, body = item
            try:
                resp = requests.post(
                    f"https://ntfy.sh/{self.ntfy_topic}",
                    data=body.encode("utf-8"),
                    headers={"Title": title, "Priority": "high", "Tags": "rotating_light"},
                    timeout=5,
                )
                if resp.status_code == 200:
                    log_alert(src_ip, attack_type, confidence, "SENT", "Delivered via ntfy.sh")
                else:
                    log_alert(
                        src_ip,
                        attack_type,
                        confidence,
                        "FAILED",
                        f"HTTP {resp.status_code}",
                    )
            except Exception as exc:
                log_alert(src_ip, attack_type, confidence, "FAILED", str(exc))
            finally:
                self._queue.task_done()


if __name__ == "__main__":
    init_db()
    manager = AlertManager(cooldown_seconds=10)

    sample_event = {
        "timestamp": "2026-12-13 21:00:00",
        "src_ip": "172.16.0.23",
        "dst_port": 80,
        "prediction": "Port Scan",
        "is_threat": True,
        "confidence": 0.99,
    }
    print("Alert 1:", manager.handle_intrusion_event(sample_event))
    print("Alert 2 (same IP immediately):", manager.handle_intrusion_event(sample_event))
    time.sleep(1.5)
    print("Test finished! Check alert_logs via db.py.")