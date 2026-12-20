import random
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.features.flow_features import FlowAggregator
from src.inference.predictor import ThreatPredictor

IDS_DATA_PATH = PROJECT_ROOT / "data" / "processed" / "ids_flows.csv"

DEMO_ATTACKER_IPS = [
    "192.168.1.45",
    "10.0.0.88",
    "172.16.0.23",
    "185.220.101.4",
    "45.33.32.156",
]


class PacketMonitor:
    """Runs background network monitoring in either 'replay' or 'live' mode."""

    def __init__(
        self,
        predictor: ThreatPredictor,
        on_event: Callable[[dict], None] | None = None,
    ):
        self.predictor = predictor
        self.on_event = on_event
        self.mode = "stopped"
        self.running = False
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_error: str | None = None

    def start(self, mode: str = "replay", interval_sec: float = 1.0):
        if self.running:
            self.stop()

        self.last_error = None
        self.mode = mode
        self._stop_event.clear()
        self.running = True

        target = self._run_replay if mode == "replay" else self._run_live
        self._thread = threading.Thread(
            target=target, args=(interval_sec,), daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self.mode = "stopped"

    def _emit_flow(self, src_ip: str, dst_ip: str, features: dict, mode: str):
        pred = self.predictor.predict_flow(features)
        event = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "mode": mode,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": int(features.get("Destination Port", 0)),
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
        if self.on_event:
            self.on_event(event)

    def _run_replay(self, interval_sec: float):
        try:
            df = pd.read_csv(IDS_DATA_PATH)
            # Sample a balanced mix of Normal and Attack flows for realistic live replay
            sample_df = (
                pd.concat(
                    [
                        group.sample(n=min(50, len(group)), random_state=42)
                        for _, group in df.groupby("label")
                    ],
                    ignore_index=True,
                )
                .sample(frac=1.0, random_state=int(time.time()) % 10000)
                .reset_index(drop=True)
            )

            idx = 0
            while not self._stop_event.is_set():
                row = sample_df.iloc[idx % len(sample_df)]
                idx += 1

                label_id = int(row["label"])
                features = row.drop(labels=["label"]).to_dict()

                if label_id == 0:
                    src_ip = f"192.168.1.{random.randint(10, 30)}"
                else:
                    src_ip = DEMO_ATTACKER_IPS[label_id % len(DEMO_ATTACKER_IPS)]

                self._emit_flow(src_ip, "192.168.1.1", features, mode="replay")
                self._stop_event.wait(interval_sec)
        except Exception as exc:
            self.last_error = f"Replay error: {exc}"
            self.running = False
            self.mode = "stopped"

    def _run_live(self, interval_sec: float):
        try:
            from scapy.all import sniff

            aggregator = FlowAggregator(flow_timeout=2.0, max_packets_per_flow=25)
            last_flush = time.time()

            def handle_packet(pkt):
                nonlocal last_flush
                completed = aggregator.add_scapy_packet(pkt)
                now = time.time()
                if now - last_flush >= max(1.0, interval_sec):
                    completed.extend(aggregator.expire_flows(now=now))
                    last_flush = now

                for flow in completed:
                    self._emit_flow(
                        flow["src_ip"], flow["dst_ip"], flow["features"], mode="live"
                    )

            sniff(
                prn=handle_packet,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except Exception as exc:
            self.last_error = (
                f"Live capture unavailable ({exc}). Install Npcap or use Replay Mode."
            )
            self.running = False
            self.mode = "stopped"


if __name__ == "__main__":
    predictor = ThreatPredictor()
    events = []

    def show_event(ev):
        events.append(ev)
        tag = "THREAT!" if ev["is_threat"] else "SAFE   "
        print(
            f"[{ev['timestamp']}] {tag} {ev['prediction']:11s} "
            f"({ev['confidence']:.1%}) | {ev['src_ip']} -> port {ev['dst_port']}"
        )

    monitor = PacketMonitor(predictor=predictor, on_event=show_event)
    print("Testing Replay Mode for 6 seconds...")
    monitor.start(mode="replay", interval_sec=1.0)
    time.sleep(6.2)
    monitor.stop()
    if monitor.last_error:
        print("ERROR:", monitor.last_error)
    print(f"Captured {len(events)} simulated live events cleanly.")