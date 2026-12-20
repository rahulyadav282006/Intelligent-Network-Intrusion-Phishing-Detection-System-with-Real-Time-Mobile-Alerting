import math
import time
from dataclasses import dataclass, field


@dataclass
class FlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: int
    first_ts: float
    last_ts: float
    timestamps: list[float] = field(default_factory=list)
    fwd_lengths: list[int] = field(default_factory=list)
    bwd_lengths: list[int] = field(default_factory=list)
    all_lengths: list[int] = field(default_factory=list)
    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0


class FlowAggregator:
    """Groups raw packets into bidirectional flows and extracts 19 CIC-IDS2017 features."""

    def __init__(self, flow_timeout: float = 2.0, max_packets_per_flow: int = 30):
        self.flow_timeout = flow_timeout
        self.max_packets_per_flow = max_packets_per_flow
        self.active_flows: dict[tuple, FlowState] = {}

    def _make_key(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: int) -> tuple:
        ep1 = (src_ip, src_port)
        ep2 = (dst_ip, dst_port)
        return (ep1, ep2, proto) if ep1 <= ep2 else (ep2, ep1, proto)

    def add_packet(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
        payload_len: int,
        flags: str = "",
        timestamp: float | None = None,
    ) -> list[dict]:
        """Add one packet and return any completed flow records."""
        ts = timestamp if timestamp is not None else time.time()
        key = self._make_key(src_ip, dst_ip, src_port, dst_port, proto)

        if key not in self.active_flows:
            self.active_flows[key] = FlowState(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                first_ts=ts,
                last_ts=ts,
            )

        flow = self.active_flows[key]
        flow.last_ts = ts
        flow.timestamps.append(ts)
        flow.all_lengths.append(payload_len)

        # Forward = same direction as first packet in the flow
        if src_ip == flow.src_ip and src_port == flow.src_port:
            flow.fwd_lengths.append(payload_len)
        else:
            flow.bwd_lengths.append(payload_len)

        if "F" in flags:
            flow.fin_count += 1
        if "S" in flags:
            flow.syn_count += 1
        if "R" in flags:
            flow.rst_count += 1
        if "P" in flags:
            flow.psh_count += 1
        if "A" in flags:
            flow.ack_count += 1

        completed = []
        if len(flow.all_lengths) >= self.max_packets_per_flow:
            completed.append(self._finalize_flow(key))

        completed.extend(self.expire_flows(now=ts))
        return completed

    def add_scapy_packet(self, pkt) -> list[dict]:
        """Extract fields from a Scapy IP/TCP/UDP packet and add to aggregator."""
        from scapy.layers.inet import IP, TCP, UDP

        if IP not in pkt:
            return []

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        proto = int(pkt[IP].proto)
        src_port, dst_port, flags, payload_len = 0, 0, "", 0

        if TCP in pkt:
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
            payload_len = len(pkt[TCP].payload)
        elif UDP in pkt:
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
            payload_len = len(pkt[UDP].payload)
        else:
            payload_len = len(pkt[IP].payload)

        ts = float(getattr(pkt, "time", time.time()))
        return self.add_packet(src_ip, dst_ip, src_port, dst_port, proto, payload_len, flags, ts)

    def expire_flows(self, now: float | None = None) -> list[dict]:
        """Finalize flows that have been idle longer than flow_timeout."""
        current = now if now is not None else time.time()
        expired_keys = [
            k for k, f in self.active_flows.items()
            if (current - f.last_ts) >= self.flow_timeout
        ]
        return [self._finalize_flow(k) for k in expired_keys]

    def flush_all(self) -> list[dict]:
        """Finalize all remaining active flows."""
        keys = list(self.active_flows.keys())
        return [self._finalize_flow(k) for k in keys]

    def _finalize_flow(self, key: tuple) -> dict:
        flow = self.active_flows.pop(key)
        duration_sec = max(0.0, flow.last_ts - flow.first_ts)
        duration_us = duration_sec * 1_000_000.0

        total_fwd_pkts = len(flow.fwd_lengths)
        total_bwd_pkts = len(flow.bwd_lengths)
        total_fwd_bytes = sum(flow.fwd_lengths)
        total_bwd_bytes = sum(flow.bwd_lengths)
        total_bytes = total_fwd_bytes + total_bwd_bytes
        total_pkts = total_fwd_pkts + total_bwd_pkts

        # Avoid division by zero for single-packet / instant flows
        safe_sec = duration_sec if duration_sec > 1e-6 else 1e-6
        flow_bytes_s = total_bytes / safe_sec if total_pkts > 1 else 0.0
        flow_pkts_s = total_pkts / safe_sec if total_pkts > 1 else 0.0

        iats_us = [
            (flow.timestamps[i] - flow.timestamps[i - 1]) * 1_000_000.0
            for i in range(1, len(flow.timestamps))
        ]
        iat_mean = sum(iats_us) / len(iats_us) if iats_us else 0.0
        iat_max = max(iats_us) if iats_us else 0.0

        lengths = flow.all_lengths
        min_len = min(lengths) if lengths else 0
        max_len = max(lengths) if lengths else 0
        mean_len = sum(lengths) / len(lengths) if lengths else 0.0
        if len(lengths) > 1:
            variance = sum((x - mean_len) ** 2 for x in lengths) / (len(lengths) - 1)
            std_len = math.sqrt(variance)
        else:
            std_len = 0.0

        return {
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "features": {
                "Destination Port": flow.dst_port,
                "Flow Duration": duration_us,
                "Total Fwd Packets": total_fwd_pkts,
                "Total Backward Packets": total_bwd_pkts,
                "Total Length of Fwd Packets": total_fwd_bytes,
                "Total Length of Bwd Packets": total_bwd_bytes,
                "Flow Bytes/s": flow_bytes_s,
                "Flow Packets/s": flow_pkts_s,
                "Flow IAT Mean": iat_mean,
                "Flow IAT Max": iat_max,
                "Min Packet Length": min_len,
                "Max Packet Length": max_len,
                "Packet Length Mean": mean_len,
                "Packet Length Std": std_len,
                "FIN Flag Count": flow.fin_count,
                "SYN Flag Count": flow.syn_count,
                "RST Flag Count": flow.rst_count,
                "PSH Flag Count": flow.psh_count,
                "ACK Flag Count": flow.ack_count,
            },
        }