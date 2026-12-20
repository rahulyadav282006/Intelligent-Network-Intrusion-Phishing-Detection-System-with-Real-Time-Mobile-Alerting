from pathlib import Path
import numpy as np
import pandas as pd

RAW_DIR = Path("data/raw/cicids2017")
OUTPUT_CSV = Path("data/processed/ids_flows.csv")

# 19 flow features that match live Scapy flow extraction
SELECTED_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Max",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
]

LABEL_MAP = {
    "BENIGN": 0,
    "DDoS": 1,
    "PortScan": 2,
    "FTP-Patator": 3,
    "SSH-Patator": 3,
}


def load_and_clean(csv_path: Path) -> pd.DataFrame:
    print(f"Loading {csv_path.name}...")
    needed_cols = set(SELECTED_FEATURES + ["Label"])
    df = pd.read_csv(csv_path, usecols=lambda c: c.strip() in needed_cols)
    df.columns = df.columns.str.strip()

    df["Label"] = df["Label"].astype(str).str.strip()
    df["label"] = df["Label"].map(LABEL_MAP)
    df = df.dropna(subset=["label"]).copy()
    df["label"] = df["label"].astype(int)
    df = df.drop(columns=["Label"])

    # Replace Infinity with NaN and drop invalid rows
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    df = df[df["Flow Duration"] >= 0]
    return df


def main():
    ddos_df = load_and_clean(RAW_DIR / "Friday-DDos.csv")
    port_df = load_and_clean(RAW_DIR / "Friday-PortScan.csv")
    brute_df = load_and_clean(RAW_DIR / "Tuesday-BruteForce.csv")

    # Balanced sampling across classes
    normal_samples = pd.concat(
        [
            ddos_df[ddos_df["label"] == 0].sample(n=6000, random_state=42),
            port_df[port_df["label"] == 0].sample(n=6000, random_state=42),
            brute_df[brute_df["label"] == 0].sample(n=8000, random_state=42),
        ],
        ignore_index=True,
    )
    ddos_samples = ddos_df[ddos_df["label"] == 1].sample(n=15000, random_state=42)
    port_samples = port_df[port_df["label"] == 2].sample(n=15000, random_state=42)
    brute_samples = brute_df[brute_df["label"] == 3].copy()

    combined = pd.concat(
        [normal_samples, ddos_samples, port_samples, brute_samples],
        ignore_index=True,
    )
    combined = combined[SELECTED_FEATURES + ["label"]]
    combined = combined.sample(frac=1.0, random_state=42).reset_index(drop=True)

    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(OUTPUT_CSV, index=False)

    print(f"\nSaved clean IDS dataset to: {OUTPUT_CSV}")
    print("Total rows:", len(combined))
    print("Class counts (0=Normal, 1=DDoS, 2=Port Scan, 3=Brute Force):")
    print(combined["label"].value_counts().sort_index())


if __name__ == "__main__":
    main()