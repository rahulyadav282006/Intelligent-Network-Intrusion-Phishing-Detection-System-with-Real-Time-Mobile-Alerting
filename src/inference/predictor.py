import sys
from pathlib import Path
import joblib
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.features.url_features import (
    explain_url_risk,
    extract_url_features,
    normalize_url,
)
from urllib.parse import urlparse

MODELS_DIR = PROJECT_ROOT / "models"
OPENPHISH_PATH = PROJECT_ROOT / "data" / "raw" / "openphish.txt"

TRUSTED_DOMAINS = {
    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "wikipedia.org",
    "python.org",
    "youtube.com",
    "linkedin.com",
    "stackoverflow.com",
    "paypal.com",
}


class ThreatPredictor:
    """Loads Phishing & IDS models once and runs fast predictions."""

    def __init__(self):
        self.phish_model = joblib.load(MODELS_DIR / "phishing_model.joblib")
        self.phish_features = joblib.load(MODELS_DIR / "phishing_feature_names.joblib")

        self.ids_model = joblib.load(MODELS_DIR / "ids_model.joblib")
        self.ids_scaler = joblib.load(MODELS_DIR / "ids_scaler.joblib")
        self.ids_features = joblib.load(MODELS_DIR / "ids_feature_names.joblib")
        self.ids_labels = joblib.load(MODELS_DIR / "ids_label_names.joblib")

        self.openphish_urls = set()
        if OPENPHISH_PATH.exists():
            lines = OPENPHISH_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
            self.openphish_urls = {line.strip().rstrip("/") for line in lines if line.strip()}

    def _is_trusted_domain(self, hostname: str, features: dict) -> bool:
        if not hostname or features["has_https"] == 0 or features["has_at_symbol"] == 1:
            return False
        return any(
            hostname == domain or hostname.endswith("." + domain)
            for domain in TRUSTED_DOMAINS
        )

    def predict_url(self, url: str) -> dict:
        clean_url = str(url).strip()
        features = extract_url_features(clean_url)
        reasons = explain_url_risk(features)

        # Layer 1A: Known OpenPhish Blacklist
        if clean_url.rstrip("/") in self.openphish_urls:
            return {
                "url": clean_url,
                "prediction": "Phishing",
                "confidence": 1.0,
                "detection_source": "OpenPhish Blacklist",
                "reasons": ["Exact URL matched active OpenPhish threat feed"] + reasons,
                "features": features,
            }

        # Layer 1B: Trusted Root Domain Allowlist (prevents github.com/login false alarms)
        hostname = (urlparse(normalize_url(clean_url)).hostname or "").lower()
        if self._is_trusted_domain(hostname, features):
            return {
                "url": clean_url,
                "prediction": "Safe",
                "confidence": 0.99,
                "detection_source": "Trusted Domain Allowlist",
                "reasons": [],
                "features": features,
            }
                # Layer 1C: Local development URLs without suspicious keywords
        if (
            hostname in {"localhost", "127.0.0.1", "::1"}
            and features["suspicious_keyword_count"] == 0
            and features["has_at_symbol"] == 0
        ):
            return {
                "url": clean_url,
                "prediction": "Safe",
                "confidence": 0.99,
                "detection_source": "Localhost Allowlist",
                "reasons": [],
                "features": features,
            }

        # Layer 2: XGBoost ML Model
        row_df = pd.DataFrame([features])[self.phish_features]
        prob_phish = float(self.phish_model.predict_proba(row_df)[0][1])
        is_phishing = prob_phish >= 0.5

        return {
            "url": clean_url,
            "prediction": "Phishing" if is_phishing else "Safe",
            "confidence": round(prob_phish if is_phishing else 1.0 - prob_phish, 4),
            "detection_source": "ML Model (XGBoost)",
            "reasons": reasons if is_phishing else [],
            "features": features,
        }

    def predict_flow(self, flow_features: dict) -> dict:
        row = {col: float(flow_features.get(col, 0.0)) for col in self.ids_features}
        row_df = pd.DataFrame([row])[self.ids_features]
        scaled = self.ids_scaler.transform(row_df)

        probs = self.ids_model.predict_proba(scaled)[0]
        pred_idx = int(probs.argmax())
        pred_label = self.ids_labels[pred_idx]

        return {
            "prediction": pred_label,
            "is_threat": pred_label != "Normal",
            "confidence": round(float(probs[pred_idx]), 4),
            "probabilities": {
                self.ids_labels[i]: round(float(probs[i]), 4)
                for i in range(len(probs))
            },
        }


if __name__ == "__main__":
    predictor = ThreatPredictor()

    print("--- URL Predictor Self-Test ---")
    test_urls = [
        "https://github.com/login",
        "http://github.com.evil.xyz/login",
        "https://www.amazon.in/dp/B09XS7JWHH",
        "http://paypa1-secure.login.verify-account.xyz/update?id=1",
    ]
    for u in test_urls:
        res = predictor.predict_url(u)
        print(f"{res['prediction']:8s} ({res['confidence']:.2%}) [{res['detection_source']}] -> {u}")
        if res["reasons"]:
            print("   Reasons:", res["reasons"])

    print("\n--- IDS Flow Predictor Self-Test ---")
    ids_sample = pd.read_csv(PROJECT_ROOT / "data" / "processed" / "ids_flows.csv").iloc[0]
    actual = predictor.ids_labels[int(ids_sample["label"])]
    flow_dict = ids_sample.drop(labels=["label"]).to_dict()
    ids_res = predictor.predict_flow(flow_dict)
    print(f"Actual: {actual} | Predicted: {ids_res['prediction']} ({ids_res['confidence']:.2%})")