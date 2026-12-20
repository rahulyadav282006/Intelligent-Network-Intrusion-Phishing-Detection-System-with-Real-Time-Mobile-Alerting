import sys
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

# Ensure project root is on sys.path so `from src...` always works
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.features.url_features import explain_url_risk, extract_url_features

DATA_PATH = PROJECT_ROOT / "data" / "processed" / "phishing_urls.csv"
MODELS_DIR = PROJECT_ROOT / "models"


def evaluate_model(name: str, model, X_test: pd.DataFrame, y_test: pd.Series) -> float:
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds)
    rec = recall_score(y_test, preds)
    f1 = f1_score(y_test, preds)
    cm = confusion_matrix(y_test, preds)

    print(f"\n--- {name} Results ---")
    print(f"Accuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1-Score : {f1:.4f}")
    print("Confusion Matrix [[TN, FP], [FN, TP]]:")
    print(cm)
    return f1


def main():
    print(f"Loading dataset from: {DATA_PATH}")
    df = pd.read_csv(DATA_PATH)

    print("Extracting 15 lexical features for each URL...")
    feature_rows = [extract_url_features(url) for url in df["url"]]
    X = pd.DataFrame(feature_rows)
    y = df["label"].astype(int)
    feature_names = list(X.columns)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train samples: {len(X_train)} | Test samples: {len(X_test)}")

    print("\nTraining Random Forest...")
    rf_model = RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=-1)
    rf_model.fit(X_train, y_train)
    rf_f1 = evaluate_model("Random Forest", rf_model, X_test, y_test)

    print("\nTraining XGBoost...")
    xgb_model = XGBClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.1,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb_model.fit(X_train, y_train)
    xgb_f1 = evaluate_model("XGBoost", xgb_model, X_test, y_test)

    if xgb_f1 >= rf_f1:
        best_name, best_model = "XGBoost", xgb_model
    else:
        best_name, best_model = "Random Forest", rf_model

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = MODELS_DIR / "phishing_model.joblib"
    cols_path = MODELS_DIR / "phishing_feature_names.joblib"
    joblib.dump(best_model, model_path)
    joblib.dump(feature_names, cols_path)

    print(f"\nSaved best model ({best_name}) to: {model_path}")

    # Quick sanity check on sample URLs
    sample_urls = [
        "https://www.google.com",
        "https://github.com/fastapi/fastapi",
        "https://en.wikipedia.org/wiki/Machine_learning",
        "https://docs.python.org/3/library/os.html",
        "http://192.168.1.50/paypal/login.php",
        "http://paypa1-secure.login.verify-account.xyz/update?id=1",
    ]
    print("\n--- Quick Sanity Check ---")
    for url in sample_urls:
        feats = extract_url_features(url)
        row_df = pd.DataFrame([feats])[feature_names]
        prob_phish = float(best_model.predict_proba(row_df)[0][1])
        pred_label = "PHISHING" if prob_phish >= 0.5 else "SAFE"
        reasons = explain_url_risk(feats)
        print(f"{pred_label} ({prob_phish:.2%}) -> {url}")
        if pred_label == "PHISHING" and reasons:
            print(f"   Reasons: {reasons}")


if __name__ == "__main__":
    main()