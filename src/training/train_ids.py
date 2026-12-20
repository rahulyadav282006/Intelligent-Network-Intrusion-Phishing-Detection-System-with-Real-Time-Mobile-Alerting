from pathlib import Path
import joblib
import pandas as pd
from imblearn.over_sampling import SMOTE
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = PROJECT_ROOT / "data" / "processed" / "ids_flows.csv"
MODELS_DIR = PROJECT_ROOT / "models"

LABEL_NAMES = {
    0: "Normal",
    1: "DDoS",
    2: "Port Scan",
    3: "Brute Force",
}


def evaluate_model(name: str, model, X_test, y_test) -> float:
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    macro_f1 = f1_score(y_test, preds, average="macro")
    target_names = [LABEL_NAMES[i] for i in sorted(LABEL_NAMES)]

    print(f"\n--- {name} Results ---")
    print(f"Accuracy  : {acc:.4f}")
    print(f"Macro F1  : {macro_f1:.4f}")
    print("\nPer-Class Report:")
    print(classification_report(y_test, preds, target_names=target_names, digits=4))
    print("Confusion Matrix (rows=Actual, cols=Predicted):")
    print(confusion_matrix(y_test, preds))
    return macro_f1


def main():
    print(f"Loading IDS dataset from: {DATA_PATH}")
    df = pd.read_csv(DATA_PATH)

    feature_names = [col for col in df.columns if col != "label"]
    X = df[feature_names]
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train samples (before SMOTE): {len(X_train)} | Test samples: {len(X_test)}")

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    print("Applying SMOTE on training set only...")
    smote = SMOTE(random_state=42)
    X_train_res, y_train_res = smote.fit_resample(X_train_scaled, y_train)
    print("Class counts after SMOTE:")
    print(pd.Series(y_train_res).value_counts().sort_index())

    print("\nTraining Random Forest...")
    rf_model = RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=-1)
    rf_model.fit(X_train_res, y_train_res)
    rf_f1 = evaluate_model("Random Forest", rf_model, X_test_scaled, y_test)

    print("\nTraining XGBoost...")
    xgb_model = XGBClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.1,
        objective="multi:softprob",
        num_class=4,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb_model.fit(X_train_res, y_train_res)
    xgb_f1 = evaluate_model("XGBoost", xgb_model, X_test_scaled, y_test)

    if xgb_f1 >= rf_f1:
        best_name, best_model = "XGBoost", xgb_model
    else:
        best_name, best_model = "Random Forest", rf_model

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, MODELS_DIR / "ids_model.joblib")
    joblib.dump(scaler, MODELS_DIR / "ids_scaler.joblib")
    joblib.dump(feature_names, MODELS_DIR / "ids_feature_names.joblib")
    joblib.dump(LABEL_NAMES, MODELS_DIR / "ids_label_names.joblib")

    print(f"\nSaved best IDS model ({best_name}) and scaler to: {MODELS_DIR}")


if __name__ == "__main__":
    main()