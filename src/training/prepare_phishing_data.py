import random
from pathlib import Path
import pandas as pd

RAW_PHIUSIIL = Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv")
RAW_OPENPHISH = Path("data/raw/openphish.txt")
OUTPUT_CSV = Path("data/processed/phishing_urls.csv")

SAFE_WORDS = [
    "docs", "blog", "wiki", "projects", "articles", "news", "products",
    "courses", "guide", "research", "python", "cloud", "data", "tech",
    "overview", "reference", "science", "about", "faq", "help", "ai",
    "fastapi", "tutorial", "library", "explore", "catalog", "papers",
    "machine_learning", "computer_science", "web-development", "open-source",
]


def make_varied_benign_paths(safe_urls: pd.Series) -> list[str]:
    rng = random.Random(42)
    normal_subs = ["docs.", "en.", "blog.", "help."]
    augmented = []
    for i, url in enumerate(safe_urls):
        base = str(url).strip().rstrip("/")
        if i % 2 == 0:
            base = base.replace("https://www.", "https://", 1)
            if i % 6 == 0:
                base = base.replace("https://", f"https://{rng.choice(normal_subs)}", 1)

        depth = rng.choice([1, 2, 2, 3])
        segments = rng.sample(SAFE_WORDS, k=depth)
        path = "/" + "/".join(segments)

        if i % 5 == 0:
            path += ".html"
        elif i % 7 == 0:
            path += f"?page={rng.randint(1, 20)}"

        augmented.append(base + path)
    return augmented


def main():
    if not RAW_PHIUSIIL.exists():
        raise FileNotFoundError(f"Missing dataset file: {RAW_PHIUSIIL}")

    print("Reading local PhiUSIIL CSV (only URL and label columns)...")
    df = pd.read_csv(RAW_PHIUSIIL, usecols=["URL", "label"])
    df = df.rename(columns={"URL": "url"}).dropna(subset=["url", "label"])

    # In PhiUSIIL: 1 = Legitimate, 0 = Phishing -> Flip to 0 = Safe, 1 = Phishing
    df["label"] = df["label"].map({1: 0, 0: 1})
    df = df.dropna(subset=["label"]).copy()
    df["label"] = df["label"].astype(int)

    safe_pool = df[df["label"] == 0].sample(n=15000, random_state=42)
    safe_base = safe_pool.iloc[:9000].copy()
    safe_deep = pd.DataFrame({
        "url": make_varied_benign_paths(safe_pool.iloc[9000:]["url"]),
        "label": 0,
    })

    phish_df = df[df["label"] == 1].sample(n=14500, random_state=42)
    frames = [safe_base, safe_deep, phish_df]

    # Add fresh active phishing URLs from OpenPhish
    if RAW_OPENPHISH.exists():
        openphish_urls = [
            line.strip()
            for line in RAW_OPENPHISH.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip()
        ]
        openphish_df = pd.DataFrame({"url": openphish_urls, "label": 1})
        frames.append(openphish_df)
        print(f"Added {len(openphish_df)} live URLs from OpenPhish.")

    combined = pd.concat(frames, ignore_index=True)
    combined["url"] = combined["url"].astype(str).str.strip()
    combined = combined[combined["url"] != ""]
    combined = combined.drop_duplicates(subset=["url"])
    combined = combined.sample(frac=1.0, random_state=42).reset_index(drop=True)

    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(OUTPUT_CSV, index=False)

    print(f"Saved clean dataset to: {OUTPUT_CSV}")
    print("Total rows:", len(combined))
    print("Label counts (0=Safe, 1=Phishing):")
    print(combined["label"].value_counts())


if __name__ == "__main__":
    main()