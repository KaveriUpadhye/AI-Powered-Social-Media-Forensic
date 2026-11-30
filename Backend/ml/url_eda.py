
# ============================================================
# URL DETECTION - DATA CLEANING, EDA & FEATURE EXTRACTION
# File: url_eda.py
# ============================================================

import re
import math
import ipaddress
from pathlib import Path
from urllib.parse import urlparse
from collections import Counter

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns


# ============================================================
# 1. PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATASET_DIR = BASE_DIR / "dataset"
OUTPUT_DIR = BASE_DIR / "eda_results"

DATASET_DIR.mkdir(parents=True, exist_ok=True)
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Put your original CSV inside the dataset folder
INPUT_FILE = DATASET_DIR / "original_dataset.csv"

# Cleaned dataset will be saved here
OUTPUT_FILE = DATASET_DIR / "cleaned_url_dataset.csv"


# ============================================================
# 2. FEATURE EXTRACTION FUNCTION
# ============================================================

def extract_features(url):

    url = str(url).strip()

    # Add scheme if missing
    parsed = urlparse(url if "://" in url else "http://" + url)

    try:
        domain = parsed.hostname or ""
    except ValueError:
        domain = ""

    path = parsed.path or "/"

    # IP address detection
    has_ip = 0

    try:
        if domain:
            ipaddress.ip_address(domain)
            has_ip = 1
    except ValueError:
        has_ip = 0

    # Domain parts
    domain_parts = domain.split(".") if domain else []
    tld = domain_parts[-1] if len(domain_parts) > 1 else ""

    # URL entropy
    counts = Counter(url)

    entropy = (
        -sum(
            (count / len(url)) * math.log2(count / len(url))
            for count in counts.values()
        )
        if url else 0
    )

    # Numeric percentage
    numeric_percentage = (
        sum(char.isdigit() for char in url) / len(url) * 100
        if url else 0
    )

    # Suspicious file extension
    suspicious_extension = int(
        bool(
            re.search(
                r"\.(exe|zip|rar|apk|scr|bat|js|bin|msi|dll)(?:$|[?#])",
                url.lower()
            )
        )
    )

    # Extract all features
    features = {

        "url_length": len(url),

        "has_ip_address": has_ip,

        "dot_count": url.count("."),

        "https_flag": int(parsed.scheme.lower() == "https"),

        "url_entropy": entropy,

        "token_count": len(
            re.split(r"[./?=&_\-]", url)
        ),

        "subdomain_count": max(0, len(domain_parts) - 2),

        "query_param_count": (
            len(parsed.query.split("&"))
            if parsed.query else 0
        ),

        "tld_length": len(tld),

        "path_length": len(path),

        "has_hyphen_in_domain": int("-" in domain),

        "number_of_digits": sum(
            char.isdigit() for char in url
        ),

        "tld_popularity": int(
            tld.lower() in {"com", "org", "net", "edu", "gov"}
        ),

        "suspicious_file_extension": suspicious_extension,

        "domain_name_length": (
            len(domain_parts[-2])
            if len(domain_parts) >= 2
            else len(domain)
        ),

        "percentage_numeric_chars": numeric_percentage
    }

    return features


# ============================================================
# 3. FIND DATASET COLUMNS
# ============================================================

def find_column(df, possible_names):

    # Case-insensitive column matching
    column_map = {
        str(col).strip().lower(): col
        for col in df.columns
    }

    for name in possible_names:

        if name.lower() in column_map:
            return column_map[name.lower()]

    return None


# ============================================================
# 4. LABEL CLEANING
# ============================================================

def clean_labels(series):

    # Convert labels to lowercase strings for mapping
    labels = series.astype(str).str.strip().str.lower()

    # Common text label variations
    label_mapping = {

        "benign": 0,
        "legitimate": 0,
        "legit": 0,
        "safe": 0,
        "normal": 0,
        "good": 0,
        "0": 0,
        "0.0": 0,

        "phishing": 1,
        "malicious": 1,
        "malware": 1,
        "bad": 1,
        "unsafe": 1,
        "fraud": 1,
        "1": 1,
        "1.0": 1
    }

    mapped = labels.map(label_mapping)

    # Check for unknown label values
    unknown = labels[mapped.isna()].unique()

    if len(unknown) > 0:

        raise ValueError(
            f"Unknown label values found: {unknown}. "
            "Please check your dataset labels before continuing."
        )

    return mapped.astype(int)


# ============================================================
# 5. LOAD DATASET
# ============================================================

def load_dataset():

    print("\n" + "=" * 60)
    print("LOADING URL DATASET")
    print("=" * 60)

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"\nDataset not found!\n"
            f"Place your original CSV here:\n{INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    print("\nDataset loaded successfully!")

    print("\nDataset shape:")
    print(df.shape)

    print("\nColumn names:")
    print(df.columns.tolist())

    print("\nFirst 5 rows:")
    print(df.head())

    print("\nData types:")
    print(df.dtypes)

    return df


# ============================================================
# 6. INITIAL DATA ANALYSIS
# ============================================================

def initial_analysis(df):

    print("\n" + "=" * 60)
    print("INITIAL DATA ANALYSIS")
    print("=" * 60)

    print("\nDataset information:")
    print(df.info())

    print("\nMissing values:")
    print(df.isnull().sum())

    print("\nDuplicate rows:")
    print(df.duplicated().sum())

    print("\nStatistical description:")
    print(df.describe(include="all"))


# ============================================================
# 7. CLEAN DATASET
# ============================================================

def clean_dataset(df):

    print("\n" + "=" * 60)
    print("DATA CLEANING")
    print("=" * 60)

    df = df.copy()

    # Find URL column
    url_column = find_column(
        df,
        ["URL", "url", "website", "link", "uri"]
    )

    # Find label column
    label_column = find_column(
        df,
        ["ClassLabel", "label", "class", "target", "status"]
    )

    if url_column is None:

        raise ValueError(
            "URL column was not found. "
            f"Available columns: {df.columns.tolist()}"
        )

    if label_column is None:

        raise ValueError(
            "Label column was not found. "
            f"Available columns: {df.columns.tolist()}"
        )

    print(f"\nURL column found: {url_column}")
    print(f"Label column found: {label_column}")

    # Rename columns for consistent processing
    df = df.rename(
        columns={
            url_column: "URL",
            label_column: "ClassLabel"
        }
    )

    # Remove rows with missing URL or label
    before_missing = len(df)

    df = df.dropna(
        subset=["URL", "ClassLabel"]
    )

    print(
        "\nRows removed due to missing URL/label:",
        before_missing - len(df)
    )

    # Clean URL text
    df["URL"] = df["URL"].astype(str).str.strip()

    # Remove empty URLs
    before_empty = len(df)

    df = df[df["URL"] != ""]
    df = df[df["URL"].str.lower() != "nan"]

    print(
        "Empty URLs removed:",
        before_empty - len(df)
    )

    # Convert labels into 0 and 1
    df["ClassLabel"] = clean_labels(
        df["ClassLabel"]
    )

    # Remove exact duplicate rows
    before_duplicates = len(df)

    df = df.drop_duplicates()

    print(
        "Duplicate rows removed:",
        before_duplicates - len(df)
    )

    # Reset index
    df = df.reset_index(drop=True)

    print("\nCleaned dataset shape:")
    print(df.shape)

    print("\nCleaned label distribution:")
    print(df["ClassLabel"].value_counts())

    print("\nLabel meaning:")
    print("0 = Benign")
    print("1 = Phishing")

    return df


# ============================================================
# 8. EDA - LABEL DISTRIBUTION
# ============================================================

def plot_label_distribution(df):

    print("\nGenerating label distribution graph...")

    counts = df["ClassLabel"].value_counts().sort_index()

    labels = ["Benign", "Phishing"]

    plt.figure(figsize=(8, 5))

    plt.bar(
        labels,
        [counts.get(0, 0), counts.get(1, 0)]
    )

    plt.title("Benign vs Phishing URL Distribution")
    plt.xlabel("URL Class")
    plt.ylabel("Number of URLs")

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "label_distribution.png",
        dpi=300
    )

    plt.show()


# ============================================================
# 9. EDA - URL LENGTH DISTRIBUTION
# ============================================================

def plot_url_length(df):

    print("\nGenerating URL length graph...")

    url_lengths = df["URL"].str.len()

    plt.figure(figsize=(8, 5))

    sns.histplot(
        url_lengths,
        bins=50,
        kde=True
    )

    plt.title("URL Length Distribution")
    plt.xlabel("URL Length")
    plt.ylabel("Frequency")

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "url_length_distribution.png",
        dpi=300
    )

    plt.show()


# ============================================================
# 10. EDA - FEATURE CORRELATION
# ============================================================

def plot_correlation(df):

    print("\nGenerating feature correlation graph...")

    feature_df = pd.DataFrame(
        df["URL"].apply(extract_features).tolist()
    )

    feature_df["ClassLabel"] = df["ClassLabel"].values

    correlation = feature_df.corr(numeric_only=True)

    plt.figure(figsize=(14, 10))

    sns.heatmap(
        correlation,
        annot=True,
        cmap="coolwarm",
        fmt=".2f"
    )

    plt.title("URL Feature Correlation Heatmap")

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "feature_correlation.png",
        dpi=300
    )

    plt.show()


# ============================================================
# 11. EDA - URL LENGTH BY CLASS
# ============================================================

def plot_url_length_by_class(df):

    print("\nGenerating URL length by class graph...")

    temp_df = df.copy()

    temp_df["URL_Length"] = temp_df["URL"].str.len()

    temp_df["ClassName"] = temp_df["ClassLabel"].map(
        {
            0: "Benign",
            1: "Phishing"
        }
    )

    plt.figure(figsize=(8, 5))

    sns.boxplot(
        data=temp_df,
        x="ClassName",
        y="URL_Length"
    )

    plt.title("URL Length Comparison by Class")
    plt.xlabel("URL Class")
    plt.ylabel("URL Length")

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "url_length_by_class.png",
        dpi=300
    )

    plt.show()


# ============================================================
# 12. FEATURE EXTRACTION FOR ALL URLS
# ============================================================

def generate_features(df):

    print("\n" + "=" * 60)
    print("FEATURE EXTRACTION")
    print("=" * 60)

    feature_rows = []

    total = len(df)

    for index, url in enumerate(df["URL"], start=1):

        features = extract_features(url)

        feature_rows.append(features)

        if index % 10000 == 0:

            print(
                f"Processed {index}/{total} URLs"
            )

    features_df = pd.DataFrame(feature_rows)

    # Combine URL, extracted features and labels
    final_df = pd.concat(
        [
            df[["URL"]].reset_index(drop=True),
            features_df.reset_index(drop=True),
            df[["ClassLabel"]].reset_index(drop=True)
        ],
        axis=1
    )

    print("\nFeature extraction completed!")

    print("\nExtracted feature columns:")
    print(features_df.columns.tolist())

    print("\nFeature dataset shape:")
    print(final_df.shape)

    print("\nFeature dataset preview:")
    print(final_df.head())

    return final_df


# ============================================================
# 13. SAVE CLEANED FEATURE DATASET
# ============================================================

def save_dataset(df):

    print("\nSaving cleaned dataset...")

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\nDataset saved successfully!")

    print(f"\nFile location:\n{OUTPUT_FILE}")

    print("\nFinal dataset shape:")
    print(df.shape)


# ============================================================
# 14. MAIN EXECUTION
# ============================================================

def main():

    print("\n")
    print("=" * 60)
    print("URL DETECTION - DATA PREPROCESSING & EDA")
    print("=" * 60)

    # Step 1: Load original dataset
    df = load_dataset()

    # Step 2: Initial analysis
    initial_analysis(df)

    # Step 3: Clean dataset
    cleaned_df = clean_dataset(df)

    # Step 4: EDA graphs
    plot_label_distribution(cleaned_df)

    plot_url_length(cleaned_df)

    plot_url_length_by_class(cleaned_df)

    # Step 5: Extract features for correlation
    plot_correlation(cleaned_df)

    # Step 6: Extract features
    final_df = generate_features(cleaned_df)

    # Step 7: Save processed dataset
    save_dataset(final_df)

    print("\n" + "=" * 60)
    print("PREPROCESSING & EDA COMPLETED SUCCESSFULLY!")
    print("=" * 60)

    print("\nGenerated files:")

    print("1. cleaned_url_dataset.csv")

    print("2. label_distribution.png")

    print("3. url_length_distribution.png")

    print("4. url_length_by_class.png")

    print("5. feature_correlation.png")


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":

    main()
