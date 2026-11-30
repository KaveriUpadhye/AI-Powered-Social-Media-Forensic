
# ============================================================
# URL DETECTION - ML MODEL TRAINING
# File: url_train.py
# ============================================================

import pickle
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay
)


# ============================================================
# 1. PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DATASET_DIR = BASE_DIR / "dataset"

EDA_DIR = BASE_DIR / "eda_results"

MODEL_DIR = BASE_DIR

DATA_FILE = DATASET_DIR / "cleaned_url_dataset.csv"

MODEL_FILE = MODEL_DIR / "url_model.pkl"

RESULTS_DIR = BASE_DIR / "training_results"

RESULTS_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 2. FEATURES USED FOR TRAINING
# ============================================================

# https_flag is excluded due to strong label correlation
# observed in our earlier dataset investigation.

FEATURE_COLUMNS = [
    "url_length",
    "has_ip_address",
    "dot_count",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "tld_popularity",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars"
]


# ============================================================
# 3. LOAD DATASET
# ============================================================

def load_data():

    print("\n" + "=" * 60)
    print("LOADING CLEANED DATASET")
    print("=" * 60)

    if not DATA_FILE.exists():

        raise FileNotFoundError(
            f"\nCleaned dataset not found:\n{DATA_FILE}\n\n"
            "First run url_eda.py"
        )

    df = pd.read_csv(DATA_FILE)

    print("\nDataset loaded successfully!")

    print("Dataset shape:", df.shape)

    print("\nColumns:")
    print(df.columns.tolist())

    return df


# ============================================================
# 4. PREPARE FEATURES AND TARGET
# ============================================================

def prepare_data(df):

    print("\n" + "=" * 60)
    print("PREPARING TRAINING DATA")
    print("=" * 60)

    # Check all required features exist
    missing_features = [
        feature
        for feature in FEATURE_COLUMNS
        if feature not in df.columns
    ]

    if missing_features:

        raise ValueError(
            f"Missing features: {missing_features}"
        )

    if "ClassLabel" not in df.columns:

        raise ValueError(
            "ClassLabel column not found in dataset."
        )

    # Features
    X = df[FEATURE_COLUMNS].copy()

    # Target
    y = df["ClassLabel"].astype(int)

    # Handle any remaining missing feature values
    X = X.fillna(0)

    print("\nFeature shape:", X.shape)

    print("Target shape:", y.shape)

    print("\nClass distribution:")

    print(
        y.value_counts().sort_index().rename(
            {
                0: "Benign",
                1: "Phishing"
            }
        )
    )

    print("\nFeatures used:")

    for feature in FEATURE_COLUMNS:

        print("-", feature)

    return X, y


# ============================================================
# 5. TRAIN / TEST SPLIT
# ============================================================

def split_data(X, y):

    print("\n" + "=" * 60)
    print("TRAIN / TEST SPLIT")
    print("=" * 60)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\nTraining data:", X_train.shape)

    print("Testing data:", X_test.shape)

    print("\nTraining distribution:")

    print(y_train.value_counts())

    print("\nTesting distribution:")

    print(y_test.value_counts())

    return X_train, X_test, y_train, y_test


# ============================================================
# 6. TRAIN RANDOM FOREST MODEL
# ============================================================

def train_model(X_train, y_train):

    print("\n" + "=" * 60)
    print("TRAINING RANDOM FOREST")
    print("=" * 60)

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced"
    )

    model.fit(X_train, y_train)

    print("\nModel training completed!")

    return model


# ============================================================
# 7. EVALUATE MODEL
# ============================================================

def evaluate_model(model, X_test, y_test):

    print("\n" + "=" * 60)
    print("MODEL EVALUATION")
    print("=" * 60)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0
    )

    print("\nAccuracy:", round(accuracy * 100, 2), "%")

    print("Precision:", round(precision * 100, 2), "%")

    print("Recall:", round(recall * 100, 2), "%")

    print("F1 Score:", round(f1 * 100, 2), "%")

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Benign", "Phishing"],
            zero_division=0
        )
    )

    # Confusion matrix
    cm = confusion_matrix(
        y_test,
        predictions
    )

    print("\nConfusion Matrix:")

    print(cm)

    display = ConfusionMatrixDisplay(
        confusion_matrix=cm,
        display_labels=["Benign", "Phishing"]
    )

    display.plot()

    plt.title("URL Detection - Confusion Matrix")

    plt.tight_layout()

    plt.savefig(
        RESULTS_DIR / "confusion_matrix.png",
        dpi=300
    )

    plt.show()

    return predictions


# ============================================================
# 8. FEATURE IMPORTANCE
# ============================================================

def plot_feature_importance(model):

    print("\n" + "=" * 60)
    print("FEATURE IMPORTANCE")
    print("=" * 60)

    importance_df = pd.DataFrame(
        {
            "Feature": FEATURE_COLUMNS,
            "Importance": model.feature_importances_
        }
    )

    importance_df = importance_df.sort_values(
        by="Importance",
        ascending=False
    )

    print("\nFeature importance ranking:")

    print(importance_df)

    plt.figure(figsize=(10, 7))

    plt.barh(
        importance_df["Feature"],
        importance_df["Importance"]
    )

    plt.gca().invert_yaxis()

    plt.title("Random Forest Feature Importance")

    plt.xlabel("Importance")

    plt.ylabel("Feature")

    plt.tight_layout()

    plt.savefig(
        RESULTS_DIR / "feature_importance.png",
        dpi=300
    )

    plt.show()

    # Save feature importance table
    importance_df.to_csv(
        RESULTS_DIR / "feature_importance.csv",
        index=False
    )


# ============================================================
# 9. SAVE TRAINED MODEL
# ============================================================

def save_model(model):

    print("\n" + "=" * 60)
    print("SAVING TRAINED MODEL")
    print("=" * 60)

    # Save model together with exact feature order
    model_bundle = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "labels": {
            0: "Benign",
            1: "Phishing"
        }
    }

    with open(MODEL_FILE, "wb") as file:

        pickle.dump(
            model_bundle,
            file
        )

    print("\nModel saved successfully!")

    print(f"\nModel location:\n{MODEL_FILE}")


# ============================================================
# 10. MAIN
# ============================================================

def main():

    print("\n")
    print("=" * 60)
    print("URL DETECTION - MODEL TRAINING PIPELINE")
    print("=" * 60)

    # Step 1: Load dataset
    df = load_data()

    # Step 2: Prepare X and y
    X, y = prepare_data(df)

    # Step 3: Split data
    X_train, X_test, y_train, y_test = split_data(X, y)

    # Step 4: Train model
    model = train_model(X_train, y_train)

    # Step 5: Evaluate model
    evaluate_model(
        model,
        X_test,
        y_test
    )

    # Step 6: Feature importance
    plot_feature_importance(model)

    # Step 7: Save model
    save_model(model)

    print("\n" + "=" * 60)
    print("URL MODEL TRAINING COMPLETED!")
    print("=" * 60)

    print("\nGenerated files:")

    print("1. url_model.pkl")

    print("2. confusion_matrix.png")

    print("3. feature_importance.png")

    print("4. feature_importance.csv")


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":

    main()
