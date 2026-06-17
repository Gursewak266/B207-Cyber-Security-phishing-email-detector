import os
import sys
import warnings

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from preprocessing import preprocess_for_training

# Suppress convergence warnings for cleaner output
warnings.filterwarnings("ignore", category=UserWarning)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "data", "Phishing_Email.csv")
MODEL_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "tfidf_vectorizer.joblib")


def load_and_prepare_data(data_path: str) -> pd.DataFrame:
    """
    Load the CSV, drop the unnamed index column, remove missing
    and duplicate rows, and add a numeric label column.

    Parameters
    ----------
    data_path : str
        Path to Phishing_Email.csv.

    Returns
    -------
    pd.DataFrame
        Cleaned DataFrame with columns: Email Text, Email Type, label.
    """
    print("=" * 50)
    print("PHISHING EMAIL DETECTION – MODEL TRAINING")
    print("=" * 50)
    print()

    if not os.path.exists(data_path):
        print(f"ERROR: Dataset not found at {data_path}")
        print("Please place Phishing_Email.csv in the data/ folder.")
        sys.exit(1)

    print(f"Loading dataset from: {data_path}")
    df = pd.read_csv(data_path)

    # Drop unnamed index column if present
    df = df.loc[:, ~df.columns.str.contains("^Unnamed")]
    print(f"  Raw records: {len(df)}")

    # Keep only the two required columns
    df = df[["Email Text", "Email Type"]]

    # Drop missing values
    df = df.dropna()
    print(f"  After removing NaN: {len(df)}")

    # Drop duplicates
    df = df.drop_duplicates()
    print(f"  After removing duplicates: {len(df)}")

    # Map labels
    df["label"] = df["Email Type"].map({
        "Safe Email": 0,
        "Phishing Email": 1,
    })

    # Verify mapping
    unmapped = df["label"].isna().sum()
    if unmapped > 0:
        print(f"  WARNING: {unmapped} rows could not be labelled – dropping.")
        df = df.dropna(subset=["label"])

    df["label"] = df["label"].astype(int)

    print()
    print("Class distribution:")
    for label_name, count in df["Email Type"].value_counts().items():
        print(f"  {label_name}: {count}")
    print()

    return df


def train_model():
    """Full training pipeline: load → preprocess → vectorise → train → evaluate → save."""

    # 1. Load data
    df = load_and_prepare_data(DATA_PATH)

    # 2. Preprocess email text
    print("Preprocessing email text ...")
    df["cleaned_text"] = df["Email Text"].apply(preprocess_for_training)
    print("  Done.")
    print()

    # 3. Split into training and testing sets (80/20)
    X_train, X_test, y_train, y_test = train_test_split(
        df["cleaned_text"],
        df["label"],
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )
    print(f"Training set size: {len(X_train)}")
    print(f"Testing  set size: {len(X_test)}")
    print()

    # 4. TF-IDF vectorisation
    print("Applying TF-IDF vectorisation ...")
    tfidf = TfidfVectorizer(
        max_features=10000,
        stop_words="english",
        ngram_range=(1, 2),      # unigrams + bigrams
        min_df=2,
        max_df=0.95,
    )
    X_train_tfidf = tfidf.fit_transform(X_train)
    X_test_tfidf = tfidf.transform(X_test)
    print(f"  Vocabulary size: {len(tfidf.vocabulary_)}")
    print()

    # 5. Train Logistic Regression
    print("Training Logistic Regression classifier ...")
    model = LogisticRegression(
        max_iter=1000,
        random_state=42,
        C=1.0,
        solver="lbfgs",
    )
    model.fit(X_train_tfidf, y_train)
    print("  Training complete.")
    print()

    # 6. Evaluate
    y_pred = model.predict(X_test_tfidf)

    accuracy  = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall    = recall_score(y_test, y_pred)
    f1        = f1_score(y_test, y_pred)

    print("=" * 50)
    print("MODEL EVALUATION RESULTS")
    print("=" * 50)
    print(f"  Accuracy : {accuracy  * 100:.2f}%")
    print(f"  Precision: {precision * 100:.2f}%")
    print(f"  Recall   : {recall    * 100:.2f}%")
    print(f"  F1-score : {f1        * 100:.2f}%")
    print()

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)
    print("Confusion Matrix:")
    print(f"  {cm}")
    print()
    print(f"  True Negatives  (Safe correctly identified) : {cm[0][0]}")
    print(f"  False Positives (Safe misclassified)        : {cm[0][1]}")
    print(f"  False Negatives (Phishing missed)           : {cm[1][0]}")
    print(f"  True Positives  (Phishing correctly caught) : {cm[1][1]}")
    print()

    # Full classification report
    print("Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe Email", "Phishing Email"]))

    # 7. Save model and vectoriser
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(tfidf, VECTORIZER_PATH)
    print(f"Model saved to     : {MODEL_PATH}")
    print(f"Vectoriser saved to: {VECTORIZER_PATH}")
    print()
    print("Training pipeline complete. You can now run:  python app.py")
    print("=" * 50)


if __name__ == "__main__":
    train_model()
