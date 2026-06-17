# Phishing Email Detector with Machine Learning

This project implements a local Phishing Email Detection system using Python, Scikit-Learn, and SQLite. It fulfills the requirements for the **Individual Project (Idea 1)**.

## Project Structure
```text
phishing_email_detector/
│
├── app.py                  # Main CLI application interface
├── train_model.py          # Preprocessing, training, evaluation, and serialization
├── preprocessing.py        # Text cleaning pipeline
├── feature_extraction.py   # Extraction of heuristic indicators (URLs, urgent words, etc.)
├── database_manager.py     # SQLite schema and query methods
├── reporting.py            # Summary report generation (plain text)
├── setup.py                # Environment bootstrapping & automated training script
├── requirements.txt        # PIP dependencies
├── README.md               # Documentation
│
├── data/
│   └── Phishing_Email.csv  # Dataset (Phishing/Safe Emails)
│
├── models/
│   ├── phishing_model.joblib       # Serialized Logistic Regression model
│   └── tfidf_vectorizer.joblib    # Serialized TF-IDF vectorizer
│
├── database/
│   └── phishing_results.db         # SQLite database storing analysis records
│
├── reports/
│   └── analysis_report.txt         # Generated text report
│
└── tests/
    └── test_application.py         # Unit tests
```

---

## Prerequisites
- Python 3.8 or higher installed.
- Ensure `data/Phishing_Email.csv` is present.

---

## Quick Start (Automated Setup)
To install dependencies, verify directories, and automatically train the classifier, run:
```bash
python setup.py
```

---

## Usage Instructions

### 1. Training the Model Manually
If you want to train or retrain the classifier manually, execute:
```bash
python train_model.py
```
This trains a Logistic Regression classifier on the dataset using TF-IDF text features, outputs the performance metrics (Accuracy, Precision, Recall, F1-Score, Confusion Matrix), and saves the serialized models in the `models/` directory.

### 2. Running the Interactive Application
To launch the command-line interface, execute:
```bash
python app.py
```
This opens an interactive CLI menu allowing you to:
1. **Analyse an email**: Paste raw email text directly to get instant classifications, confidence ratings, and list indicators.
2. **Analyse an email from a text file**: Supply a path to a `.txt` file containing email content.
3. **View previous analysis results**: View historical logs pulled from the SQLite database.
4. **View detected phishing emails**: Filter and display past analyses flagged as Phishing.
5. **Generate summary report**: Export a full statistical report to `reports/analysis_report.txt`.
6. **Exit**

### 3. Running Unit Tests
To verify implementation logic:
```bash
python -m unittest tests/test_application.py
```
