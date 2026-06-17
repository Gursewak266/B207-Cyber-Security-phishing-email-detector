import os
import sys
import joblib
from database_manager import DatabaseManager
from preprocessing import clean_email_text
from feature_extraction import extract_features, get_suspicious_indicators
from reporting import generate_report, REPORT_PATH

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "tfidf_vectorizer.joblib")

# Global variables for models
model = None
vectorizer = None
db = DatabaseManager()

def load_models():
    """Load the trained machine learning model and TF-IDF vectoriser."""
    global model, vectorizer
    if not os.path.exists(MODEL_PATH) or not os.path.exists(VECTORIZER_PATH):
        print("\n[ERROR] Model files were not found.")
        print("Please run train_model.py first to train the classifier: python train_model.py\n")
        return False
    
    try:
        model = joblib.load(MODEL_PATH)
        vectorizer = joblib.load(VECTORIZER_PATH)
        return True
    except Exception as e:
        print(f"\n[ERROR] Failed to load model files: {e}\n")
        return False

def analyze_text(text: str) -> dict:
    """Analyze email text, predict phishing/safe, and return details."""
    # Preprocess
    cleaned_text = clean_email_text(text)
    
    # Feature extraction
    features = extract_features(text)
    
    # Vectorize
    vectorized_text = vectorizer.transform([cleaned_text])
    
    # Predict
    pred_class = model.predict(vectorized_text)[0]
    pred_prob = model.predict_proba(vectorized_text)[0]
    
    # Confidence score is the probability of the predicted class
    confidence = pred_prob[pred_class] * 100
    
    prediction_str = "Phishing Email" if pred_class == 1 else "Safe Email"
    
    # Prepare result structure
    result = {
        "email_text": text,
        "prediction": prediction_str,
        "confidence_score": confidence,
        **features
    }
    
    return result

def print_analysis_result(result: dict):
    """Format and display analysis results to screen."""
    print("\n" + "=" * 40)
    print("ANALYSIS RESULT")
    print("=" * 40)
    print(f"Prediction: {result['prediction']}")
    print(f"Confidence: {result['confidence_score']:.2f}%")
    
    # Get human-readable indicators
    indicators = get_suspicious_indicators(result["email_text"])
    print("\nSuspicious indicators:")
    if indicators:
        for ind in indicators:
            print(f"- {ind}")
    else:
        print("- None detected")
        
    print(f"\nEmail length: {result['email_length']} characters")
    print(f"Number of URLs: {result['url_count']}")
    print(f"Suspicious words: {result['suspicious_word_count']}")
    print("=" * 40)

def handle_analyze_email_input():
    """Menu option 1: Analyse entered email text."""
    if model is None or vectorizer is None:
        if not load_models():
            return
            
    print("\n--- Enter Email Text ---")
    print("Paste or type your email content below. Press Enter on an empty line when finished:")
    
    lines = []
    while True:
        try:
            line = input()
            if line == "":
                break
            lines.append(line)
        except KeyboardInterrupt:
            print("\nAnalysis cancelled.")
            return
            
    email_text = "\n".join(lines).strip()
    
    if not email_text:
        print("\n[ERROR] Email text cannot be empty.")
        return
        
    try:
        result = analyze_text(email_text)
        print_analysis_result(result)
        db.save_result(result)
        print("Result saved successfully.")
    except Exception as e:
        print(f"\n[ERROR] Analysis failed: {e}")

def handle_analyze_file():
    """Menu option 2: Analyse email from a file."""
    if model is None or vectorizer is None:
        if not load_models():
            return
            
    print("\n--- Analyze Email from File ---")
    file_path = input("Enter the email file path: ").strip()
    
    if not os.path.exists(file_path):
        print(f"\n[ERROR] The selected file does not exist: {file_path}")
        return
        
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            email_text = f.read().strip()
            
        if not email_text:
            print("\n[ERROR] File is empty.")
            return
            
        result = analyze_text(email_text)
        print_analysis_result(result)
        db.save_result(result)
        print("Result saved successfully.")
    except Exception as e:
        print(f"\n[ERROR] Failed to read or analyze file: {e}")

def handle_view_previous_results():
    """Menu option 3: View recent results from DB."""
    print("\n" + "=" * 40)
    print("RECENT ANALYSIS RESULTS (Last 10)")
    print("=" * 40)
    
    try:
        results = db.get_recent_results(limit=10)
        if not results:
            print("No records found in database.")
            return
            
        for r in results:
            print(f"ID: {r['analysis_id']}")
            print(f"Prediction: {r['prediction']}")
            print(f"Confidence: {r['confidence_score']:.2f}%")
            print(f"URLs: {r['url_count']}")
            print(f"Date: {r['analysed_at']}")
            print("-" * 20)
    except Exception as e:
        print(f"\n[ERROR] Could not query database: {e}")

def handle_view_detected_phishing():
    """Menu option 4: View only phishing attempts."""
    print("\n" + "=" * 40)
    print("DETECTED PHISHING EMAILS")
    print("=" * 40)
    
    try:
        results = db.get_phishing_results(limit=20)
        stats = db.get_statistics()
        print(f"Total phishing emails detected in database: {stats['phishing_count']}\n")
        
        if not results:
            print("No phishing records found.")
            return
            
        for i, r in enumerate(results, 1):
            print(f"{i}. Confidence: {r['confidence_score']:.2f}%")
            print(f"   URLs: {r['url_count']}")
            print(f"   Suspicious words: {r['suspicious_word_count']}")
            print(f"   Date: {r['analysed_at']}")
            print(f"   Excerpt: {r['email_text'][:60]}...")
            print("-" * 20)
    except Exception as e:
        print(f"\n[ERROR] Could not query database: {e}")

def handle_generate_report():
    """Menu option 5: Compile and write report to file."""
    try:
        total_records = db.get_all_results_count()
        if total_records == 0:
            print("\n[ERROR] No records in database. Please run some analyses first.")
            return
            
        report_text = generate_report(db)
        print(f"\nReport generated and saved to: {REPORT_PATH}")
        print("\nReport Preview:")
        # Print a short preview (first 15 lines)
        lines = report_text.split("\n")
        for line in lines[:15]:
            print(line)
        print("...\n[Full report saved to file]")
    except Exception as e:
        print(f"\n[ERROR] Failed to generate report: {e}")

def main_menu():
    """Main CLI execution loop."""
    # Try loading models at startup, but don't exit if missing (user can train model first)
    models_loaded = load_models()
    if not models_loaded:
        print("WARNING: Classifier is not trained yet. Option 1 & 2 will fail until you run 'train_model.py'.")
        
    while True:
        print("\n========================================")
        print("PHISHING EMAIL DETECTION SYSTEM")
        print("========================================")
        print("1. Analyse an email")
        print("2. Analyse an email from a text file")
        print("3. View previous analysis results")
        print("4. View detected phishing emails")
        print("5. Generate summary report")
        print("6. Exit")
        print("========================================")
        
        try:
            choice = input("Enter your choice: ").strip()
            if choice == "1":
                handle_analyze_email_input()
            elif choice == "2":
                handle_analyze_file()
            elif choice == "3":
                handle_view_previous_results()
            elif choice == "4":
                handle_view_detected_phishing()
            elif choice == "5":
                handle_generate_report()
            elif choice == "6":
                print("\nExiting. Thank you for using the Phishing Email Detector.")
                break
            else:
                print("\n[ERROR] Invalid choice. Please enter a number between 1 and 6.")
        except (KeyboardInterrupt, EOFError):
            print("\nExiting. Goodbye!")
            break

if __name__ == "__main__":
    main_menu()
