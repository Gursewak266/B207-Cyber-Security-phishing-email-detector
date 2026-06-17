import os
import sys
import subprocess

def run_cmd(args):
    print(f"Running: {' '.join(args)}")
    try:
        subprocess.run(args, check=True)
    except subprocess.CalledProcessError as e:
        print(f"Error executing command: {e}")
        sys.exit(1)

def main():
    print("========================================")
    print("PHISHING EMAIL DETECTOR SETUP")
    print("========================================")
    
    # 1. Check/Install dependencies
    print("\n[1/3] Installing python dependencies...")
    run_cmd([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
    
    # 2. Make necessary folders
    print("\n[2/3] Creating directory structure...")
    for folder in ["data", "models", "reports", "tests", "database"]:
        os.makedirs(folder, exist_ok=True)
        print(f"  Created directory: {folder}/")
        
    # 3. Train ML Model
    print("\n[3/3] Training the machine learning classifier...")
    if os.path.exists(os.path.join("data", "Phishing_Email.csv")):
        run_cmd([sys.executable, "train_model.py"])
    else:
        print("WARNING: 'data/Phishing_Email.csv' not found. Model training skipped.")
        print("Please place the CSV file in the 'data/' folder and run: python train_model.py")
        
    print("\n========================================")
    print("SETUP COMPLETED SUCCESSFULY!")
    print("========================================")
    print("To start the application, run:")
    print("  python app.py")
    print("========================================")

if __name__ == "__main__":
    main()
