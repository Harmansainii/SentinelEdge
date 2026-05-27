import os
import sys
import pandas as pd
import subprocess

def main():
    print("Starting SentinelEdge Setup Verification...\n")
    
    required_files = [
        "sentineledge_dataset.csv",
        "features.py",
        "train_model.py",
        "model.py",
        "app.py"
    ]
    
    missing_files = []
    for f in required_files:
        if not os.path.exists(f):
            print(f"❌ MISSING: {f} — place this file in the same folder as your Python files")
            missing_files.append(f)
            
    if missing_files:
        print("\n════════════════════════════════")
        print("❌ SETUP INCOMPLETE")
        print("Fix the errors above then run:")
        print("   python run_check.py")
        print("again to verify.")
        print("════════════════════════════════")
        sys.exit(1)
        
    print("✅ All required files found. Ready to train.\n")
    
    try:
        df = pd.read_csv("sentineledge_dataset.csv")
        required_cols = ["url", "label", "type"]
        for col in required_cols:
            if col not in df.columns:
                print(f"❌ DATASET ERROR: Missing column '{col}'")
                sys.exit(1)
                
        total_rows = len(df)
        phishing_rows = len(df[df["label"] == 1])
        safe_rows = len(df[df["label"] == 0])
        
        print(f"✅ Dataset loaded: {total_rows} URLs")
        print(f"   Phishing: {phishing_rows} | Safe: {safe_rows}\n")
    except Exception as e:
        print(f"❌ DATASET ERROR: Failed to load sentineledge_dataset.csv: {e}")
        sys.exit(1)
        
    print("🚀 Starting model training...\n")
    result = subprocess.run([sys.executable, "train_model.py"], capture_output=True, text=True)
    
    if result.returncode != 0:
        print("❌ TRAINING FAILED!")
        print(result.stderr)
        print("\n════════════════════════════════")
        print("❌ SETUP INCOMPLETE")
        print("Fix the errors above then run:")
        print("   python run_check.py")
        print("again to verify.")
        print("════════════════════════════════")
        sys.exit(1)
        
    print("✅ Training complete!")
    
    output_files = [
        "model.pkl",
        "feature_importance.json",
        "metrics.json"
    ]
    
    all_outputs_present = True
    for out_f in output_files:
        if os.path.exists(out_f):
            print(f"✅ {out_f} saved")
        else:
            print(f"❌ MISSING OUTPUT: {out_f}")
            all_outputs_present = False
            
    if not all_outputs_present:
        print("\n════════════════════════════════")
        print("❌ SETUP INCOMPLETE")
        print("Fix the errors above then run:")
        print("   python run_check.py")
        print("again to verify.")
        print("════════════════════════════════")
        sys.exit(1)
        
    print("\n════════════════════════════════")
    print("✅ SETUP COMPLETE")
    print("Run this command to launch the app:")
    print("   streamlit run app.py")
    print("════════════════════════════════")

if __name__ == "__main__":
    main()
