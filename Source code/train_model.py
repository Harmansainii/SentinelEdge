import pandas as pd
import json
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from features import extract_features, FEATURE_ORDER

def train():
    try:
        # Step 1
        df = pd.read_csv("sentineledge_dataset_full.csv")
        print(f"Loaded {len(df)} URLs")
        
        # Step 2
        extracted_data = []
        valid_indices = []
        for idx, row in df.iterrows():
            try:
                feats = extract_features(row['url'])
                extracted_data.append(feats)
                valid_indices.append(idx)
            except Exception as e:
                print(f"Warning: Failed to extract features for {row['url']}: {e}")
                
        features_df = pd.DataFrame(extracted_data)
        labels = df.loc[valid_indices, 'label'].values
        features_df['label'] = labels
        
        print(f"Features extracted: {len(features_df)} / {len(df)} URLs")
        phishing_count = sum(labels == 1)
        safe_count = sum(labels == 0)
        print(f"Phishing: {phishing_count} | Safe: {safe_count}")
        
        # Step 3
        X = features_df[FEATURE_ORDER]
        y = features_df['label']
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
        
        # Step 4
        model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")
        model.fit(X_train, y_train)
        
        # Step 5
        y_pred = model.predict(X_test)
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        
        print(f"Accuracy: {acc:.4f}, Precision: {prec:.4f}, Recall: {rec:.4f}, F1: {f1:.4f}")
        print(classification_report(y_test, y_pred))
        
        # Step 6
        joblib.dump(model, "model.pkl")
        print("Model saved as model.pkl")
        
        # Step 7
        importances = model.feature_importances_
        feature_importance = {f: float(imp) for f, imp in zip(FEATURE_ORDER, importances)}
        feature_importance = dict(sorted(feature_importance.items(), key=lambda item: item[1], reverse=True))
        
        with open("feature_importance.json", "w") as f:
            json.dump(feature_importance, f, indent=4)
            
        # Step 8
        metrics = {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "training_samples": len(X_train),
            "test_samples": len(X_test),
            "total_urls": len(features_df),
            "phishing_urls": int(phishing_count),
            "safe_urls": int(safe_count)
        }
        with open("metrics.json", "w") as f:
            json.dump(metrics, f, indent=4)
        print("Metrics saved as metrics.json")
        
        # Step 9
        print("Now run: streamlit run app.py")
        
    except Exception as e:
        print(f"Error during training: {e}")

if __name__ == "__main__":
    train()
