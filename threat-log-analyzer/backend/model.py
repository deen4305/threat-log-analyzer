import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib
import os

FEATURES = [
    'duration', 'protocol_type', 'service', 'flag',
    'src_bytes', 'dst_bytes', 'land', 'wrong_fragment', 'urgent',
    'hot', 'num_failed_logins', 'logged_in', 'num_compromised',
    'count', 'srv_count', 'serror_rate', 'rerror_rate',
    'same_srv_rate', 'diff_srv_rate', 'dst_host_count', 'dst_host_srv_count'
]

LABEL_COL = 'label'

encoders = {}

def encode_categoricals(df, fit=True):
    df = df.copy()
    cat_cols = ['protocol_type', 'service', 'flag']
    for col in cat_cols:
        if col not in df.columns:
            df[col] = 'unknown'
        if fit:
            le = LabelEncoder()
            df[col] = le.fit_transform(df[col].astype(str))
            encoders[col] = le
        else:
            le = encoders.get(col)
            if le:
                df[col] = df[col].astype(str).apply(
                    lambda x: le.transform([x])[0] if x in le.classes_ else 0
                )
            else:
                df[col] = 0
    return df

def train_model(data_path):
    print(f"Loading data from {data_path}...")
    df = pd.read_csv(data_path)

    for col in FEATURES:
        if col not in df.columns:
            df[col] = 0

    df = encode_categoricals(df, fit=True)

    X = df[FEATURES]
    y = df[LABEL_COL]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("Training Random Forest classifier...")
    clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nAccuracy: {acc:.2%}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))

    print("Training Isolation Forest for anomaly detection...")
    iso = IsolationForest(contamination=0.2, random_state=42)
    iso.fit(X_train)

    model_dir = os.path.dirname(os.path.abspath(__file__))
    joblib.dump(clf, os.path.join(model_dir, 'rf_model.pkl'))
    joblib.dump(iso, os.path.join(model_dir, 'iso_model.pkl'))
    joblib.dump(encoders, os.path.join(model_dir, 'encoders.pkl'))

    print("\nModels saved: rf_model.pkl, iso_model.pkl, encoders.pkl")
    return acc

if __name__ == '__main__':
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_path = os.path.join(base, 'data', 'sample_logs.csv')
    train_model(data_path)
