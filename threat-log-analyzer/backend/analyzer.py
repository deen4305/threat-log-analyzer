import pandas as pd
import numpy as np
import joblib
import os

BASE = os.path.dirname(os.path.abspath(__file__))

FEATURES = [
    'duration', 'protocol_type', 'service', 'flag',
    'src_bytes', 'dst_bytes', 'land', 'wrong_fragment', 'urgent',
    'hot', 'num_failed_logins', 'logged_in', 'num_compromised',
    'count', 'srv_count', 'serror_rate', 'rerror_rate',
    'same_srv_rate', 'diff_srv_rate', 'dst_host_count', 'dst_host_srv_count'
]

SEVERITY_MAP = {
    'normal': {'severity': 'Normal', 'level': 0, 'color': 'green'},
    'dos':    {'severity': 'High',   'level': 3, 'color': 'red'},
    'probe':  {'severity': 'Medium', 'level': 2, 'color': 'orange'},
    'r2l':    {'severity': 'High',   'level': 3, 'color': 'red'},
    'u2r':    {'severity': 'Critical','level': 4, 'color': 'darkred'},
}

THREAT_DESC = {
    'normal': 'Regular network traffic — no threat detected.',
    'dos':    'Denial of Service attack — system flooded with requests.',
    'probe':  'Network probe/port scan — attacker mapping the network.',
    'r2l':    'Remote-to-Local attack — unauthorized access attempt from remote machine.',
    'u2r':    'User-to-Root attack — privilege escalation attempt detected.',
}

def load_models():
    clf = joblib.load(os.path.join(BASE, 'rf_model.pkl'))
    iso = joblib.load(os.path.join(BASE, 'iso_model.pkl'))
    encoders = joblib.load(os.path.join(BASE, 'encoders.pkl'))
    return clf, iso, encoders

def encode_df(df, encoders):
    df = df.copy()
    cat_cols = ['protocol_type', 'service', 'flag']
    for col in cat_cols:
        le = encoders.get(col)
        if le and col in df.columns:
            df[col] = df[col].astype(str).apply(
                lambda x: int(le.transform([x])[0]) if x in le.classes_ else 0
            )
        else:
            df[col] = 0
    return df

def analyze_file(filepath):
    try:
        df = pd.read_csv(filepath)
    except Exception as e:
        return {'error': f'Could not read file: {str(e)}'}

    for col in FEATURES:
        if col not in df.columns:
            df[col] = 0

    clf, iso, encoders = load_models()
    df_enc = encode_df(df, encoders)

    X = df_enc[FEATURES].fillna(0)

    predictions = clf.predict(X)
    probabilities = clf.predict_proba(X)
    confidence = np.max(probabilities, axis=1)
    anomaly_scores = iso.decision_function(X)
    anomaly_flags = iso.predict(X)

    results = []
    for i, (pred, conf, anom_score, anom_flag) in enumerate(
        zip(predictions, confidence, anomaly_scores, anomaly_flags)
    ):
        meta = SEVERITY_MAP.get(pred, SEVERITY_MAP['normal'])
        row_data = df.iloc[i].to_dict()
        results.append({
            'row': i + 1,
            'protocol': str(row_data.get('protocol_type', 'N/A')),
            'service': str(row_data.get('service', 'N/A')),
            'src_bytes': int(row_data.get('src_bytes', 0)),
            'dst_bytes': int(row_data.get('dst_bytes', 0)),
            'flag': str(row_data.get('flag', 'N/A')),
            'prediction': pred,
            'severity': meta['severity'],
            'severity_level': meta['level'],
            'color': meta['color'],
            'confidence': round(float(conf) * 100, 1),
            'anomaly': bool(anom_flag == -1),
            'anomaly_score': round(float(anom_score), 4),
            'description': THREAT_DESC.get(pred, ''),
        })

    label_counts = pd.Series(predictions).value_counts().to_dict()
    severity_counts = {'Normal': 0, 'Medium': 0, 'High': 0, 'Critical': 0}
    for r in results:
        s = r['severity']
        if s in severity_counts:
            severity_counts[s] += 1

    total = len(results)
    threats = total - label_counts.get('normal', 0)

    summary = {
        'total_logs': total,
        'total_threats': threats,
        'normal': int(label_counts.get('normal', 0)),
        'dos': int(label_counts.get('dos', 0)),
        'probe': int(label_counts.get('probe', 0)),
        'r2l': int(label_counts.get('r2l', 0)),
        'u2r': int(label_counts.get('u2r', 0)),
        'anomalies': int(sum(1 for r in results if r['anomaly'])),
        'severity_counts': severity_counts,
        'threat_percentage': round(threats / total * 100, 1) if total else 0,
    }

    top_threats = sorted(
        [r for r in results if r['prediction'] != 'normal'],
        key=lambda x: x['severity_level'],
        reverse=True
    )[:50]

    return {
        'summary': summary,
        'results': results[:200],
        'top_threats': top_threats,
    }
