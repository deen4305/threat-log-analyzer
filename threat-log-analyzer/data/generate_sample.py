import pandas as pd
import numpy as np
import random

random.seed(42)
np.random.seed(42)

protocols = ['tcp', 'udp', 'icmp']
services = ['http', 'ftp', 'ssh', 'smtp', 'dns', 'telnet', 'finger', 'pop3']
flags = ['SF', 'S0', 'REJ', 'RSTO', 'SH', 'OTH']
labels = ['normal'] * 60 + ['dos'] * 15 + ['probe'] * 10 + ['r2l'] * 10 + ['u2r'] * 5

rows = []
for i in range(200):
    label = random.choice(labels)
    row = {
        'duration': random.randint(0, 5000) if label == 'normal' else random.randint(0, 50),
        'protocol_type': random.choice(protocols),
        'service': random.choice(services),
        'flag': 'SF' if label == 'normal' else random.choice(flags),
        'src_bytes': random.randint(100, 50000) if label == 'normal' else random.randint(0, 500),
        'dst_bytes': random.randint(100, 50000) if label == 'normal' else random.randint(0, 200),
        'land': 0,
        'wrong_fragment': 0 if label == 'normal' else random.randint(0, 3),
        'urgent': 0,
        'hot': random.randint(0, 10),
        'num_failed_logins': 0 if label == 'normal' else random.randint(0, 5),
        'logged_in': 1 if label == 'normal' else random.randint(0, 1),
        'num_compromised': 0 if label == 'normal' else random.randint(0, 10),
        'count': random.randint(1, 512),
        'srv_count': random.randint(1, 512),
        'serror_rate': 0.0 if label == 'normal' else round(random.uniform(0.5, 1.0), 2),
        'rerror_rate': 0.0 if label == 'normal' else round(random.uniform(0.0, 0.5), 2),
        'same_srv_rate': round(random.uniform(0.8, 1.0), 2) if label == 'normal' else round(random.uniform(0.0, 0.5), 2),
        'diff_srv_rate': round(random.uniform(0.0, 0.1), 2) if label == 'normal' else round(random.uniform(0.3, 1.0), 2),
        'dst_host_count': random.randint(100, 255),
        'dst_host_srv_count': random.randint(100, 255),
        'label': label
    }
    rows.append(row)

df = pd.DataFrame(rows)
df.to_csv('/home/claude/threat-log-analyzer/data/sample_logs.csv', index=False)
print(f"Generated {len(df)} rows. Label distribution:")
print(df['label'].value_counts())
