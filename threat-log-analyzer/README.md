# ThreatScan — Cybersecurity Threat Log Analyzer

> BCA Final Year Project | Cybersecurity + Machine Learning

A web application that analyzes network log files using ML to detect threats like DoS attacks, port scans, brute force attempts, and privilege escalation.

---

## Tech Stack

| Layer | Tools |
|---|---|
| Backend | Python, Flask, Scikit-learn, Pandas |
| ML Models | Random Forest Classifier, Isolation Forest |
| Frontend | HTML, CSS, JavaScript, Chart.js |
| Dataset | NSL-KDD / Sample logs |

---

## Project Structure

```
threat-log-analyzer/
├── backend/
│   ├── app.py          ← Flask API server
│   ├── model.py        ← Train & save ML models
│   ├── analyzer.py     ← Log parsing & prediction
│   ├── rf_model.pkl    ← Saved Random Forest model
│   ├── iso_model.pkl   ← Saved Isolation Forest model
│   └── encoders.pkl    ← Saved label encoders
├── frontend/
│   ├── index.html      ← Upload page
│   └── dashboard.html  ← Results dashboard
├── data/
│   ├── sample_logs.csv     ← Sample dataset
│   └── generate_sample.py  ← Sample data generator
├── requirements.txt
└── README.md
```

---

## Setup & Run

### 1. Install Python packages
```bash
pip install -r requirements.txt
```

### 2. Train the ML model
```bash
python backend/model.py
```

### 3. Run the Flask server
```bash
python backend/app.py
```

### 4. Open in browser
```
http://localhost:5000
```

---

## Features

- Upload `.csv` / `.log` / `.txt` network log files
- Random Forest classifier detects 5 threat types:
  - **Normal** — regular traffic
  - **DoS** — denial of service flood
  - **Probe** — port scan / network reconnaissance
  - **R2L** — remote-to-local unauthorized access
  - **U2R** — privilege escalation (critical)
- Isolation Forest for anomaly detection
- Interactive dashboard with:
  - Doughnut chart (traffic classification)
  - Bar chart (severity breakdown)
  - Threat breakdown bars
  - Filterable threat table with confidence scores
- Demo mode (no file upload needed)

---

## Dataset

- Uses **NSL-KDD** dataset (improved version of KDD Cup 1999)
- Download: https://www.unb.ca/cic/datasets/nsl.html
- Replace `data/sample_logs.csv` with real dataset and retrain

---

## Author

**Deen** — BCA Final Year, Mohan Babu University  
Internship: Doneswari Technologies LLP (AI & ML)  
GitHub: github.com/deen4305
