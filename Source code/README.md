# 🛡️ SentinelEdge
**Real-Time Human-Centric Phishing Threat Detection**

Track: Cyber Threat Awareness & Prevention

## About
SentinelEdge uses a 3-layer detection approach —
fuzzy hashing, ML classification, and heuristic
rule engine — to detect phishing URLs in real time.

## Setup

pip install -r requirements.txt
python train_model.py
streamlit run app.py

## Files
- features.py       — 15-signal URL feature extractor
- fuzzy_matcher.py  — ssdeep fuzzy hash matching
- train_model.py    — ML model training on real dataset
- model.py          — 3-layer prediction engine
- checks.py         — live SSL + WHOIS checks
- database.py       — SQLite scan history
- explainer.py      — plain-English AI explanations
- app.py            — 4-tab Streamlit application

## Dataset
sentineledge_dataset.csv — 500 real URLs
(250 phishing, 250 safe), balanced dataset.

## Demo URLs
DANGER: http://secure-login.payp4l.tk/verify/account
SAFE:   https://www.google.com
