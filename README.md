# PhishGuard – Phishing Website Detector

A Flask capstone project that checks a URL string for common phishing indicators.

## Features
- URL input and validation
- Rule-based checks for suspicious URL patterns
- Risk categories: High Risk, Suspicious, and Low Risk Indicators
- Explanation of each detected indicator
- Responsive HTML/CSS interface
- No external API key or paid service required

## Requirements
- Python 3.9 or later
- pip
- A modern web browser


Open http://127.0.0.1:5000 in your browser.

## Example test inputs
- `https://example.com` – expected to show few rule-based warning indicators.
- `http://secure-login-account-verify.example.com/signin?confirm=1` – expected to show multiple warning indicators.
- `https://bit.ly/sample` – expected to flag a URL shortener.


## Project structure
```text
Phishing_Website_Detector_Project/
├── app.py
├── detector.py
├── requirements.txt
├── README.md
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/main.js
├── screenshots/
└── tests/
    └── test_detector.py
```

## Run tests
```bash
python -m unittest discover -s tests -v
```


