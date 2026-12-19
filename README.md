# PhishGuard – Phishing Website Detector

A beginner-friendly Flask capstone project that checks a URL string for common phishing indicators.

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

## Run locally

### Windows
```bash
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

### macOS / Linux
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser.

## Example test inputs
- `https://example.com` – expected to show few rule-based warning indicators.
- `http://secure-login-account-verify.example.com/signin?confirm=1` – expected to show multiple warning indicators.
- `https://bit.ly/sample` – expected to flag a URL shortener.

These examples are for testing the rules only. They are not real phishing verdicts.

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

## Important security and accuracy note
This is an educational heuristic demonstration. It does not open the submitted URL, check a live website, query threat-intelligence databases, or prove a site is safe. A low score is not a safety guarantee. Never enter credentials into an untrusted website.

## GitHub upload
1. Create or sign in to your GitHub account.
2. Select **New repository** and name it `phishguard-phishing-detector`.
3. Keep the repository Public if your instructor requires a public link.
4. Upload the project files and folders (or use Git commands below).
5. Copy the repository URL and paste it into the project report.

```bash
git init
git add .
git commit -m "Initial PhishGuard project"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/phishguard-phishing-detector.git
git push -u origin main
```
Replace `YOUR-USERNAME` with your GitHub username. Do not upload virtual environments, passwords, API keys, or private information.
