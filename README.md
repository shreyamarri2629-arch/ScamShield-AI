# ScamShield AI — Intelligent Digital Scam and Fraud Detection Assistant

> **Problem Statement:** PS05 – Digital Scam and Fraud Detection Assistant  
> **Domain:** Domain 3 – Fraud and Financial Inclusion  
> **Mode:** 100% Free & Offline (No paid AI APIs or API keys required)

---

## 1. Project Overview

**ScamShield AI** is a full-stack, cybersecurity-themed web application designed to help citizens, students, elders, and first-time digital banking users identify potentially fraudulent messages and suspicious links before they fall victim to scams.

Users can paste suspicious SMS, WhatsApp messages, emails, loan offers, job offers, or URLs and immediately receive:
- A transparent **Fraud Risk Score (0–100)**
- Risk category (**LOW**, **MEDIUM**, or **HIGH**)
- **Inline highlighted warning signs** inside the message
- **Safe URL structural breakdown** (links are **never** opened or executed)
- Clear explanations and actionable safety recommendations in **English**, **Kannada (ಕನ್ನಡ)**, and **Hindi (हिन्दी)**
- Privacy-safe **SQLite scan history** with automatic masking of sensitive digits/codes

---

## 2. The Problem & Our Solution

### Problem
Digital payment adoption across India has grown rapidly, alongside scams such as fake KYC alerts, OTP theft, UPI collect traps, "digital arrest" threats, instant loan fee frauds, Telegram task scams, and phishing lookalike URLs. Many vulnerable users struggle to interpret warning signs in English-only security tools.

### Solution
ScamShield AI delivers an accessible, zero-cost, offline fraud-risk assistant that:
1. Explains *why* a message or link looks risky using human-friendly scoring.
2. Translates explanations and safety tips into **English, Kannada, and Hindi** using offline dictionaries.
3. Respects user privacy by masking potential OTPs, card numbers, PINs, and emails before saving previews locally in SQLite.
4. Never visits or executes submitted URLs.
5. Uses a clean, pluggable architecture (`OptionalExternalAIProvider`) ready for optional future generative AI integration without pretending an API is connected today.

---

## 3. Features

- **Home Dashboard**: Cybersecurity-themed landing page, live local SQLite scan statistics, How It Works, key threats overview, and Indian Cyber Crime Helpline (**1930**) awareness banner.
- **Message Scanner**: Inspects SMS, WhatsApp, email, loan, and job messages for OTP/password requests, urgency, threats, fake prizes, suspicious loans, impersonation, KYC alerts, remote-access/APK lures, and embedded URLs. Highlights exact risky phrases safely.
- **URL Scanner**: Inspects raw IP hosts (IPv4/IPv6/decimal/hex), punycode (`xn--`), non-ASCII deceptive chars, URL shorteners, `@` credential tricks, unusual ports, risky TLDs, download extensions (`.apk`, `.exe`, etc.), excessive subdomains, and brand lookalikes — **without ever connecting to or opening the URL**.
- **Explainable Scoring Engine**: Combines weighted rules + NLP style signals + embedded URL score + optional offline `scikit-learn` TF-IDF & Logistic Regression classifier (blended transparently).
- **Regional Language Support**: Switch seamlessly between **English**, **Kannada (ಕನ್ನಡ)**, and **Hindi (हिन्दी)**.
- **Scan History (SQLite)**: Filter by Messages/URLs, view masked previews, risk scores, dates, delete single records, or clear all history.
- **Safety Awareness Guide**: Concise guide covering the most common Indian digital scams plus a 5-point verification checklist and **1930 / cybercrime.gov.in** reporting details.
- **One-Click Demo Samples**: Built-in fictional demo buttons make hackathon demonstrations fast and reliable.

---

## 4. Technology Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.x, Flask |
| Detection Engine | Regex + Weighted Rules + NLP Heuristics + `scikit-learn` (TF-IDF + LogisticRegression) |
| Frontend | HTML5, CSS3 (Responsive Dark Navy/Teal Theme), Vanilla JavaScript |
| Database | SQLite3 (parameterized queries) |
| Localization | Offline dictionaries (`en`, `kn`, `hi`) |
| Security | CSP headers, XSS-safe DOM rendering, CSRF header checks, input validation, credential masking |
| Testing | Python `unittest` + Flask test client |

---

## 5. Project Structure

```text
hackathon/
├── app.py                      # Main Flask application, routes, APIs & security headers
├── requirements.txt            # Python dependencies
├── README.md                   # Documentation
├── database/
│   ├── __init__.py
│   ├── db.py                   # SQLite CRUD, masking & parameterized queries
│   └── scamshield.db           # Auto-created local database
├── detection/
│   ├── __init__.py
│   ├── message_analyzer.py     # Rule-based + NLP message scanner & highlight spans
│   ├── url_analyzer.py         # Safe offline URL structural analyzer
│   ├── ml_classifier.py        # Optional offline scikit-learn TF-IDF + LogisticRegression
│   ├── ai_explainer.py         # Explainable scoring orchestrator + future AI interface
│   └── translations.py         # Offline English, Kannada & Hindi dictionaries
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── message_scanner.html
│   ├── url_scanner.html
│   ├── history.html
│   ├── awareness.html
│   └── error.html
├── static/
│   ├── css/style.css           # Responsive dark navy, blue & teal theme
│   ├── js/app.js               # XSS-safe, CSP-compliant UI logic & animated SVG gauge
│   └── images/
│       ├── logo.svg
│       └── hero-shield.svg
└── tests/
    ├── __init__.py
    └── test_scamshield.py      # Unit & integration tests
```

*(Note: any pre-existing unrelated files in the workspace such as `cyber.py` were intentionally left untouched.)*

---

## 6. Architecture Overview

```text
User Input (Message / URL)
        │
        ▼
Flask Validation & Security Layer (CSP, Size Limits, CSRF Check)
        │
        ├──► Message Analyzer (Rules + NLP Signals + Match Spans + Embedded URLs)
        ├──► URL Analyzer (Pure String Parsing — Never Visits Links)
        └──► Offline ML Classifier (Optional scikit-learn TF-IDF + LogisticRegression)
        │
        ▼
Explainable Scoring Engine (0–100 Score, LOW/MEDIUM/HIGH, Breakdown)
        │
        ├──► Offline Translation Engine (English / Kannada / Hindi)
        └──► Privacy-Safe SQLite Storage (Sensitive Data Masked)
```

---

## 7. Installation & Running on Windows 11 (VS Code)

1. Open the project folder in **VS Code**.
2. Open the integrated terminal (**Terminal → New Terminal**, PowerShell).
3. *(Optional but recommended)* Create and activate a virtual environment:
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
4. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
5. Run the application:
   ```powershell
   python app.py
   ```
6. Open your browser and visit:
   ```text
   http://127.0.0.1:5000
   ```

To stop the server, press `Ctrl + C` in the terminal.

---

## 8. Testing Instructions

Run the complete automated test suite:

```powershell
python -m unittest discover -s tests -v
```

What is tested:
- All HTML pages return `200` with security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`)
- High-risk scam detection (OTP/KYC, fake prize, instant loan, threats, embedded URLs)
- Low-risk legitimate messages (including defensive bank *"Never share your OTP"* messages!)
- URL structural checks (raw IP, port, punycode, `@` symbol, shorteners, brand lookalikes, `.apk` downloads, clean URLs)
- English, Kannada, and Hindi translation dictionary completeness and API switching
- Sensitive credential masking before SQLite insertion
- SQLite CRUD, filtering, and SQL-injection / XSS resilience

---

## 9. Security & Privacy Practices

- All SQLite queries use parameterized placeholders (`?`) to prevent SQL injection.
- User inputs are strictly validated for type and maximum length.
- Content Security Policy (`script-src 'self'`) prevents inline script injection.
- Frontend highlights and renders scan output exclusively with `textContent` / DOM creation (zero unsafe `innerHTML`).
- Potential OTPs, PINs, passwords, card/phone numbers, and email addresses are automatically masked before saving previews to SQLite.
- Submitted URLs are **never** opened, fetched, resolved, or executed.
- Random session secret generated automatically per run (or read from `SCAMSHIELD_SECRET_KEY`).

---

## 10. Honest Limitations & Future Enhancements

### Current Limitations
- ScamShield AI runs offline without live threat-intelligence feeds, WHOIS age checks, or real-time phishing blacklists.
- A **LOW** risk score does **not** guarantee that a message or link is safe — newly invented scams may bypass static rules.
- The included `scikit-learn` model is trained on a small, curated educational dataset (48 balanced examples) for demonstration purposes and is not a production-scale fraud model.
- Translations use offline phrase dictionaries covering core indicators, explanations, and UI labels rather than full free-form machine translation.

### Future Enhancements
- Train the ML classifier on larger, verified public spam/phishing datasets (e.g., SMS Spam Collection, PhishTank URLs) with cross-validation metrics.
- Integrate an optional external threat-intelligence API (Google Safe Browsing / VirusTotal) and/or plug in a custom `OptionalExternalAIProvider` LLM via environment variables.
- Add OCR support to scan screenshots of suspicious WhatsApp/SMS messages.
- Add additional regional languages (Tamil, Telugu, Malayalam, Marathi) and text-to-speech readout for improved accessibility.
- Build a browser extension or WhatsApp/Telegram bot integration.

---

## 11. Educational Disclaimer

ScamShield AI is an educational hackathon prototype created for **awareness and fraud prevention**. All risk scores are heuristic assessments — not guarantees of safety or legal proof of fraud. Never share real OTPs, passwords, CVV, PINs, or banking details anywhere. In India, report cyber financial fraud immediately at **Helpline 1930** or **https://cybercrime.gov.in**.
