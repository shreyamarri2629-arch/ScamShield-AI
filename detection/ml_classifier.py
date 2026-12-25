"""Optional offline scikit-learn text classifier for ScamShield AI.

Uses TF-IDF + Logistic Regression trained locally in memory on a curated
educational dataset of legitimate and scam-like SMS/WhatsApp/email examples.
If scikit-learn is not installed, gracefully disables ML scoring and lets
the rule-based + NLP engine run cleanly on its own.

HONESTY NOTE:
This is a lightweight local educational classifier trained on sample examples —
NOT a paid cloud LLM or real-time threat-intelligence model.
"""

from typing import Dict, Any, List, Tuple

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    SKLEARN_AVAILABLE = True
except ImportError:  # pragma: no cover
    SKLEARN_AVAILABLE = False

# Balanced educational dataset (1 = scam/phishing-like, 0 = legitimate)
TRAINING_DATA: List[Tuple[str, int]] = [
    # Scam / fraudulent examples
    ("URGENT! Your SBI KYC has expired. Click http://sbi-kyc-verify.xyz to update within 2 hours or account will be blocked.", 1),
    ("Congratulations! You have won Rs 25,00,000 in KBC lucky draw. Share your OTP and bank details to claim prize.", 1),
    ("Dear customer your HDFC account is suspended due to suspicious activity. Verify password at http://bit.ly/hdfc-fix", 1),
    ("Instant loan approved up to 5 lakh with no documents required and zero CIBIL. Pay Rs 1999 processing fee now.", 1),
    ("Part time job work from home earn Rs 3000 to Rs 8000 daily by liking YouTube videos. Join telegram task.", 1),
    ("Final warning! Your electricity connection will be disconnected tonight at 9 PM. Call officer immediately.", 1),
    ("Police digital arrest warrant issued against your Aadhaar number. Transfer funds immediately for verification.", 1),
    ("Download AnyDesk app and share the 9 digit code so bank support can process your pending refund.", 1),
    ("Your SIM card will be blocked within 24 hours. Complete e-KYC verification using this link now.", 1),
    ("Approve the UPI collect request of Rs 4999 to receive your cashback reward immediately.", 1),
    ("Double your money in 7 days with guaranteed crypto profit. Limited seats join now!", 1),
    ("Free iPhone 15 gift winner! Pay small delivery charge via QR code to claim your prize today.", 1),
    ("Income tax refund approved. Click here to enter your card number, CVV, and ATM PIN.", 1),
    ("Dear user your PAN card is not linked. Update now or pay Rs 10000 penalty immediately.", 1),
    ("Install verification.apk from this link to unlock your frozen wallet account.", 1),
    ("Wrong transfer sent to your UPI by mistake. Please return Rs 15000 immediately to this number.", 1),
    ("Guaranteed personal loan approval in 5 minutes without collateral. Send advance registration fee.", 1),
    ("Your FedEx parcel containing illegal items is seized by customs. Contact officer urgently.", 1),
    ("Share your 6 digit OTP right now to stop an unauthorized transaction of Rs 49,999.", 1),
    ("Hot stock tip with 100 percent guaranteed daily returns. Deposit Rs 10000 in USDT wallet.", 1),
    ("Your Netflix payment failed. Update login credentials immediately at http://netflix-secure.top/login", 1),
    ("Congratulations you are selected for government subsidy bonus. Claim free gift before midnight.", 1),
    ("Call this helpline number immediately to unblock your blocked debit card and share OTP.", 1),
    ("Urgent payment required to release your pre-approved loan amount today.", 1),
    # Legitimate / benign examples
    ("Hey, are we still meeting at the college library at 4 PM for our hackathon prep?", 0),
    ("Your OTP for login is 123456. Valid for 10 minutes. Never share your OTP with anyone.", 0),
    ("Thank you for shopping with us! Your order #40812 has been shipped and arrives tomorrow.", 0),
    ("Reminder: Your dentist appointment is scheduled for Monday at 10:30 AM.", 0),
    ("Hi Mom, I reached the hostel safely. Will call you after dinner tonight.", 0),
    ("Your monthly electricity bill of Rs 1,240 is generated. You can pay via the official portal or app.", 0),
    ("Team meeting moved to Room 204 at 2 PM. Please bring your project presentation slides.", 0),
    ("Your bank statement for November is available inside the official mobile banking app.", 0),
    ("Happy Birthday! Wishing you a great year filled with health and happiness.", 0),
    ("Assignment submission deadline for Data Structures is Friday at 11:59 PM on the LMS portal.", 0),
    ("Train ticket PNR 4829104821 confirmed for Bengaluru Express departing at 6:15 AM.", 0),
    ("Dear customer, Rs 500 was debited at Local Bakery. If not you, contact official customer care.", 0),
    ("Please review the attached notes from today's Python lecture before the lab exam.", 0),
    ("Your library book 'Introduction to Algorithms' is due back in 3 days.", 0),
    ("Good morning! Can you share the PDF syllabus for semester 4 data science?", 0),
    ("Do not share your password, PIN, or OTP with anyone. Your bank never calls asking for them.", 0),
    ("Coffee break in 10 minutes near the cafeteria?", 0),
    ("Your cab arrives in 4 minutes. Vehicle number KA 01 AB 1234.", 0),
    ("Thanks for submitting your resume. We will review and schedule an interview if shortlisted.", 0),
    ("Lab session tomorrow starts at 9:00 AM sharp in Computer Center Block B.", 0),
    ("Class rescheduled to Thursday afternoon. Check the department notice board for details.", 0),
    ("Payment of Rs 250 to Campus Canteen was successful.", 0),
    ("See you at the seminar on cybersecurity awareness this Saturday morning.", 0),
    ("Please bring your college ID card for tomorrow's workshop registration.", 0),
]

_MODEL: Any = None


def _get_model() -> Any:
    """Train and cache the lightweight local TF-IDF + LogisticRegression model."""
    global _MODEL
    if not SKLEARN_AVAILABLE:
        return None
    if _MODEL is None:
        texts = [item[0] for item in TRAINING_DATA]
        labels = [item[1] for item in TRAINING_DATA]
        pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, max_features=1200)),
            ("clf", LogisticRegression(max_iter=500, random_state=42)),
        ])
        pipeline.fit(texts, labels)
        _MODEL = pipeline
    return _MODEL


def predict_scam_probability(text: str) -> Dict[str, Any]:
    """Return offline ML scam probability (0-100) if scikit-learn is available."""
    cleaned = (text or "").strip()
    if not SKLEARN_AVAILABLE:
        return {
            "available": False,
            "probability": None,
            "label": "unavailable",
            "note": "scikit-learn is not installed; using rule-based + NLP engine only.",
        }
    if not cleaned:
        return {
            "available": True,
            "probability": 0,
            "label": "legitimate",
            "note": "Local TF-IDF + Logistic Regression model (educational sample set).",
        }

    model = _get_model()
    prob_scam = float(model.predict_proba([cleaned])[0][1])
    score_pct = int(round(prob_scam * 100))

    if score_pct >= 65:
        label = "scam_likely"
    elif score_pct >= 40:
        label = "uncertain"
    else:
        label = "legitimate_likely"

    return {
        "available": True,
        "probability": score_pct,
        "label": label,
        "note": "Offline scikit-learn TF-IDF + LogisticRegression (trained on 48 curated educational samples).",
    }
