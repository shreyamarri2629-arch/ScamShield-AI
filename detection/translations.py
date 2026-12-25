"""Offline translation dictionaries for English (en), Kannada (kn), and Hindi (hi).

Provides zero-cost, offline translations for UI labels, fraud risk levels,
detected indicator names/explanations, risk summaries, and safety guidance.
No external translation API is required.
"""

from typing import Dict, Any

SUPPORTED_LANGUAGES = ("en", "kn", "hi")

LANGUAGE_NAMES: Dict[str, str] = {
    "en": "English",
    "kn": "ಕನ್ನಡ (Kannada)",
    "hi": "हिन्दी (Hindi)",
}

UI_TEXT: Dict[str, Dict[str, str]] = {
    "en": {
        "brand_tagline": "Digital Scam & Fraud Detection Assistant",
        "nav_home": "Home",
        "nav_message": "Message Scanner",
        "nav_url": "URL Scanner",
        "nav_history": "History",
        "nav_awareness": "Safety Guide",
        "hero_badge": "PS05 • Fraud & Financial Inclusion • Offline AI Engine",
        "hero_title": "Detect Digital Scams Before They Strike.",
        "hero_subtitle": "Paste suspicious SMS, WhatsApp messages, emails, loan offers, or URLs to receive an instant, explainable fraud-risk assessment in English, Kannada, and Hindi — with zero paid APIs and complete privacy.",
        "btn_scan_message": "Scan Message",
        "btn_check_url": "Check URL",
        "btn_analyze": "Analyze Now",
        "btn_clear": "Clear",
        "btn_copy_report": "Copy Safety Report",
        "btn_copied": "Report Copied!",
        "btn_try_sample": "Try Demo Samples",
        "risk_low": "LOW RISK",
        "risk_medium": "MEDIUM RISK",
        "risk_high": "HIGH RISK",
        "score_label": "Risk Score",
        "assessment_notice": "This is an automated risk assessment based on offline rules, NLP patterns, and local heuristics — not a guarantee of safety or proof of fraud.",
        "detected_indicators": "Detected Warning Signs",
        "no_indicators": "No configured suspicious patterns were found.",
        "why_score": "Why This Score Was Generated",
        "recommendations": "Safety Recommendations",
        "highlighted_text": "Highlighted Message Analysis",
        "engine_status": "Analysis Engine",
        "embedded_urls": "Embedded URLs Checked",
        "privacy_notice": "Privacy Notice: Never paste your real OTP, password, CVV, PIN, or bank account details. Any detected sensitive digits or codes are automatically masked before saving to local history.",
        "disclaimer_footer": "Educational & Hackathon Prototype Disclaimer: ScamShield AI provides offline heuristic risk assessments for awareness and prevention. It does not guarantee whether a message or website is safe. Always verify financial requests through official channels. In India, report cyber fraud immediately to Helpline 1930 or cybercrime.gov.in.",
        "history_title": "Scan History",
        "history_subtitle": "Review past local scans stored in SQLite. Sensitive credentials are masked before storage.",
        "history_empty": "No scan records yet. Run a message or URL scan to see it here.",
        "btn_delete": "Delete",
        "btn_clear_all": "Clear All History",
        "col_type": "Type",
        "col_preview": "Redacted Preview",
        "col_score": "Score",
        "col_risk": "Risk",
        "col_date": "Date (UTC)",
        "col_action": "Action",
        "filter_all": "All",
        "filter_message": "Messages",
        "filter_url": "URLs",
        "stat_total": "Total Scans",
        "stat_high": "High Risk Flagged",
        "stat_medium": "Medium Risk",
        "stat_low": "Low Risk",
        "msg_page_title": "Message Scam Scanner",
        "msg_page_subtitle": "Check suspicious SMS, WhatsApp texts, emails, job offers, KYC warnings, or loan messages using explainable offline NLP analysis.",
        "msg_channel_label": "Message Source",
        "msg_input_label": "Paste Suspicious Message",
        "msg_input_placeholder": "Example: URGENT! Your SBI KYC is expired. Share your OTP 482910 or click http://bit.ly/verify-kyc within 2 hours to avoid account block.",
        "url_page_title": "Suspicious URL Scanner",
        "url_page_subtitle": "Inspect links safely without opening or executing them. Checks IP hosts, misleading lookalike domains, punycode, shorteners, and deceptive keywords.",
        "url_input_label": "Enter Suspicious URL",
        "url_input_placeholder": "Example: http://sbi-verify-login.1234.top/kyc-update",
        "url_safe_banner": "Safe Inspection Mode: Submitted links are analyzed purely as text and are NEVER opened, fetched, or executed.",
        "url_details_title": "Parsed URL Breakdown (Never Executed)",
        "ml_label": "Offline ML Classifier",
    },
    "kn": {
        "brand_tagline": "ಡಿಜಿಟಲ್ ವಂಚನೆ ಮತ್ತು ಮೋಸ ಪತ್ತೆ ಸಹಾಯಕ",
        "nav_home": "ಮುಖಪುಟ",
        "nav_message": "ಸಂದೇಶ ಸ್ಕ್ಯಾನರ್",
        "nav_url": "URL ಸ್ಕ್ಯಾನರ್",
        "nav_history": "ಇತಿಹಾಸ",
        "nav_awareness": "ಸುರಕ್ಷತಾ ಮಾರ್ಗದರ್ಶಿ",
        "hero_badge": "PS05 • ವಂಚನೆ ತಡೆ ಮತ್ತು ಆರ್ಥಿಕ ಒಳಗೊಳ್ಳುವಿಕೆ • ಆಫ್‌ಲೈನ್ AI",
        "hero_title": "ಡಿಜಿಟಲ್ ವಂಚನೆ ನಡೆಯುವ ಮುನ್ನವೇ ಪತ್ತೆಹಚ್ಚಿ.",
        "hero_subtitle": "ಸಂಶಯಾಸ್ಪದ SMS, WhatsApp ಸಂದೇಶಗಳು, ಇಮೇಲ್‌ಗಳು, ಸಾಲದ ಆಫರ್‌ಗಳು ಅಥವಾ URL ಗಳನ್ನು ಇಲ್ಲಿ ಪೇಸ್ಟ್ ಮಾಡಿ — ಕನ್ನಡ, ಇಂಗ್ಲಿಷ್ ಮತ್ತು ಹಿಂದಿಯಲ್ಲಿ ತಕ್ಷಣದ ಅಪಾಯದ ಮೌಲ್ಯಮಾಪನ ಪಡೆಯಿರಿ.",
        "btn_scan_message": "ಸಂದೇಶ ಸ್ಕ್ಯಾನ್ ಮಾಡಿ",
        "btn_check_url": "URL ಪರಿಶೀಲಿಸಿ",
        "btn_analyze": "ಈಗ ವಿಶ್ಲೇಷಿಸಿ",
        "btn_clear": "ತೆರವುಗೊಳಿಸಿ",
        "btn_copy_report": "ವರದಿ ನಕಲಿಸಿ",
        "btn_copied": "ವರದಿ ನಕಲಿಸಲಾಗಿದೆ!",
        "btn_try_sample": "ಡೆಮೊ ಉದಾಹರಣೆಗಳು",
        "risk_low": "ಕಡಿಮೆ ಅಪಾಯ",
        "risk_medium": "ಮಧ್ಯಮ ಅಪಾಯ",
        "risk_high": "ಹೆಚ್ಚಿನ ಅಪಾಯ",
        "score_label": "ಅಪಾಯದ ಅಂಕ",
        "assessment_notice": "ಇದು ಆಫ್‌ಲೈನ್ ನಿಯಮಗಳು ಮತ್ತು NLP ಆಧಾರಿತ ಮೌಲ್ಯಮಾಪನವಾಗಿದೆ — ಸುರಕ್ಷತೆಯ ಸಂಪೂರ್ಣ ಖಾತರಿ ಅಲ್ಲ.",
        "detected_indicators": "ಪತ್ತೆಯಾದ ಎಚ್ಚರಿಕೆಯ ಚಿಹ್ನೆಗಳು",
        "no_indicators": "ಯಾವುದೇ ತಿಳಿದಿರುವ ಸಂಶಯಾಸ್ಪದ ಮಾದರಿಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
        "why_score": "ಈ ಅಂಕ ಏಕೆ ನೀಡಲಾಗಿದೆ",
        "recommendations": "ಸುರಕ್ಷತಾ ಸಲಹೆಗಳು",
        "highlighted_text": "ಸಂದೇಶದ ಹೈಲೈಟ್ ವಿಶ್ಲೇಷಣೆ",
        "engine_status": "ವಿಶ್ಲೇಷಣಾ ಎಂಜಿನ್",
        "embedded_urls": "ಪರಿಶೀಲಿಸಿದ ಒಳಗೊಂಡಿರುವ URL ಗಳು",
        "privacy_notice": "ಗೌಪ್ಯತಾ ಸೂಚನೆ: ನಿಮ್ಮ ನಿಜವಾದ OTP, ಪಾಸ್‌ವರ್ಡ್, CVV, PIN ಅಥವಾ ಬ್ಯಾಂಕ್ ಖಾತೆ ವಿವರಗಳನ್ನು ಎಂದಿಗೂ ನಮೂದಿಸಬೇಡಿ. ಸಂವೇದನಾಶೀಲ ಸಂಖ್ಯೆಗಳನ್ನು ಇತಿಹಾಸದಲ್ಲಿ ಉಳಿಸುವ ಮೊದಲು ಮರೆಮಾಡಲಾಗುತ್ತದೆ.",
        "disclaimer_footer": "ಶೈಕ್ಷಣಿಕ ಹಕ್ಕುತ್ಯಾಗ: ScamShield AI ಅರಿವು ಮತ್ತು ತಡೆಗಟ್ಟುವಿಕೆಗಾಗಿ ಆಫ್‌ಲೈನ್ ಅಪಾಯದ ಮೌಲ್ಯಮಾಪನವನ್ನು ನೀಡುತ್ತದೆ. ಇದು ಯಾವುದೇ ಸಂದೇಶ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ಸುರಕ್ಷಿತವಾಗಿದೆ ಎಂದು ಖಾತರಿ ನೀಡುವುದಿಲ್ಲ. ಭಾರತದಲ್ಲಿ ಸೈಬರ್ ವಂಚನೆಯನ್ನು 1930 ಸಹಾಯವಾಣಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
        "history_title": "ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸ",
        "history_subtitle": "SQLite ನಲ್ಲಿ ಉಳಿಸಿದ ಹಿಂದಿನ ಸ್ಕ್ಯಾನ್ ಫಲಿತಾಂಶಗಳನ್ನು ವೀಕ್ಷಿಸಿ.",
        "history_empty": "ಇನ್ನೂ ಯಾವುದೇ ಸ್ಕ್ಯಾನ್ ದಾಖಲೆಗಳಿಲ್ಲ.",
        "btn_delete": "ಅಳಿಸಿ",
        "btn_clear_all": "ಎಲ್ಲಾ ಇತಿಹಾಸ ಅಳಿಸಿ",
        "col_type": "ವಿಧ",
        "col_preview": "ಸಂಕ್ಷಿಪ್ತ ಪಠ್ಯ",
        "col_score": "ಅಂಕ",
        "col_risk": "ಅಪಾಯ",
        "col_date": "ದಿನಾಂಕ (UTC)",
        "col_action": "ಕ್ರಿಯೆ",
        "filter_all": "ಎಲ್ಲಾ",
        "filter_message": "ಸಂದೇಶಗಳು",
        "filter_url": "URL ಗಳು",
        "stat_total": "ಒಟ್ಟು ಸ್ಕ್ಯಾನ್‌ಗಳು",
        "stat_high": "ಹೆಚ್ಚಿನ ಅಪಾಯ",
        "stat_medium": "ಮಧ್ಯಮ ಅಪಾಯ",
        "stat_low": "ಕಡಿಮೆ ಅಪಾಯ",
        "msg_page_title": "ಸಂದೇಶ ವಂಚನೆ ಸ್ಕ್ಯಾನರ್",
        "msg_page_subtitle": "ಸಂಶಯಾಸ್ಪದ SMS, WhatsApp, ಇಮೇಲ್, ಉದ್ಯೋಗ ಅಥವಾ ಸಾಲದ ಸಂದೇಶಗಳನ್ನು ಆಫ್‌ಲೈನ್ NLP ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.",
        "msg_channel_label": "ಸಂದೇಶದ ಮೂಲ",
        "msg_input_label": "ಸಂಶಯಾಸ್ಪದ ಸಂದೇಶವನ್ನು ಪೇಸ್ಟ್ ಮಾಡಿ",
        "msg_input_placeholder": "ಉದಾಹರಣೆ: URGENT! ನಿಮ್ಮ SBI KYC ಅವಧಿ ಮುಗಿದಿದೆ. ನಿಮ್ಮ OTP ಹಂಚಿಕೊಳ್ಳಿ ಅಥವಾ 2 ಗಂಟೆಯೊಳಗೆ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ.",
        "url_page_title": "ಸಂಶಯಾಸ್ಪದ URL ಸ್ಕ್ಯಾನರ್",
        "url_page_subtitle": "ಲಿಂಕ್‌ಗಳನ್ನು ತೆರೆಯದೆ ಸುರಕ್ಷಿತವಾಗಿ ಪರಿಶೀಲಿಸಿ. IP ವಿಳಾಸ, ನಕಲಿ ಡೊಮೇನ್, URL ಶಾರ್ಟ್‌ನರ್ ಮತ್ತು ಸಂಶಯಾಸ್ಪದ ಪದಗಳನ್ನು ಪತ್ತೆಹಚ್ಚುತ್ತದೆ.",
        "url_input_label": "ಸಂಶಯಾಸ್ಪದ URL ನಮೂದಿಸಿ",
        "url_input_placeholder": "ಉದಾಹರಣೆ: http://sbi-verify-login.1234.top/kyc-update",
        "url_safe_banner": "ಸುರಕ್ಷಿತ ಪರಿಶೀಲನೆ: ಸಲ್ಲಿಸಿದ ಲಿಂಕ್‌ಗಳನ್ನು ಕೇವಲ ಪಠ್ಯವಾಗಿ ಮಾತ್ರ ವಿಶ್ಲೇಷಿಸಲಾಗುತ್ತದೆ; ಎಂದಿಗೂ ತೆರೆಯುವುದಿಲ್ಲ.",
        "url_details_title": "ವಿಭಜಿಸಿದ URL ವಿವರಗಳು",
        "ml_label": "ಆಫ್‌ಲೈನ್ ML ವರ್ಗೀಕರಣ",
    },
    "hi": {
        "brand_tagline": "डिजिटल घोटाला और धोखाधड़ी पहचान सहायक",
        "nav_home": "होम",
        "nav_message": "मैसेज स्कैनर",
        "nav_url": "URL स्कैनर",
        "nav_history": "इतिहास",
        "nav_awareness": "सुरक्षा गाइड",
        "hero_badge": "PS05 • धोखाधड़ी रोकथाम और वित्तीय समावेशन • ऑफ़लाइन AI",
        "hero_title": "डिजिटल घोटालों को होने से पहले पहचानें।",
        "hero_subtitle": "संदिग्ध SMS, WhatsApp संदेश, ईमेल, लोन ऑफर या URL यहाँ पेस्ट करें और अंग्रेजी, कन्नड़ व हिंदी में तुरंत स्पष्ट जोखिम आकलन प्राप्त करें।",
        "btn_scan_message": "मैसेज स्कैन करें",
        "btn_check_url": "URL जाँचें",
        "btn_analyze": "अभी विश्लेषण करें",
        "btn_clear": "साफ़ करें",
        "btn_copy_report": "सुरक्षा रिपोर्ट कॉपी करें",
        "btn_copied": "रिपोर्ट कॉपी हो गई!",
        "btn_try_sample": "डेमो उदाहरण",
        "risk_low": "कम जोखिम",
        "risk_medium": "मध्यम जोखिम",
        "risk_high": "उच्च जोखिम",
        "score_label": "जोखिम स्कोर",
        "assessment_notice": "यह ऑफ़लाइन नियमों और NLP पैटर्न पर आधारित एक आकलन है — सुरक्षा की पूर्ण गारंटी नहीं।",
        "detected_indicators": "पाए गए चेतावनी संकेत",
        "no_indicators": "कोई ज्ञात संदिग्ध पैटर्न नहीं मिला।",
        "why_score": "यह स्कोर क्यों दिया गया",
        "recommendations": "सुरक्षा सुझाव",
        "highlighted_text": "हाइलाइट किया गया संदेश विश्लेषण",
        "engine_status": "विश्लेषण इंजन",
        "embedded_urls": "जाँचे गए अंतर्निहित URL",
        "privacy_notice": "गोपनीयता सूचना: कभी भी अपना असली OTP, पासवर्ड, CVV, PIN या बैंक खाता विवरण पेस्ट न करें। संवेदनशील जानकारी को इतिहास में सहेजने से पहले छुपा दिया जाता है।",
        "disclaimer_footer": "शैक्षिक अस्वीकरण: ScamShield AI जागरूकता और रोकथाम के लिए ऑफ़लाइन जोखिम आकलन प्रदान करता है। यह किसी संदेश या वेबसाइट के सुरक्षित होने की गारंटी नहीं देता। भारत में साइबर धोखाधड़ी की रिपोर्ट हेल्पलाइन 1930 या cybercrime.gov.in पर करें।",
        "history_title": "स्कैन इतिहास",
        "history_subtitle": "SQLite में सहेजे गए पिछले स्थानीय स्कैन परिणाम देखें।",
        "history_empty": "अभी कोई स्कैन रिकॉर्ड नहीं है।",
        "btn_delete": "हटाएँ",
        "btn_clear_all": "सारा इतिहास हटाएँ",
        "col_type": "प्रकार",
        "col_preview": "सुरक्षित झलक",
        "col_score": "स्कोर",
        "col_risk": "जोखिम",
        "col_date": "दिनांक (UTC)",
        "col_action": "कार्रवाई",
        "filter_all": "सभी",
        "filter_message": "मैसेज",
        "filter_url": "URL",
        "stat_total": "कुल स्कैन",
        "stat_high": "उच्च जोखिम",
        "stat_medium": "मध्यम जोखिम",
        "stat_low": "कम जोखिम",
        "msg_page_title": "संदेश घोटाला स्कैनर",
        "msg_page_subtitle": "संदिग्ध SMS, WhatsApp, ईमेल, नौकरी, KYC या लोन संदेशों का ऑफ़लाइन NLP द्वारा विश्लेषण करें।",
        "msg_channel_label": "संदेश का स्रोत",
        "msg_input_label": "संदिग्ध संदेश पेस्ट करें",
        "msg_input_placeholder": "उदाहरण: URGENT! आपका SBI KYC समाप्त हो गया है। OTP साझा करें या 2 घंटे के भीतर लिंक पर क्लिक करें।",
        "url_page_title": "संदिग्ध URL स्कैनर",
        "url_page_subtitle": "लिंक को खोले बिना सुरक्षित रूप से जाँचें। IP होस्ट, नकली डोमेन, URL शॉर्टनर और संदिग्ध शब्दों का पता लगाता है।",
        "url_input_label": "संदिग्ध URL दर्ज करें",
        "url_input_placeholder": "उदाहरण: http://sbi-verify-login.1234.top/kyc-update",
        "url_safe_banner": "सुरक्षित जाँच मोड: सबमिट किए गए लिंक केवल टेक्स्ट के रूप में विश्लेषित होते हैं और कभी खोले नहीं जाते।",
        "url_details_title": "URL का विभाजित विवरण",
        "ml_label": "ऑफ़लाइन ML क्लासिफ़ायर",
    },
}

INDICATOR_TRANSLATIONS: Dict[str, Dict[str, Dict[str, str]]] = {
    "msg_otp": {
        "en": {
            "title": "OTP / Verification Code Request",
            "detail": "Asks for a one-time password (OTP) or verification code. Legitimate banks and services never ask you to share an OTP.",
        },
        "kn": {
            "title": "OTP / ಪರಿಶೀಲನಾ ಕೋಡ್ ವಿನಂತಿ",
            "detail": "ಒಂದು ಬಾರಿ ಬಳಕೆಯ ಪಾಸ್‌ವರ್ಡ್ (OTP) ಅಥವಾ ಕೋಡ್ ಕೇಳಲಾಗಿದೆ. ಅಧಿಕೃತ ಬ್ಯಾಂಕ್‌ಗಳು ಎಂದಿಗೂ OTP ಕೇಳುವುದಿಲ್ಲ.",
        },
        "hi": {
            "title": "OTP / सत्यापन कोड अनुरोध",
            "detail": "वन-टाइम पासवर्ड (OTP) या सत्यापन कोड माँगा गया है। असली बैंक और सेवाएँ कभी OTP नहीं माँगतीं।",
        },
    },
    "msg_password": {
        "en": {
            "title": "Password / PIN / Card Credential Request",
            "detail": "Requests passwords, ATM PIN, CVV, or banking login credentials — a classic phishing indicator.",
        },
        "kn": {
            "title": "ಪಾಸ್‌ವರ್ಡ್ / PIN / ಕಾರ್ಡ್ ವಿವರ ವಿನಂತಿ",
            "detail": "ಪಾಸ್‌ವರ್ಡ್, ATM PIN, CVV ಅಥವಾ ಬ್ಯಾಂಕಿಂಗ್ ಲಾಗಿನ್ ವಿವರಗಳನ್ನು ಕೇಳಲಾಗಿದೆ — ಇದು ವಂಚನೆಯ ಮುಖ್ಯ ಲಕ್ಷಣ.",
        },
        "hi": {
            "title": "पासवर्ड / PIN / कार्ड विवरण अनुरोध",
            "detail": "पासवर्ड, ATM PIN, CVV या बैंकिंग लॉगिन विवरण माँगा गया है — यह फ़िशिंग का बड़ा संकेत है।",
        },
    },
    "msg_urgent_payment": {
        "en": {
            "title": "Urgent Pressure or Payment Demand",
            "detail": "Uses artificial urgency, countdowns, or immediate payment pressure to stop you from thinking clearly.",
        },
        "kn": {
            "title": "ತುರ್ತು ಒತ್ತಡ ಅಥವಾ ಪಾವತಿ ಬೇಡಿಕೆ",
            "detail": "ನೀವು ಯೋಚಿಸುವುದನ್ನು ತಡೆಯಲು ತುರ್ತು ಸಮಯದ ಮಿತಿ ಅಥವಾ ತಕ್ಷಣ ಪಾವತಿ ಮಾಡಲು ಒತ್ತಡ ಹೇರಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "तत्काल दबाव या भुगतान की माँग",
            "detail": "आपको सोचने का समय न देने के लिए जल्दबाज़ी, समय-सीमा या तुरंत भुगतान का दबाव बनाया गया है।",
        },
    },
    "msg_prize": {
        "en": {
            "title": "Unexpected Prize / Lottery / Reward Bait",
            "detail": "Promises unexpected winnings, cashback, or free gifts that often ask for fees or personal info.",
        },
        "kn": {
            "title": "ಅನಿರೀಕ್ಷಿತ ಬಹುಮಾನ / ಲಾಟರಿ ಆಮಿಷ",
            "detail": "ಅನಿರೀಕ್ಷಿತ ಬಹುಮಾನ, ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಅಥವಾ ಉಚಿತ ಉಡುಗೊರೆಗಳ ಆಸೆ ತೋರಿಸಿ ಶುಲ್ಕ ಅಥವಾ ಮಾಹಿತಿ ಕೇಳುವ ತಂತ್ರ.",
        },
        "hi": {
            "title": "अप्रत्याशित इनाम / लॉटरी / पुरस्कार का लालच",
            "detail": "बिना भाग लिए इनाम, कैशबैक या मुफ्त उपहार का लालच देकर अक्सर पैसे या जानकारी ठगी जाती है।",
        },
    },
    "msg_loan": {
        "en": {
            "title": "Suspicious Instant Loan / Easy Money Offer",
            "detail": "Advertises unrealistic loan approvals, guaranteed returns, or upfront processing fees.",
        },
        "kn": {
            "title": "ಸಂಶಯಾಸ್ಪದ ತ್ವರಿತ ಸಾಲ / ಸುಲಭ ಹಣದ ಆಫರ್",
            "detail": "ದಾಖಲೆಗಳಿಲ್ಲದ ಖಚಿತ ಸಾಲ, ದ್ವಿಗುಣ ಲಾಭ ಅಥವಾ ಮುಂಗಡ ಶುಲ್ಕದ ಆಮಿಷಗಳನ್ನು ನೀಡಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "संदिग्ध त्वरित लोन / आसान कमाई ऑफर",
            "detail": "बिना दस्तावेज़ पक्का लोन, पैसा दोगुना करने या पहले प्रोसेसिंग फ़ीस देने जैसे अवास्तविक वादे।",
        },
    },
    "msg_impersonation": {
        "en": {
            "title": "Bank / Government / Authority Impersonation",
            "detail": "Claims to be a bank, telecom operator, courier, police, or government agency to gain trust.",
        },
        "kn": {
            "title": "ಬ್ಯಾಂಕ್ / ಸರ್ಕಾರ / ಅಧಿಕಾರಿಗಳ ಸೋಗು",
            "detail": "ನಂಬಿಕೆ ಗಳಿಸಲು ಬ್ಯಾಂಕ್, ಟೆಲಿಕಾಂ, ಪೊಲೀಸ್ ಅಥವಾ ಸರ್ಕಾರಿ ಇಲಾಖೆಯ ಹೆಸರನ್ನು ಬಳಸಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "बैंक / सरकार / अधिकारी का नकली रूप",
            "detail": "भरोसा जीतने के लिए बैंक, टेलीकॉम, कूरियर, पुलिस या सरकारी एजेंसी होने का दावा किया गया है।",
        },
    },
    "msg_threat": {
        "en": {
            "title": "Threat / Account Suspension / Legal Fear",
            "detail": "Threatens account blocking, SIM disconnection, penalty, arrest, or legal action.",
        },
        "kn": {
            "title": "ಬೆದರಿಕೆ / ಖಾತೆ ಸ್ಥಗಿತ / ಕಾನೂನು ಭಯ",
            "detail": "ಖಾತೆ ಬ್ಲಾಕ್, ಸಿಮ್ ಸ್ಥಗಿತ, ದಂಡ ಅಥವಾ ಕಾನೂನು ಕ್ರಮದ ಭಯ ಹುಟ್ಟಿಸಲು ಪ್ರಯತ್ನಿಸಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "धमकी / खाता बंद / कानूनी कार्रवाई का डर",
            "detail": "खाता ब्लॉक करने, सिम बंद करने, जुर्माने या गिरफ्तारी/कानूनी कार्रवाई की धमकी दी गई है।",
        },
    },
    "msg_financial_request": {
        "en": {
            "title": "Unusual Financial / UPI / Transfer Request",
            "detail": "Requests direct money transfer, UPI collect approval, processing fee, or crypto payment.",
        },
        "kn": {
            "title": "ಅಸಾಮಾನ್ಯ ಹಣಕಾಸು / UPI / ವರ್ಗಾವಣೆ ವಿನಂತಿ",
            "detail": "ನೇರ ಹಣ ವರ್ಗಾವಣೆ, UPI ಕಲೆಕ್ಟ್ ಅನುಮೋದನೆ, ಶುಲ್ಕ ಅಥವಾ ಕ್ರಿಪ್ಟೋ ಪಾವತಿಗೆ ಕೇಳಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "असामान्य वित्तीय / UPI / ट्रांसफर अनुरोध",
            "detail": "सीधे पैसे भेजने, UPI कलेक्ट अनुरोध मंज़ूर करने, फ़ीस या क्रिप्टो भुगतान के लिए कहा गया है।",
        },
    },
    "msg_kyc_block": {
        "en": {
            "title": "Fake KYC / Compliance Update Alert",
            "detail": "Warns that KYC, PAN, or Aadhaar verification expired and urges action through a link or phone number.",
        },
        "kn": {
            "title": "ನಕಲಿ KYC / ದಾಖಲೆ ನವೀಕರಣ ಎಚ್ಚರಿಕೆ",
            "detail": "KYC, PAN ಅಥವಾ ಆಧಾರ್ ಅವಧಿ ಮುಗಿದಿದೆ ಎಂದು ಹೇಳಿ ಲಿಂಕ್ ಅಥವಾ ಸಂಖ್ಯೆ ಮೂಲಕ ನವೀಕರಿಸಲು ಹೇಳಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "नकली KYC / अनुपालन अपडेट चेतावनी",
            "detail": "KYC, PAN या आधार अपडेट न होने की चेतावनी देकर किसी लिंक या नंबर पर संपर्क करने को कहा गया है।",
        },
    },
    "msg_remote_access": {
        "en": {
            "title": "Remote Access / Suspicious APK App Request",
            "detail": "Asks you to install an APK or screen-sharing app (like AnyDesk/TeamViewer) that can expose your phone.",
        },
        "kn": {
            "title": "ರಿಮೋಟ್ ಆಕ್ಸೆಸ್ / ಸಂಶಯಾಸ್ಪದ APK ಆ್ಯಪ್ ವಿನಂತಿ",
            "detail": "APK ಅಥವಾ ಸ್ಕ್ರೀನ್-ಶೇರಿಂಗ್ ಆ್ಯಪ್ (AnyDesk/TeamViewer) ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಕೇಳಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "रिमोट एक्सेस / संदिग्ध APK ऐप अनुरोध",
            "detail": "कोई APK या स्क्रीन-शेयरिंग ऐप (जैसे AnyDesk/TeamViewer) इंस्टॉल करने को कहा गया है।",
        },
    },
    "msg_job_task": {
        "en": {
            "title": "Work-From-Home / Task Scam Pattern",
            "detail": "Offers high daily income for simple tasks (liking videos, rating apps) — a common prepaid scam.",
        },
        "kn": {
            "title": "ಮನೆಯಿಂದ ಕೆಲಸ / ಟಾಸ್ಕ್ ವಂಚನೆಯ ಮಾದರಿ",
            "detail": "ಸರಳ ಕೆಲಸಕ್ಕೆ (ವೀಡಿಯೊ ಲೈಕ್, ರೇಟಿಂಗ್) ಹೆಚ್ಚಿನ ದೈನಂದಿನ ಆದಾಯದ ಆಮಿಷ ನೀಡಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "वर्क-फ़्रॉम-होम / टास्क स्कैम पैटर्न",
            "detail": "आसान काम (वीडियो लाइक, रेटिंग) के बदले ज़्यादा दैनिक कमाई का लालच दिया गया है।",
        },
    },
    "msg_suspicious_link": {
        "en": {
            "title": "Contains Suspicious Embedded URL",
            "detail": "The message includes a link that triggered one or more URL risk checks.",
        },
        "kn": {
            "title": "ಸಂಶಯಾಸ್ಪದ ಲಿಂಕ್ ಒಳಗೊಂಡಿದೆ",
            "detail": "ಈ ಸಂದೇಶದಲ್ಲಿರುವ ಲಿಂಕ್ ಹಲವು ಸುರಕ್ಷತಾ ಎಚ್ಚರಿಕೆಗಳನ್ನು ತೋರಿಸಿದೆ.",
        },
        "hi": {
            "title": "संदिग्ध लिंक शामिल है",
            "detail": "इस संदेश में मौजूद लिंक ने एक या अधिक URL जोखिम चेतावनी संकेत दिखाए हैं।",
        },
    },
    # URL Indicators
    "url_no_https": {
        "en": {
            "title": "Unencrypted HTTP Connection",
            "detail": "Uses http:// instead of https://, meaning data sent to this site is not encrypted in transit.",
        },
        "kn": {
            "title": "ಅಸುರಕ್ಷಿತ HTTP ಸಂಪರ್ಕ",
            "detail": "https:// ಬದಲಿಗೆ http:// ಬಳಸಲಾಗಿದೆ; ಡೇಟಾ ಎನ್‌ಕ್ರಿಪ್ಟ್ ಆಗಿರುವುದಿಲ್ಲ.",
        },
        "hi": {
            "title": "असुरक्षित HTTP कनेक्शन",
            "detail": "यह https:// के बजाय http:// का उपयोग करता है, जिससे डेटा सुरक्षित नहीं रहता।",
        },
    },
    "url_ip_host": {
        "en": {
            "title": "IP Address Used Instead of Domain Name",
            "detail": "Legitimate banks and public services almost never ask users to visit a raw IP address.",
        },
        "kn": {
            "title": "ಡೊಮೇನ್ ಬದಲಿಗೆ IP ವಿಳಾಸ ಬಳಸಲಾಗಿದೆ",
            "detail": "ಅಧಿಕೃತ ಬ್ಯಾಂಕ್‌ಗಳು ಮತ್ತು ಸೇವೆಗಳು ಸಾಮಾನ್ಯವಾಗಿ ನೇರ IP ವಿಳಾಸಗಳನ್ನು ಬಳಸುವುದಿಲ್ಲ.",
        },
        "hi": {
            "title": "डोमेन नाम के बजाय IP पते का उपयोग",
            "detail": "असली बैंक और सेवाएँ लगभग कभी भी सीधे IP पते वाले लिंक नहीं भेजतीं।",
        },
    },
    "url_shortener": {
        "en": {
            "title": "URL Shortener Masks Real Destination",
            "detail": "Shortened links hide the actual website address, making it easy to conceal phishing pages.",
        },
        "kn": {
            "title": "URL ಶಾರ್ಟ್‌ನರ್ ನಿಜವಾದ ವಿಳಾಸವನ್ನು ಮರೆಮಾಡುತ್ತದೆ",
            "detail": "ಚಿಕ್ಕದಾದ ಲಿಂಕ್‌ಗಳು ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ವಿಳಾಸವನ್ನು ಮರೆಮಾಚುತ್ತವೆ.",
        },
        "hi": {
            "title": "URL शॉर्टनर असली पता छुपाता है",
            "detail": "छोटे किए गए लिंक वास्तविक वेबसाइट का पता छुपा देते हैं।",
        },
    },
    "url_punycode": {
        "en": {
            "title": "Internationalized / Punycode Domain (xn--)",
            "detail": "Punycode domains can be used in lookalike attacks where foreign letters mimic English letters.",
        },
        "kn": {
            "title": "ಪ್ಯೂನಿಕೋಡ್ ಡೊಮೇನ್ (xn--)",
            "detail": "ಇಂತಹ ಡೊಮೇನ್‌ಗಳನ್ನು ಅಸಲಿ ವೆಬ್‌ಸೈಟ್‌ನಂತೆ ಕಾಣುವ ನಕಲಿ ಹೆಸರುಗಳನ್ನು ರಚಿಸಲು ಬಳಸಬಹುದು.",
        },
        "hi": {
            "title": "प्यूनीकोड / अंतरराष्ट्रीय डोमेन (xn--)",
            "detail": "ऐसे डोमेन असली वेबसाइट जैसा दिखने वाला नकली नाम बनाने के लिए उपयोग किए जा सकते हैं।",
        },
    },
    "url_deceptive_chars": {
        "en": {
            "title": "Deceptive or Non-ASCII Characters",
            "detail": "Contains homoglyph/non-ASCII characters or excessive hyphens/encoding that can disguise the real host.",
        },
        "kn": {
            "title": "ಮೋಸಗೊಳಿಸುವ ಅಥವಾ ಅಸಾಮಾನ್ಯ ಅಕ್ಷರಗಳು",
            "detail": "ನಿಜವಾದ ವಿಳಾಸವನ್ನು ಮರೆಮಾಡಲು ಅಸಾಮಾನ್ಯ ಅಕ್ಷರಗಳು ಅಥವಾ ಹೈಫನ್‌ಗಳನ್ನು ಬಳಸಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "भ्रामक या असामान्य अक्षर",
            "detail": "असली होस्ट को छुपाने के लिए असामान्य या गैर-ASCII अक्षरों/अत्यधिक हाइफ़न का उपयोग है।",
        },
    },
    "url_brand_lookalike": {
        "en": {
            "title": "Possible Brand Impersonation / Lookalike Domain",
            "detail": "Mentions a trusted brand name inside an unofficial domain or subdomain.",
        },
        "kn": {
            "title": "ಸಂಭಾವ್ಯ ಬ್ರ್ಯಾಂಡ್ ನಕಲಿ ಡೊಮೇನ್",
            "detail": "ಅನಧಿಕೃತ ಡೊಮೇನ್ ಅಥವಾ ಸಬ್‌ಡೊಮೇನ್‌ನಲ್ಲಿ ಪ್ರಸಿದ್ಧ ಬ್ರ್ಯಾಂಡ್ ಹೆಸರನ್ನು ಬಳಸಲಾಗಿದೆ.",
        },
        "hi": {
            "title": "संभावित ब्रांड नकल / फ़ेक डोमेन",
            "detail": "किसी अनधिकृत डोमेन या सबडोमेन में प्रसिद्ध ब्रांड के नाम का उपयोग किया गया है।",
        },
    },
    "url_embedded_creds": {
        "en": {
            "title": "Embedded '@' Symbol / Login Trick",
            "detail": "Using '@' in a URL can mislead users into trusting text before '@' while navigating to the host after it.",
        },
        "kn": {
            "title": "URL ನಲ್ಲಿ '@' ಚಿಹ್ನೆ ಬಳಸಲಾಗಿದೆ",
            "detail": "'@' ಚಿಹ್ನೆಯು ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ವಿಳಾಸವನ್ನು ಮರೆಮಾಡಿ ಬಳಕೆದಾರರನ್ನು ದಾರಿ ತಪ್ಪಿಸಬಹುದು.",
        },
        "hi": {
            "title": "URL में '@' चिह्न / लॉगिन चाल",
            "detail": "'@' के पहले का टेक्स्ट उपयोगकर्ता को भ्रमित करता है जबकि ब्राउज़र उसके बाद वाले पते पर जाता है।",
        },
    },
    "url_excessive_subdomains": {
        "en": {
            "title": "Unusually Deep Subdomain Structure",
            "detail": "Multiple chained subdomains are often used to mimic official portals.",
        },
        "kn": {
            "title": "ಅಸಾಮಾನ್ಯವಾಗಿ ಹೆಚ್ಚು ಸಬ್‌ಡೊಮೇನ್‌ಗಳು",
            "detail": "ಹೆಚ್ಚು ಸಬ್‌ಡೊಮೇನ್‌ಗಳನ್ನು ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಂತೆ ಕಾಣಿಸಲು ಬಳಸಲಾಗುತ್ತದೆ.",
        },
        "hi": {
            "title": "असामान्य रूप से कई सबडोमेन",
            "detail": "कई सबडोमेन जोड़कर असली पोर्टल की नकल करने की कोशिश की जाती है।",
        },
    },
    "url_long_domain": {
        "en": {
            "title": "Unusually Long Domain Name",
            "detail": "Very long domain names can hide the true root domain on mobile screens.",
        },
        "kn": {
            "title": "ಅಸಾಮಾನ್ಯವಾಗಿ ಉದ್ದವಾದ ಡೊಮೇನ್ ಹೆಸರು",
            "detail": "ಉದ್ದವಾದ ಡೊಮೇನ್ ಹೆಸರುಗಳು ಮೊಬೈಲ್ ಪರದೆಯಲ್ಲಿ ನಿಜವಾದ ವಿಳಾಸವನ್ನು ಮರೆಮಾಡುತ್ತವೆ.",
        },
        "hi": {
            "title": "असामान्य रूप से लंबा डोमेन नाम",
            "detail": "बहुत लंबे डोमेन नाम मोबाइल स्क्रीन पर असली वेबसाइट का नाम छुपा देते हैं।",
        },
    },
    "url_long_url": {
        "en": {
            "title": "Unusually Long URL String",
            "detail": "Extremely long URLs may conceal suspicious redirects or tracking parameters.",
        },
        "kn": {
            "title": "ಅಸಾಮಾನ್ಯವಾಗಿ ಉದ್ದವಾದ URL",
            "detail": "ತುಂಬಾ ಉದ್ದವಾದ URL ಗಳು ಸಂಶಯಾಸ್ಪದ ರೀಡೈರೆಕ್ಟ್‌ಗಳನ್ನು ಮರೆಮಾಡಬಹುದು.",
        },
        "hi": {
            "title": "असामान्य रूप से लंबा URL",
            "detail": "बहुत लंबे URL संदिग्ध रीडायरेक्ट या पैरामीटर छुपा सकते हैं।",
        },
    },
    "url_unusual_port": {
        "en": {
            "title": "Unusual Network Port",
            "detail": "Standard websites use port 80 or 443. Custom ports are unusual for consumer banking or services.",
        },
        "kn": {
            "title": "ಅಸಾಮಾನ್ಯ ನೆಟ್‌ವರ್ಕ್ ಪೋರ್ಟ್",
            "detail": "ಸಾಮಾನ್ಯ ವೆಬ್‌ಸೈಟ್‌ಗಳು ಪೋರ್ಟ್ 80 ಅಥವಾ 443 ಬಳಸುತ್ತವೆ; ಬೇರೆ ಪೋರ್ಟ್‌ಗಳು ಸಂಶಯಾಸ್ಪದ.",
        },
        "hi": {
            "title": "असामान्य नेटवर्क पोर्ट",
            "detail": "सामान्य वेबसाइटें पोर्ट 80 या 443 का उपयोग करती हैं; अन्य पोर्ट संदिग्ध हो सकते हैं।",
        },
    },
    "url_suspicious_keyword": {
        "en": {
            "title": "Sensitive Action Keywords in URL",
            "detail": "Contains high-risk lure words such as login, verify, kyc, update, secure, banking, or reward.",
        },
        "kn": {
            "title": "URL ನಲ್ಲಿ ಸಂವೇದನಾಶೀಲ ಪದಗಳು",
            "detail": "login, verify, kyc, secure, banking ಅಥವಾ reward ನಂತಹ ಆಕರ್ಷಕ/ಸಂವೇದನಾಶೀಲ ಪದಗಳಿವೆ.",
        },
        "hi": {
            "title": "URL में संवेदनशील शब्द",
            "detail": "इसमें login, verify, kyc, secure, banking या reward जैसे शब्द हैं।",
        },
    },
    "url_risky_tld": {
        "en": {
            "title": "Higher-Abuse Top-Level Domain",
            "detail": "Uses a domain extension commonly associated with free or disposable phishing campaigns.",
        },
        "kn": {
            "title": "ಹೆಚ್ಚು ದುರುಪಯೋಗವಾಗುವ ಡೊಮೇನ್ ವಿಸ್ತರಣೆ (TLD)",
            "detail": "ಈ ಡೊಮೇನ್ ವಿಸ್ತರಣೆಯನ್ನು ತಾತ್ಕಾಲಿಕ ವಂಚನೆ ವೆಬ್‌ಸೈಟ್‌ಗಳಲ್ಲಿ ಹೆಚ್ಚು ಬಳಸಲಾಗುತ್ತದೆ.",
        },
        "hi": {
            "title": "अधिक दुरुपयोग वाला डोमेन एक्सटेंशन (TLD)",
            "detail": "यह डोमेन एक्सटेंशन अक्सर अस्थायी फ़िशिंग वेबसाइटों में इस्तेमाल किया जाता है।",
        },
    },
    "url_suspicious_ext": {
        "en": {
            "title": "Risky File Download Extension",
            "detail": "Points directly to an executable or installer file (such as .apk, .exe, .zip, .bat).",
        },
        "kn": {
            "title": "ಅಪಾಯಕಾರಿ ಫೈಲ್ ಡೌನ್‌ಲೋಡ್ ವಿಸ್ತರಣೆ",
            "detail": "ಲಿಂಕ್ ನೇರವಾಗಿ .apk, .exe, .zip ಅಥವಾ .bat ಫೈಲ್‌ಗೆ ಸೂಚಿಸುತ್ತದೆ.",
        },
        "hi": {
            "title": "जोखिम भरा फ़ाइल डाउनलोड एक्सटेंशन",
            "detail": "यह लिंक सीधे .apk, .exe, .zip या .bat जैसी फ़ाइल की ओर इशारा करता है।",
        },
    },
    "url_invalid": {
        "en": {
            "title": "Malformed or Invalid URL Format",
            "detail": "The provided text does not match a standard valid web address.",
        },
        "kn": {
            "title": "ಅಮಾನ್ಯ URL ಸ್ವರೂಪ",
            "detail": "ನಮೂದಿಸಿದ ಪಠ್ಯವು ಸರಿಯಾದ ವೆಬ್ ವಿಳಾಸದ ಸ್ವರೂಪದಲ್ಲಿಲ್ಲ.",
        },
        "hi": {
            "title": "अमान्य URL प्रारूप",
            "detail": "दिया गया टेक्स्ट किसी सामान्य वैध वेब पते जैसा नहीं है।",
        },
    },
}

EXPLANATION_TEMPLATES: Dict[str, Dict[str, str]] = {
    "en": {
        "msg_high": "HIGH risk ({score}/100): This message contains multiple strong fraud indicators commonly seen in phishing, impersonation, or financial scams. Treat it as potentially dangerous.",
        "msg_medium": "MEDIUM risk ({score}/100): This message shows some warning signs associated with suspicious requests or social engineering. Verify independently before taking any action.",
        "msg_low_some": "LOW risk ({score}/100): Only minor caution signals were found. Still verify unexpected senders or links before sharing information.",
        "msg_low_none": "LOW risk ({score}/100): No configured scam patterns were detected. Remember: this does NOT guarantee the message is safe — new scams evolve every day.",
        "url_high": "HIGH risk ({score}/100): This URL shows several strong phishing or deception characteristics. Do NOT open it or enter any credentials.",
        "url_medium": "MEDIUM risk ({score}/100): This URL contains structural warning signs that warrant extra caution. Verify the official domain manually.",
        "url_low_some": "LOW risk ({score}/100): A minor caution pattern was found in this URL. Verify the site independently before logging in.",
        "url_low_none": "LOW risk ({score}/100): No configured URL warning patterns were found. This does NOT verify that the website is safe without live threat intelligence.",
    },
    "kn": {
        "msg_high": "ಹೆಚ್ಚಿನ ಅಪಾಯ ({score}/100): ಈ ಸಂದೇಶದಲ್ಲಿ ಫಿಶಿಂಗ್ ಅಥವಾ ಹಣಕಾಸು ವಂಚನೆಗಳಲ್ಲಿ ಸಾಮಾನ್ಯವಾಗಿ ಕಂಡುಬರುವ ಹಲವು ಪ್ರಬಲ ಚಿಹ್ನೆಗಳಿವೆ. ಇದನ್ನು ಅತ್ಯಂತ ಎಚ್ಚರಿಕೆಯಿಂದ ನಿರ್ವಹಿಸಿ.",
        "msg_medium": "ಮಧ್ಯಮ ಅಪಾಯ ({score}/100): ಈ ಸಂದೇಶದಲ್ಲಿ ಕೆಲವು ಸಂಶಯಾಸ್ಪದ ಎಚ್ಚರಿಕೆಯ ಚಿಹ್ನೆಗಳಿವೆ. ಯಾವುದೇ ಕ್ರಿಯೆ ತೆಗೆದುಕೊಳ್ಳುವ ಮೊದಲು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.",
        "msg_low_some": "ಕಡಿಮೆ ಅಪಾಯ ({score}/100): ಸಣ್ಣ ಎಚ್ಚರಿಕೆಯ ಚಿಹ್ನೆಗಳು ಮಾತ್ರ ಕಂಡುಬಂದಿವೆ. ಆದರೂ ಅನಿರೀಕ್ಷಿತ ಸಂದೇಶಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.",
        "msg_low_none": "ಕಡಿಮೆ ಅಪಾಯ ({score}/100): ಯಾವುದೇ ತಿಳಿದಿರುವ ವಂಚನೆ ಮಾದರಿಗಳು ಪತ್ತೆಯಾಗಿಲ್ಲ. ನೆನಪಿಡಿ: ಇದು ಸಂದೇಶ ಸುರಕ್ಷಿತವಾಗಿದೆ ಎಂಬ ಖಾತರಿ ಅಲ್ಲ.",
        "url_high": "ಹೆಚ್ಚಿನ ಅಪಾಯ ({score}/100): ಈ URL ನಲ್ಲಿ ಹಲವು ಪ್ರಬಲ ವಂಚನೆ ಲಕ್ಷಣಗಳಿವೆ. ಇದನ್ನು ತೆರೆಯಬೇಡಿ ಅಥವಾ ಯಾವುದೇ ಪಾಸ್‌ವರ್ಡ್ ನಮೂದಿಸಬೇಡಿ.",
        "url_medium": "ಮಧ್ಯಮ ಅಪಾಯ ({score}/100): ಈ URL ನಲ್ಲಿ ಎಚ್ಚರಿಕೆ ವಹಿಸಬೇಕಾದ ಕೆಲವು ಲಕ್ಷಣಗಳಿವೆ. ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನ ಹೆಸರನ್ನು ನೀವೇ ಪರಿಶೀಲಿಸಿ.",
        "url_low_some": "ಕಡಿಮೆ ಅಪಾಯ ({score}/100): ಈ URL ನಲ್ಲಿ ಸಣ್ಣ ಎಚ್ಚರಿಕೆ ಚಿಹ್ನೆ ಕಂಡುಬಂದಿದೆ. ಲಾಗಿನ್ ಆಗುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ.",
        "url_low_none": "ಕಡಿಮೆ ಅಪಾಯ ({score}/100): ಯಾವುದೇ ಸಂಶಯಾಸ್ಪದ URL ಮಾದರಿಗಳು ಪತ್ತೆಯಾಗಿಲ್ಲ. ಇದು ವೆಬ್‌ಸೈಟ್ ಸುರಕ್ಷಿತವಾಗಿದೆ ಎಂಬ ಖಾತರಿ ಅಲ್ಲ.",
    },
    "hi": {
        "msg_high": "उच्च जोखिम ({score}/100): इस संदेश में फ़िशिंग, नकल या वित्तीय धोखाधड़ी से जुड़े कई मजबूत संकेत मौजूद हैं। इसे संदिग्ध मानें और सावधानी बरतें।",
        "msg_medium": "मध्यम जोखिम ({score}/100): इस संदेश में कुछ चेतावनी संकेत हैं। कोई भी कदम उठाने से पहले आधिकारिक स्रोत से स्वतंत्र रूप से पुष्टि करें।",
        "msg_low_some": "कम जोखिम ({score}/100): केवल छोटे चेतावनी संकेत मिले हैं। फिर भी अनजान प्रेषकों या लिंक की जाँच करें।",
        "msg_low_none": "कम जोखिम ({score}/100): कोई ज्ञात घोटाला पैटर्न नहीं मिला। ध्यान दें: यह संदेश के सुरक्षित होने की गारंटी नहीं है।",
        "url_high": "उच्च जोखिम ({score}/100): इस URL में कई गंभीर फ़िशिंग या भ्रामक संकेत हैं। इसे न खोलें और कोई भी जानकारी दर्ज न करें।",
        "url_medium": "मध्यम जोखिम ({score}/100): इस URL में सावधानी बरतने योग्य कुछ संरचनात्मक संकेत हैं। आधिकारिक डोमेन की मैन्युअल पुष्टि करें।",
        "url_low_some": "कम जोखिम ({score}/100): इस URL में एक छोटा चेतावनी संकेत मिला है। लॉगिन करने से पहले जाँच लें।",
        "url_low_none": "कम जोखिम ({score}/100): कोई निर्धारित URL चेतावनी पैटर्न नहीं मिला। लाइव थ्रेट इंटेलिजेंस के बिना यह सुरक्षा की पुष्टि नहीं है।",
    },
}

RECOMMENDATIONS: Dict[str, Dict[str, list[str]]] = {
    "en": {
        "high": [
            "Do NOT share OTPs, passwords, ATM PINs, CVV, or bank account details.",
            "Do NOT click links, call phone numbers inside the message, or install unknown APK apps.",
            "Verify the request independently using the official app, website, or customer care number.",
            "Block and report the sender. In India, call 1930 or visit cybercrime.gov.in if you lost money.",
        ],
        "medium": [
            "Pause before acting — scammers rely on urgency and confusion.",
            "Verify the sender's identity through a separate, trusted official channel.",
            "Never approve unexpected UPI collect requests or share verification codes.",
            "Check the website domain letter by letter before entering any information.",
        ],
        "low": [
            "Stay cautious even when a risk score is low — new scam tactics appear daily.",
            "Verify unexpected payment, account, or reward requests independently.",
            "Never share OTPs or passwords with anyone claiming to be from a bank or government office.",
        ],
    },
    "kn": {
        "high": [
            "OTP, ಪಾಸ್‌ವರ್ಡ್, ATM PIN, CVV ಅಥವಾ ಬ್ಯಾಂಕ್ ವಿವರಗಳನ್ನು ಎಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
            "ಸಂದೇಶದಲ್ಲಿರುವ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ನೀಡಿದ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಬೇಡಿ ಮತ್ತು ಅಪರಿಚಿತ APK ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
            "ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್, ವೆಬ್‌ಸೈಟ್ ಅಥವಾ ಗ್ರಾಹಕ ಸೇವಾ ಸಂಖ್ಯೆಯ ಮೂಲಕ ನೀವೇ ಪರಿಶೀಲಿಸಿ.",
            "ವಂಚನೆಯಾಗಿದ್ದರೆ ತಕ್ಷಣ 1930 ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
        ],
        "medium": [
            "ತಕ್ಷಣ ಪ್ರತಿಕ್ರಿಯಿಸುವ ಮೊದಲು ಒಂದು ಕ್ಷಣ ಯೋಚಿಸಿ.",
            "ಬೇರೊಂದು ವಿಶ್ವಾಸಾರ್ಹ ಅಧಿಕೃತ ಮಾರ್ಗದಿಂದ ಕಳುಹಿಸಿದವರನ್ನು ಪರಿಶೀಲಿಸಿ.",
            "ಅನಿರೀಕ್ಷಿತ UPI ಕಲೆಕ್ಟ್ ವಿನಂತಿಗಳನ್ನು ಎಂದಿಗೂ ಅನುಮೋದಿಸಬೇಡಿ.",
            "ಯಾವುದೇ ಮಾಹಿತಿ ನೀಡುವ ಮೊದಲು ವೆಬ್‌ಸೈಟ್ ವಿಳಾಸವನ್ನು ಅಕ್ಷರಶಃ ಪರಿಶೀಲಿಸಿ.",
        ],
        "low": [
            "ಅಪಾಯದ ಅಂಕ ಕಡಿಮೆಯಿದ್ದರೂ ಎಚ್ಚರಿಕೆಯಿಂದಿರಿ — ಹೊಸ ವಂಚನೆ ವಿಧಾನಗಳು ಪ್ರತಿದಿನ ಬರುತ್ತವೆ.",
            "ಅನಿರೀಕ್ಷಿತ ಪಾವತಿ ಅಥವಾ ಬಹುಮಾನ ಸಂದೇಶಗಳನ್ನು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.",
            "OTP ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        ],
    },
    "hi": {
        "high": [
            "OTP, पासवर्ड, ATM PIN, CVV या बैंक खाता विवरण कभी साझा न करें।",
            "संदेश में दिए लिंक पर क्लिक न करें, दिए गए नंबर पर कॉल न करें और अनजान APK ऐप इंस्टॉल न करें।",
            "आधिकारिक ऐप, वेबसाइट या कस्टमर केयर नंबर से स्वतंत्र रूप से पुष्टि करें।",
            "प्रेषक को ब्लॉक व रिपोर्ट करें। भारत में धोखाधड़ी होने पर 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत दर्ज करें।",
        ],
        "medium": [
            "तुरंत कदम उठाने से पहले रुकें और शांत मन से जाँचें।",
            "किसी अलग, विश्वसनीय आधिकारिक माध्यम से भेजने वाले की पहचान सत्यापित करें।",
            "अप्रत्याशित UPI कलेक्ट अनुरोध को कभी मंज़ूरी न दें।",
            "कोई भी जानकारी डालने से पहले वेबसाइट का नाम एक-एक अक्षर जाँचें।",
        ],
        "low": [
            "कम स्कोर होने पर भी सतर्क रहें — ठगी के नए तरीके रोज़ सामने आते हैं।",
            "अप्रत्याशित भुगतान या इनाम संबंधी अनुरोध की स्वतंत्र रूप से पुष्टि करें।",
            "बैंक या सरकारी अधिकारी बनकर बात करने वाले किसी भी व्यक्ति को OTP/पासवर्ड न दें।",
        ],
    },
}


def normalize_lang(lang: str) -> str:
    """Return a supported language code, defaulting to English."""
    if not lang:
        return "en"
    code = lang.strip().lower()
    return code if code in SUPPORTED_LANGUAGES else "en"


def get_ui_bundle(lang: str) -> Dict[str, Any]:
    """Return UI strings and metadata for the chosen language."""
    code = normalize_lang(lang)
    return {
        "language": code,
        "language_name": LANGUAGE_NAMES[code],
        "strings": UI_TEXT[code],
    }


def translate_indicator(code: str, lang: str, fallback_title: str = "") -> Dict[str, str]:
    """Return localized title and description for a finding code."""
    target_lang = normalize_lang(lang)
    entry = INDICATOR_TRANSLATIONS.get(code)
    if entry and target_lang in entry:
        return entry[target_lang]
    if entry and "en" in entry:
        return entry["en"]
    return {
        "title": fallback_title or code,
        "detail": "Suspicious pattern detected by offline analyzer.",
    }


def get_explanation(scan_type: str, risk_level: str, score: int, has_findings: bool, lang: str) -> str:
    """Build a localized plain-language explanation for the score."""
    target_lang = normalize_lang(lang)
    prefix = "url" if scan_type == "url" else "msg"
    level = risk_level.lower()
    if level == "low":
        key = f"{prefix}_low_some" if has_findings else f"{prefix}_low_none"
    else:
        key = f"{prefix}_{level}"
    template = EXPLANATION_TEMPLATES[target_lang].get(key, EXPLANATION_TEMPLATES["en"][key])
    return template.format(score=score)


def get_recommendations(risk_level: str, lang: str) -> list[str]:
    """Return localized practical safety advice list for a risk tier."""
    target_lang = normalize_lang(lang)
    level = risk_level.lower()
    if level not in ("high", "medium", "low"):
        level = "low"
    return list(RECOMMENDATIONS[target_lang][level])


def get_risk_label(risk_level: str, lang: str) -> str:
    """Return localized label for LOW / MEDIUM / HIGH."""
    target_lang = normalize_lang(lang)
    key = f"risk_{risk_level.lower()}"
    return UI_TEXT[target_lang].get(key, risk_level.upper())
