"""Comprehensive unit and integration tests for ScamShield AI.

Covers:
- Message scanning (scam vs legitimate vs defensive bank OTP alerts)
- Embedded URL extraction and scoring inside messages
- URL scanning (IP host, shorteners, punycode, '@', brand lookalikes, HTTP, clean URL)
- Risk scoring boundaries and honest offline engine metadata
- Multi-language translations (English, Kannada, Hindi)
- SQLite scan history CRUD, sensitive data masking, and SQL-injection safety
- Flask routes, security headers, input validation, and XSS-safe handling
"""

import json
import os
import tempfile
import unittest

# Configure isolated temporary SQLite DB before importing app
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["SCAMSHIELD_DB_PATH"] = os.path.join(_TMP_DIR.name, "test_scamshield.db")

import app as scam_app  # noqa: E402
from database.db import clear_history, init_db, mask_sensitive_data  # noqa: E402
from detection.translations import (  # noqa: E402
    INDICATOR_TRANSLATIONS,
    SUPPORTED_LANGUAGES,
    UI_TEXT,
)


class ScamShieldTestCase(unittest.TestCase):
    def setUp(self):
        scam_app.app.config["TESTING"] = True
        self.client = scam_app.app.test_client()
        init_db()
        clear_history()

    # ------------------------------------------------------------------
    # Page Routes & Security Headers
    # ------------------------------------------------------------------

    def test_html_pages_load_with_security_headers(self):
        routes = ["/", "/message-scanner", "/url-scanner", "/history", "/awareness"]
        for route in routes:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f"Failed route: {route}")
            self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("default-src 'self'", res.headers.get("Content-Security-Policy", ""))

    def test_404_routes(self):
        res_html = self.client.get("/does-not-exist")
        self.assertEqual(res_html.status_code, 404)
        res_api = self.client.get("/api/does-not-exist")
        self.assertEqual(res_api.status_code, 404)
        self.assertIn("error", res_api.get_json())

    def test_health_endpoint_honest_engine(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertFalse(data["engine"]["external_ai_connected"])
        self.assertEqual(set(data["supported_languages"]), {"en", "kn", "hi"})

    # ------------------------------------------------------------------
    # Message Scanning Tests
    # ------------------------------------------------------------------

    def test_high_risk_kyc_otp_message(self):
        payload = {
            "message": (
                "URGENT! Dear Customer, your SBI KYC has expired. Your account will be "
                "blocked within 2 hours. Share your OTP 482910 at http://sbi-kyc-verify.xyz/login"
            ),
            "channel": "sms",
            "language": "en",
        }
        res = self.client.post("/api/scan-message", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["risk_level"], "HIGH")
        self.assertGreaterEqual(data["score"], 60)
        codes = {f["code"] for f in data["findings"]}
        self.assertIn("msg_otp", codes)
        self.assertIn("msg_kyc_block", codes)
        self.assertIn("msg_threat", codes)
        self.assertIn("msg_suspicious_link", codes)
        self.assertTrue(len(data["highlights"]) >= 3)
        self.assertTrue(len(data["embedded_urls"]) >= 1)

    def test_prize_and_loan_scam_messages(self):
        prize = self.client.post("/api/scan-message", json={
            "message": "Congratulations! You have won Rs 25,00,000 in KBC lucky draw. Pay Rs 4999 processing fee via UPI now!",
            "channel": "whatsapp",
        }).get_json()
        self.assertIn(prize["risk_level"], ("MEDIUM", "HIGH"))
        self.assertTrue(any(f["code"] == "msg_prize" for f in prize["findings"]))

        loan = self.client.post("/api/scan-message", json={
            "message": "Guaranteed instant loan approved! No documents required and no CIBIL. Send advance fee Rs 1999.",
            "channel": "loan",
        }).get_json()
        self.assertIn(loan["risk_level"], ("MEDIUM", "HIGH"))
        self.assertTrue(any(f["code"] == "msg_loan" for f in loan["findings"]))

    def test_legitimate_messages_remain_low_risk(self):
        samples = [
            "Hey, are we meeting at the college library at 4 PM for hackathon prep?",
            "Your login verification code is 123456. Never share your OTP with anyone.",
            "Dear customer, your monthly SBI statement is ready in the official app.",
            "Happy birthday! Have a wonderful year ahead.",
        ]
        for msg in samples:
            res = self.client.post("/api/scan-message", json={"message": msg, "channel": "sms"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(data["risk_level"], "LOW", f"False positive on: {msg} -> {data}")
            self.assertLess(data["score"], 25)

    def test_message_input_validation_and_xss_safety(self):
        empty = self.client.post("/api/scan-message", json={"message": "   "})
        self.assertEqual(empty.status_code, 400)

        too_long = self.client.post("/api/scan-message", json={"message": "a" * 6000})
        self.assertEqual(too_long.status_code, 400)

        xss_text = "<script>alert('xss')</script> urgent share OTP"
        res = self.client.post("/api/scan-message", json={"message": xss_text})
        self.assertEqual(res.status_code, 200)
        # Ensure history page escapes stored HTML/script payloads
        hist_html = self.client.get("/history").get_data(as_text=True)
        self.assertNotIn("<script>alert('xss')</script>", hist_html)
        self.assertIn("&lt;script&gt;", hist_html)

    # ------------------------------------------------------------------
    # URL Scanning Tests
    # ------------------------------------------------------------------

    def test_high_risk_urls(self):
        suspicious_urls = [
            ("http://sbi-login-verify.account-update.xyz/kyc/confirm.apk", {"url_brand_lookalike", "url_suspicious_ext"}),
            ("http://192.168.1.45:8080/banking/login", {"url_ip_host", "url_unusual_port", "url_no_https"}),
            ("https://onlinesbi.sbi@evil-verify.top/secure-login", {"url_embedded_creds", "url_risky_tld"}),
            ("https://xn--pypal-4ve.com/signin", {"url_punycode"}),
        ]
        for url, expected_codes in suspicious_urls:
            res = self.client.post("/api/scan-url", json={"url": url, "language": "en"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            found_codes = {f["code"] for f in data["findings"]}
            for code in expected_codes:
                self.assertIn(code, found_codes, f"Missing {code} for {url}: {found_codes}")
            self.assertIn(data["risk_level"], ("MEDIUM", "HIGH"))

    def test_url_shortener_and_clean_url(self):
        short_res = self.client.post("/api/scan-url", json={"url": "http://bit.ly/claim-prize"}).get_json()
        self.assertTrue(any(f["code"] == "url_shortener" for f in short_res["findings"]))
        self.assertIn(short_res["risk_level"], ("MEDIUM", "HIGH"))

        clean_res = self.client.post("/api/scan-url", json={"url": "https://www.python.org/downloads/"}).get_json()
        self.assertEqual(clean_res["risk_level"], "LOW")
        self.assertEqual(clean_res["score"], 0)
        self.assertIn("NOT verify", clean_res["explanation"])

    def test_url_validation(self):
        self.assertEqual(self.client.post("/api/scan-url", json={"url": ""}).status_code, 400)
        self.assertEqual(self.client.post("/api/scan-url", json={"url": "x" * 2500}).status_code, 400)

    # ------------------------------------------------------------------
    # Multi-Language Translation Tests (EN, KN, HI)
    # ------------------------------------------------------------------

    def test_translation_dictionaries_complete(self):
        base_keys = set(UI_TEXT["en"].keys())
        for lang in SUPPORTED_LANGUAGES:
            self.assertEqual(set(UI_TEXT[lang].keys()), base_keys, f"UI keys mismatch for {lang}")
        for code, translations in INDICATOR_TRANSLATIONS.items():
            for lang in SUPPORTED_LANGUAGES:
                self.assertIn(lang, translations, f"Missing {lang} for indicator {code}")
                self.assertTrue(translations[lang]["title"])
                self.assertTrue(translations[lang]["detail"])

    def test_language_switching_api(self):
        for lang in ("kn", "hi", "en"):
            res = self.client.post("/api/set-language", json={"language": lang})
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.get_json()["language"], lang)

            scan = self.client.post("/api/scan-message", json={
                "message": "Urgent! Share your OTP immediately.",
                "language": lang,
            }).get_json()
            self.assertEqual(scan["language"], lang)
            if lang == "kn":
                self.assertIn("ಅಪಾಯ", scan["risk_label"])
            elif lang == "hi":
                self.assertIn("जोखिम", scan["risk_label"])

    # ------------------------------------------------------------------
    # SQLite History, Credential Masking & SQL Injection Tests
    # ------------------------------------------------------------------

    def test_sensitive_data_masking(self):
        masked_text, was_masked = mask_sensitive_data(
            "My OTP is 482910 and card 4532 1111 2222 3333 email test@example.com"
        )
        self.assertTrue(was_masked)
        self.assertNotIn("482910", masked_text)
        self.assertNotIn("4532 1111 2222 3333", masked_text)
        self.assertNotIn("test@example.com", masked_text)

    def test_history_crud_and_sql_injection_safety(self):
        r1 = self.client.post("/api/scan-message", json={
            "message": "Share OTP 998877 immediately'; DROP TABLE scan_history; --",
            "channel": "sms",
        }).get_json()
        r2 = self.client.post("/api/scan-url", json={
            "url": "http://bit.ly/demo-link",
        }).get_json()

        hist = self.client.get("/api/history").get_json()
        self.assertEqual(hist["stats"]["total_scans"], 2)
        # Ensure OTP was masked before persistence
        previews = " ".join(item["preview"] for item in hist["items"])
        self.assertNotIn("998877", previews)

        # Filter by type
        only_urls = self.client.get("/api/history?type=url").get_json()
        self.assertEqual(len(only_urls["items"]), 1)
        self.assertEqual(only_urls["items"][0]["scan_type"], "url")

        # SQL injection attempt on query filter should safely return all/empty without error
        sqli_filter = self.client.get("/api/history?type=url' OR '1'='1")
        self.assertEqual(sqli_filter.status_code, 200)

        # Delete single item
        del_res = self.client.delete(f"/api/history/{r1['scan_id']}")
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(del_res.get_json()["stats"]["total_scans"], 1)

        # Delete missing item returns 404
        self.assertEqual(self.client.delete("/api/history/999999").status_code, 404)

        # Clear all
        clr = self.client.delete("/api/history/clear").get_json()
        self.assertTrue(clr["cleared"])
        self.assertEqual(clr["stats"]["total_scans"], 0)
        self.assertIsNotNone(r2["scan_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
