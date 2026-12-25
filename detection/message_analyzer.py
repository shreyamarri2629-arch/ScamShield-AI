"""Rule-based and NLP pattern analyzer for suspicious messages.

Inspects SMS, WhatsApp texts, emails, loan offers, KYC alerts, and job offers.
Produces:
- Structured indicator codes with weights and evidence
- Character-level match spans so the frontend can safely highlight warning signs
- Embedded URL extraction and inspection via url_analyzer (never opens URLs!)
"""

import re
from typing import Any, Dict, List

from detection.url_analyzer import analyze_url

# Weighted rule categories covering common Indian & global digital scam patterns
MESSAGE_RULES: List[Dict[str, Any]] = [
    {
        "code": "msg_otp",
        "weight": 30,
        "severity": "high",
        "patterns": [
            r"\b(?:share|send|tell|give|enter|forward|verify)\b.{0,28}\b(?:otp|one[- ]time password|verification code|auth code)\b",
            r"\b(?:otp|one[- ]time password|verification code)\b.{0,25}\b(?:share|send|required|expired|below|is)\b",
            r"\botp\b",
        ],
    },
    {
        "code": "msg_password",
        "weight": 28,
        "severity": "high",
        "patterns": [
            r"\b(?:password|passcode|atm pin|upi pin|mpin|cvv|card number|net ?banking id|bank details|account number|routing number)\b",
            r"\bpin\b.{0,18}\b(?:enter|share|reset|verify|required)\b",
            r"\b(?:share|send|enter|confirm)\b.{0,18}\b(?:pin|pwd|login details|credentials)\b",
        ],
    },
    {
        "code": "msg_urgent_payment",
        "weight": 20,
        "severity": "high",
        "patterns": [
            r"\b(?:urgent|immediately|act now|right now|asap|hurry|last warning|final notice|final reminder|do not ignore)\b",
            r"\bwithin\s+\d+\s*(?:min|mins|minutes?|hrs?|hours?|days?)\b",
            r"\b(?:pay now|send money immediately|urgent payment|expire[sd]? today|today only|tonight)\b",
        ],
    },
    {
        "code": "msg_prize",
        "weight": 22,
        "severity": "medium",
        "patterns": [
            r"\b(?:you(?:'ve| have) won|congratulations.{0,25}(?:won|winner|selected|prize|lucky))\b",
            r"\b(?:claim your prize|claim reward|lottery winner|lucky draw|free gift|cashback reward|bumper prize|kbc lottery|jackpot)\b",
            r"\b(?:won|winner of)\s+(?:rs\.?|inr|usd|\$|₹)\s?[\d,]+",
        ],
    },
    {
        "code": "msg_loan",
        "weight": 26,
        "severity": "medium",
        "patterns": [
            r"\b(?:guaranteed (?:instant )?loan|instant (?:pre[- ]?approved )?loan|pre[- ]?approved loan|loan approved|zero interest loan|no documents? required|no cibil|without collateral)\b",
            r"\b(?:double your money|instant profit|guaranteed returns?|risk[- ]?free investment|high returns? daily)\b",
            r"\b(?:processing fee|registration fee|advance fee).{0,25}(?:loan|approved|release)\b",
        ],
    },
    {
        "code": "msg_impersonation",
        "weight": 18,
        "severity": "medium",
        "patterns": [
            r"\b(?:sbi|hdfc|icici|axis bank|kotak|pnb|canara bank|bank of baroda|rbi|reserve bank|npci|bhim)\b",
            r"\b(?:income tax|gst department|epfo|uidai|aadhaar|customs|cyber ?crime|police|cbi|enforcement directorate|supreme court|trai)\b",
            r"\b(?:electricity board|bescom|msedcl|fedex|dhl|india post|airtel|jio|vi telecom)\b",
            r"\b(?:dear customer|dear user|valued customer|dear account holder)\b",
        ],
    },
    {
        "code": "msg_threat",
        "weight": 24,
        "severity": "high",
        "patterns": [
            r"\b(?:account (?:will be |is |has been )?(?:blocked|suspended|frozen|deactivated|closed|locked))\b",
            r"\b(?:sim (?:will be )?(?:blocked|disconnected|deactivated)|power (?:will be )?(?:cut|disconnected))\b",
            r"\b(?:digital arrest|arrest warrant|legal action|court notice|criminal case|penalty|seized|fir filed)\b",
            r"\b(?:unauthorized (?:login|transaction|access)|suspicious activity detected)\b",
        ],
    },
    {
        "code": "msg_financial_request",
        "weight": 24,
        "severity": "high",
        "patterns": [
            r"\b(?:transfer|send|deposit|pay)\s+(?:rs\.?|inr|usd|\$|₹)?\s*[\d,]{2,}",
            r"\b(?:transfer|send|deposit|pay)\b.{0,22}\b(?:advance|processing|registration|delivery|verification)\s+(?:fee|charge|amount|payment)\b",
            r"\b(?:upi collect|approve.{0,18}upi|scan.{0,15}qr.{0,18}(?:receive|money|refund)|processing fee|advance fee|advance payment|gift card|crypto|bitcoin|usdt)\b",
            r"\b(?:refund.{0,28}(?:approved|receive|claim|click|link|verify|pin|apk|support app)|wrong transfer.{0,25}return)\b",
        ],
    },
    {
        "code": "msg_kyc_block",
        "weight": 24,
        "severity": "high",
        "patterns": [
            r"\b(?:kyc|pan card|aadhaar|aadhar|e-?kyc).{0,25}(?:update|expired|pending|suspended|blocked|verify|mandatory|incomplete)\b",
            r"\b(?:update|complete|verify)\s+(?:your\s+)?(?:kyc|pan|aadhaar|aadhar)\b",
        ],
    },
    {
        "code": "msg_remote_access",
        "weight": 36,
        "severity": "high",
        "patterns": [
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen ?shar(?:e|ing))\b",
            r"\b(?:download|install).{0,24}(?:\.apk|apk file|support app|verification app)\b",
        ],
    },
    {
        "code": "msg_job_task",
        "weight": 20,
        "severity": "medium",
        "patterns": [
            r"\b(?:part[- ]?time job|work from home|daily income|earn\s+(?:rs\.?|inr|₹)?\s*\d{3,5}\s*(?:per day|daily|/\s*day))\b",
            r"\b(?:like (?:youtube )?videos|rate apps|telegram task|prepaid task|hotel review job)\b",
        ],
    },
]

# Matches URLs including bare domains with suspicious paths
EMBEDDED_URL_PATTERN = re.compile(
    r"(?:https?://[^\s<>\"')]+|www\.[^\s<>\"')]+|\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\/[^\s<>\"')]*)",
    re.IGNORECASE,
)


def _extract_embedded_urls(text: str) -> List[str]:
    """Extract unique URLs appearing inside a message without opening them."""
    seen = set()
    urls: List[str] = []
    for match in EMBEDDED_URL_PATTERN.finditer(text):
        candidate = match.group(0).rstrip(".,;:!?)")
        if len(candidate) < 6:
            continue
        # Avoid false positives like "Rs.500/day"
        if re.match(r"^(?:rs|mr|ms|dr|no)\.", candidate, re.IGNORECASE):
            continue
        lowered = candidate.lower()
        if lowered not in seen:
            seen.add(lowered)
            urls.append(candidate)
    return urls[:5]


def _merge_spans(spans: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort and deduplicate overlapping match spans for clean UI highlighting."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s["start"], -(s["end"] - s["start"])))
    merged: List[Dict[str, Any]] = []
    severity_rank = {"low": 1, "medium": 2, "high": 3}

    for span in ordered:
        if not merged or span["start"] >= merged[-1]["end"]:
            merged.append(dict(span))
        else:
            prev = merged[-1]
            prev["end"] = max(prev["end"], span["end"])
            if severity_rank.get(span["severity"], 1) > severity_rank.get(prev["severity"], 1):
                prev["severity"] = span["severity"]
                prev["code"] = span["code"]
    return merged


def _compute_nlp_style_signals(message: str) -> Dict[str, Any]:
    """Lightweight offline NLP text signals (urgency punctuation, ALL CAPS ratio, etc.)."""
    alpha_chars = [c for c in message if c.isalpha()]
    upper_ratio = (sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)) if alpha_chars else 0.0
    exclamation_count = message.count("!")
    currency_mentions = len(re.findall(r"(?:₹|rs\.?|inr|usd|\$)\s*\d", message, re.IGNORECASE))
    phone_mentions = len(re.findall(r"\b(?:\+91[-\s]?)?[6-9]\d{9}\b", message))

    bonus_points = 0
    if len(alpha_chars) >= 20 and upper_ratio >= 0.45:
        bonus_points += 6
    if exclamation_count >= 3:
        bonus_points += 5
    if currency_mentions >= 1 and phone_mentions >= 1:
        bonus_points += 6

    return {
        "upper_ratio": round(upper_ratio, 2),
        "exclamation_count": exclamation_count,
        "currency_mentions": currency_mentions,
        "phone_mentions": phone_mentions,
        "bonus_points": bonus_points,
    }


def analyze_message(message: str) -> Dict[str, Any]:
    """Analyze a suspicious text message and inspect any embedded URLs."""
    text = (message or "").strip()
    if not text:
        return {
            "raw_score": 0,
            "findings": [],
            "highlights": [],
            "embedded_urls": [],
            "style_signals": {},
        }

    findings: List[Dict[str, Any]] = []
    highlights: List[Dict[str, Any]] = []
    total_points = 0

    for rule in MESSAGE_RULES:
        matched_snippets: List[str] = []
        for pat in rule["patterns"]:
            for match in re.finditer(pat, text, re.IGNORECASE):
                snippet = match.group(0).strip()
                if snippet:
                    matched_snippets.append(snippet)
                    highlights.append({
                        "start": match.start(),
                        "end": match.end(),
                        "code": rule["code"],
                        "severity": rule["severity"],
                    })
        if matched_snippets:
            unique_evidence = []
            seen_ev = set()
            for snip in matched_snippets:
                low = snip.lower()
                if low not in seen_ev:
                    seen_ev.add(low)
                    unique_evidence.append(snip[:60])
            findings.append({
                "code": rule["code"],
                "weight": rule["weight"],
                "severity": rule["severity"],
                "evidence": ", ".join(unique_evidence[:3]),
            })
            total_points += rule["weight"]

    # Avoid false positive HIGH risk for normal bank alerts that ONLY mention a bank name
    # (e.g., "Dear customer, your SBI balance is Rs 5000") with zero other risk categories.
    finding_codes = {f["code"] for f in findings}
    if finding_codes == {"msg_impersonation"}:
        findings[0]["weight"] = 6
        findings[0]["severity"] = "low"
        total_points = 6

    # Check if message says "never / do not share OTP/PIN/password" (defensive bank alert!)
    # and suppress false-positive credential alerts ONLY when no coercive/scam indicators exist.
    lowered_text = text.lower()
    coercive_codes = finding_codes - {"msg_otp", "msg_password", "msg_impersonation"}
    if ({"msg_otp", "msg_password"} & finding_codes) and not coercive_codes and re.search(
        r"\b(?:never|do not|don't|dont)\s+share\s+(?:your\s+|this\s+|the\s+)?(?:otp|pin|password|cvv|passcode)\b",
        lowered_text,
    ):
        suppressed_weight = sum(
            f["weight"] for f in findings if f["code"] in ("msg_otp", "msg_password")
        )
        total_points = max(0, total_points - suppressed_weight)
        findings = [f for f in findings if f["code"] not in ("msg_otp", "msg_password")]
        highlights = [h for h in highlights if h["code"] not in ("msg_otp", "msg_password")]

    # Inspect embedded URLs offline
    extracted_urls = _extract_embedded_urls(text)
    embedded_results: List[Dict[str, Any]] = []
    max_url_score = 0

    for u in extracted_urls:
        url_res = analyze_url(u)
        max_url_score = max(max_url_score, url_res["raw_score"])
        embedded_results.append({
            "url": u,
            "score": url_res["raw_score"],
            "indicator_codes": [f["code"] for f in url_res["findings"]],
        })
        # Add highlight span for suspicious embedded URLs
        if url_res["raw_score"] >= 18:
            idx = text.find(u)
            if idx != -1:
                highlights.append({
                    "start": idx,
                    "end": idx + len(u),
                    "code": "msg_suspicious_link",
                    "severity": "high" if url_res["raw_score"] >= 45 else "medium",
                })

    if max_url_score >= 18:
        url_weight = min(30, max(14, int(max_url_score * 0.45)))
        findings.append({
            "code": "msg_suspicious_link",
            "weight": url_weight,
            "severity": "high" if max_url_score >= 45 else "medium",
            "evidence": f"{len(extracted_urls)} URL(s) inspected; peak URL score {max_url_score}/100",
        })
        total_points += url_weight

    # Add subtle NLP writing-style signals ONLY when at least one fraud indicator exists
    style_signals = _compute_nlp_style_signals(text)
    if findings:
        total_points += style_signals["bonus_points"]

    raw_score = min(100, total_points)

    return {
        "raw_score": raw_score,
        "findings": findings,
        "highlights": _merge_spans(highlights),
        "embedded_urls": embedded_results,
        "style_signals": style_signals,
    }
