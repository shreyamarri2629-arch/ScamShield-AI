import re
from urllib.parse import urlparse

SUSPICIOUS_PATTERNS = {
    "Sensitive information request": [
        r"\botp\b", r"\bpassword\b", r"\bpin\b",
        r"\bbank details\b", r"\bcard number\b",
        r"\bcvv\b", r"\bverification code\b"
    ],
    "Urgent or threatening language": [
        r"\bimmediately\b", r"\burgent\b",
        r"\bwithin \d+ hours?\b", r"\baccount blocked\b",
        r"\baccount suspended\b", r"\blast warning\b"
    ],
    "Unexpected rewards or prizes": [
        r"\byou have won\b", r"\bclaim your prize\b",
        r"\bfree gift\b", r"\blottery winner\b",
        r"\bcashback\b"
    ],
    "Suspicious financial offers": [
        r"\bguaranteed loan\b", r"\bno documents required\b",
        r"\bdouble your money\b", r"\binstant profit\b"
    ]
}

def analyze_message(message):
    text = message.lower()
    findings = []

    for category, patterns in SUSPICIOUS_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text):
                findings.append(category)
                break

    score = min(len(findings) * 22, 100)

    if score >= 60:
        risk = "High"
    elif score >= 22:
        risk = "Medium"
    else:
        risk = "Low"

    if not findings:
        explanation = "No known suspicious patterns were detected. This does not guarantee the message is safe."
    else:
        explanation = "The message contains indicators that may be associated with scams."

    return {
        "score": score,
        "risk": risk,
        "findings": findings,
        "explanation": explanation,
        "recommendation": get_recommendation(findings)
    }


def get_recommendation(findings):
    if findings:
        return (
            "Do not share OTPs, passwords or banking details. "
            "Avoid clicking unknown links. Verify the sender "
            "through an independent official channel."
        )

    return (
        "Stay cautious. Verify unexpected requests independently "
        "and never share sensitive information."
    )


def analyze_url(url):
    url = url.strip()
    findings = []

    if not url:
        return {
            "score": 0,
            "risk": "Unknown",
            "findings": ["Please enter a URL."],
            "explanation": "No URL was provided.",
            "recommendation": "Enter a URL to analyse."
        }

    candidate = url if "://" in url else "https://" + url

    try:
        parsed = urlparse(candidate)
        host = parsed.hostname

        if parsed.scheme != "https":
            findings.append("URL does not use HTTPS")

        if not host or "." not in host:
            findings.append("Invalid or unusual domain")
        else:
            if host.startswith("xn--") or ".xn--" in host:
                findings.append("Internationalized domain name")

            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                findings.append("IP address used as hostname")

            if host.count(".") >= 4:
                findings.append("Unusually long subdomain")

            if len(host) > 50:
                findings.append("Unusually long domain")

        if parsed.username or parsed.password:
            findings.append("URL contains embedded login credentials")

        if parsed.port and parsed.port not in (80, 443):
            findings.append("Unusual network port")

        if len(url) > 150:
            findings.append("Unusually long URL")

        if re.search(r"@|%40", url, re.I):
            findings.append("Contains an @ character")

        if any(word in host.lower() for word in [
            "login", "verify", "secure", "banking"
        ]):
            findings.append("Contains a sensitive-looking domain keyword")

        score = min(len(findings) * 18, 100)

        if score >= 60:
            risk = "High"
        elif score >= 18:
            risk = "Medium"
        else:
            risk = "Low"

        return {
            "score": score,
            "risk": risk,
            "findings": findings,
            "explanation": (
                "Potentially suspicious URL characteristics were found."
                if findings else
                "No configured URL warning patterns were found. "
                "This does not establish that the website is safe."
            ),
            "recommendation": (
                "Do not enter passwords or payment details until "
                "you independently verify the website."
            )
        }

    except ValueError:
        return {
            "score": 0,
            "risk": "Unknown",
            "findings": ["URL could not be parsed."],
            "explanation": "The URL format appears invalid.",
            "recommendation": "Check the URL and try again."
        }