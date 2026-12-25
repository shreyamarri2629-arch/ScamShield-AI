"""Safe, offline URL fraud-pattern analyzer for ScamShield AI.

IMPORTANT SAFETY GUARANTEE:
This module ONLY parses and inspects the URL string locally.
It NEVER performs HTTP requests, DNS lookups, redirects, or opens submitted links.
It also explicitly notes that absence of warning signs does NOT verify a URL is safe.
"""

import re
from typing import Any, Dict, List
from urllib.parse import unquote, urlparse

# Well-known URL shortener domains that mask the true destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink",
    "lnkd.in", "bit.do", "s.id", "v.gd", "clk.sh", "clck.ru",
}

# Frequently impersonated brands paired with their legitimate primary domains
PROTECTED_BRANDS: Dict[str, List[str]] = {
    "sbi": ["onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"],
    "onlinesbi": ["onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "pnb": ["pnbindia.in"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com", "google.com"],
    "googlepay": ["pay.google.com", "google.com"],
    "google": ["google.com", "google.co.in"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "paypal": ["paypal.com"],
    "uidai": ["uidai.gov.in"],
    "aadhaar": ["uidai.gov.in"],
    "incometax": ["incometax.gov.in"],
    "epfo": ["epfindia.gov.in"],
    "irctc": ["irctc.co.in"],
    "indiapost": ["indiapost.gov.in"],
    "airtel": ["airtel.in", "airtel.com"],
    "jio": ["jio.com"],
    "npci": ["npci.org.in"],
    "bhim": ["bhimupi.org.in", "npci.org.in"],
}

# Top-level domains frequently abused in disposable phishing campaigns
RISKY_TLDS = {
    ".xyz", ".top", ".click", ".buzz", ".gq", ".ml", ".cf", ".tk", ".ga",
    ".loan", ".work", ".rest", ".shop", ".online", ".site", ".win", ".vip",
    ".support", ".info", ".icu", ".cyou", ".cfd", ".sbs", ".zip", ".mov",
}

SUSPICIOUS_URL_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "banking", "update", "kyc", "account", "suspend", "blocked", "otp",
    "refund", "reward", "prize", "lottery", "claim", "free", "bonus",
    "wallet", "upi", "password", "auth", "confirm", "unlock", "loan",
    "instant-loan", "cashback",
]

RISKY_DOWNLOAD_EXTENSIONS = (
    ".apk", ".exe", ".msi", ".bat", ".cmd", ".scr", ".ps1", ".vbs", ".jar", ".zip", ".rar",
)


def _is_ip_address(host: str) -> bool:
    """Detect IPv4, bracketed IPv6, decimal, or hex-obfuscated IP hostnames."""
    if not host:
        return False
    # Standard IPv4
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return True
    # IPv6 (urlparse strips brackets)
    if ":" in host:
        return True
    # Pure integer/decimal IP obfuscation (e.g., http://2130706433)
    if re.match(r"^\d{8,12}$", host):
        return True
    # Hexadecimal IPv4 (e.g., 0x7f.0x0.0x0.0x1 or 0x7f000001)
    if re.match(r"^0x[0-9a-f]+(\.0x[0-9a-f]+){0,3}$", host, re.IGNORECASE):
        return True
    return False


def _host_matches_official(host: str, official_domains: List[str]) -> bool:
    """Return True if host is an exact official domain or a proper subdomain of it."""
    lowered = host.lower().rstrip(".")
    for official in official_domains:
        if lowered == official or lowered.endswith("." + official):
            return True
    return False


def _detect_brand_lookalike(host: str) -> List[str]:
    """Identify trusted brand keywords appearing inside unofficial domains."""
    lowered = host.lower()
    matched_brands: List[str] = []
    # Also test digit-for-letter substitutions common in typosquatting
    normalized = lowered.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"}))

    for brand, officials in PROTECTED_BRANDS.items():
        # Match brand keyword safely inside labels (avoid tiny false positives like 'sbi' in unrelated words?
        # Keep word-ish boundaries around short brand names).
        if len(brand) <= 4:
            pattern = rf"(^|[-.]){re.escape(brand)}([-.]|$|\d)"
        else:
            pattern = re.escape(brand)

        if re.search(pattern, lowered) or re.search(pattern, normalized):
            if not _host_matches_official(lowered, officials):
                matched_brands.append(brand.upper())
    return sorted(set(matched_brands))


def analyze_url(raw_url: str) -> Dict[str, Any]:
    """Analyze a URL string without opening or connecting to it.

    Returns a structured dictionary with indicator codes, evidence,
    rule score (0-100), and parsed URL metadata for UI display.
    """
    url = (raw_url or "").strip()
    findings: List[Dict[str, Any]] = []
    total_points = 0

    def add_finding(code: str, weight: int, evidence: str, severity: str = "medium") -> None:
        nonlocal total_points
        findings.append({
            "code": code,
            "weight": weight,
            "severity": severity,
            "evidence": evidence,
        })
        total_points += weight

    if not url:
        add_finding("url_invalid", 25, "Empty URL submitted.", "low")
        return {
            "url_valid": False,
            "raw_score": 0,
            "findings": findings,
            "parsed": {},
        }

    # Check if user supplied spaces or obvious non-URL junk
    if re.search(r"\s", url):
        add_finding("url_invalid", 25, "Contains unexpected whitespace.", "medium")

    candidate = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "https://" + url
    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))

    try:
        parsed = urlparse(candidate)
    except ValueError:
        add_finding("url_invalid", 30, "URL structure could not be parsed.", "medium")
        return {
            "url_valid": False,
            "raw_score": 30,
            "findings": findings,
            "parsed": {},
        }

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    decoded_url = unquote(url)

    # Reject dangerous non-web schemes such as javascript: or data:
    if has_explicit_scheme and scheme not in ("http", "https"):
        add_finding("url_deceptive_chars", 40, f"Non-web scheme detected: {scheme}:", "high")

    if scheme == "http" and has_explicit_scheme:
        add_finding("url_no_https", 14, "Uses unencrypted http://", "medium")

    if not host or ("." not in host and not _is_ip_address(host)):
        add_finding("url_invalid", 25, f"Unusual hostname: {host or 'missing'}", "medium")
    else:
        if _is_ip_address(host):
            add_finding("url_ip_host", 32, f"Raw IP host: {host}", "high")

        if host.startswith("xn--") or ".xn--" in host:
            add_finding("url_punycode", 28, f"Punycode domain: {host}", "high")

        # Check URL shorteners
        bare_host = host[4:] if host.startswith("www.") else host
        if bare_host in URL_SHORTENERS:
            add_finding("url_shortener", 24, f"Shortener domain: {bare_host}", "medium")

        # Excessive subdomain depth (e.g., sbi.login.verify.account.evil.xyz)
        labels = [lbl for lbl in host.split(".") if lbl]
        if len(labels) >= 5:
            add_finding("url_excessive_subdomains", 20, f"{len(labels)} domain labels ({host})", "high")
        elif len(labels) == 4 and bare_host not in URL_SHORTENERS and not _is_ip_address(host):
            add_finding("url_excessive_subdomains", 10, f"4 domain labels ({host})", "low")

        # Unusually long domain
        if len(host) > 45:
            add_finding("url_long_domain", 14, f"Domain length: {len(host)} chars", "medium")

        # Deceptive non-ASCII or excessive hyphens in hostname
        if any(ord(ch) > 127 for ch in host):
            add_finding("url_deceptive_chars", 30, "Non-ASCII characters in domain name", "high")
        elif host.count("-") >= 3:
            add_finding("url_deceptive_chars", 16, f"Excessive hyphens ({host.count('-')}) in domain", "medium")

        # Risky TLDs
        for tld in RISKY_TLDS:
            if host.endswith(tld):
                add_finding("url_risky_tld", 18, f"Domain extension: {tld}", "medium")
                break

        # Brand lookalike / impersonation
        impersonated = _detect_brand_lookalike(host)
        if impersonated:
            add_finding(
                "url_brand_lookalike",
                32,
                f"Mentions {', '.join(impersonated)} on unofficial host '{host}'",
                "high",
            )

    # Embedded '@' credential trick
    if parsed.username or parsed.password or re.search(r"@|%40", url, re.IGNORECASE):
        add_finding("url_embedded_creds", 30, "Contains '@' symbol / embedded credential pattern", "high")

    # Unusual network ports
    if parsed.port and parsed.port not in (80, 443):
        add_finding("url_unusual_port", 18, f"Non-standard port: {parsed.port}", "medium")

    # Very long URL string
    if len(url) > 120:
        add_finding("url_long_url", 12, f"URL length: {len(url)} chars", "low")

    # Suspicious path/host/query keywords
    combined_lower = f"{host}{path}?{query}".lower()
    found_keywords = []
    for kw in SUSPICIOUS_URL_KEYWORDS:
        if kw in combined_lower:
            found_keywords.append(kw)
    if found_keywords:
        # Higher weight if suspicious keyword appears inside the domain itself
        in_host = [kw for kw in found_keywords if kw in host]
        kw_weight = 22 if in_host else (14 if len(found_keywords) >= 2 else 8)
        kw_sev = "high" if len(in_host) >= 2 else ("medium" if in_host or len(found_keywords) >= 2 else "low")
        add_finding(
            "url_suspicious_keyword",
            kw_weight,
            f"Keywords: {', '.join(found_keywords[:6])}",
            kw_sev,
        )

    # Risky file download extensions in path
    path_lower = unquote(path).lower()
    for ext in RISKY_DOWNLOAD_EXTENSIONS:
        if path_lower.endswith(ext) or (ext + "?") in decoded_url.lower():
            add_finding("url_suspicious_ext", 26, f"Download extension: {ext}", "high")
            break

    # Cap total rule score to 100
    raw_score = min(total_points, 100)

    return {
        "url_valid": bool(host and ("." in host or _is_ip_address(host))),
        "raw_score": raw_score,
        "findings": findings,
        "parsed": {
            "scheme": scheme or "unknown",
            "host": host or "invalid",
            "port": parsed.port,
            "path": (path[:80] + "...") if len(path) > 80 else (path or "/"),
            "length": len(url),
            "has_query": bool(query),
        },
    }
