"""
Rule-based phishing URL indicator checker.

This tool examines the URL string only. It does not visit the website,
verify ownership, inspect page content, or guarantee that a site is safe.
"""
import ipaddress
import re
from urllib.parse import urlparse, unquote

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "shorturl.at"
}
SUSPICIOUS_TERMS = {
    "login", "verify", "account", "update", "secure", "banking",
    "password", "signin", "confirm", "wallet", "payment", "support"
}

def analyze_url(raw_url: str) -> dict:
    raw_url = (raw_url or "").strip()
    if not raw_url:
        return {"error": "Please enter a website URL."}
    if len(raw_url) > 2048:
        return {"error": "URL is too long (maximum 2,048 characters)."}

    candidate = raw_url if "://" in raw_url else "https://" + raw_url
    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
        # Accessing .port can raise ValueError for malformed ports.
        port = parsed.port
    except ValueError:
        return {"error": "The URL format or port number is invalid."}

    if parsed.scheme not in ("http", "https") or not hostname:
        return {"error": "Enter a valid website address beginning with http:// or https://."}

    hostname = hostname.lower().rstrip(".")
    if any(ch.isspace() for ch in raw_url):
        return {"error": "The URL must not contain spaces."}

    score = 0
    findings = []

    def flag(points, title, detail):
        nonlocal score
        score += points
        findings.append({"title": title, "detail": detail, "points": points})

    if parsed.scheme != "https":
        flag(10, "No HTTPS", "The address uses HTTP rather than encrypted HTTPS.")
    if "@" in parsed.netloc:
        flag(20, "At-sign in address", "An @ symbol can make the real destination harder to recognize.")
    try:
        ipaddress.ip_address(hostname)
        flag(25, "IP address used as host", "The website uses a raw IP address instead of a recognizable domain.")
    except ValueError:
        pass
    if "xn--" in hostname:
        flag(20, "Punycode domain", "Internationalized domain encoding can be used in look-alike addresses.")
    if hostname in SHORTENERS:
        flag(15, "URL shortener", "The shortened link hides its final destination.")
    labels = hostname.split(".")
    if len(labels) >= 5:
        flag(10, "Many subdomains", f"The hostname contains {len(labels)} labels.")
    if hostname.count("-") >= 2:
        flag(8, "Multiple hyphens", "Several hyphens appear in the hostname.")
    if len(raw_url) > 100:
        flag(8, "Unusually long URL", "Long addresses can hide confusing paths or parameters.")
    if port and port not in (80, 443):
        flag(10, "Unusual port", f"The address specifies port {port}.")
    decoded = unquote(raw_url).lower()
    matched_terms = sorted(term for term in SUSPICIOUS_TERMS if term in decoded)
    if matched_terms:
        flag(min(15, 5 + 2 * len(matched_terms)), "Sensitive-action wording",
             "The URL contains terms often seen in account or payment lures: " + ", ".join(matched_terms[:6]) + ".")
    if re.search(r"%[0-9a-fA-F]{2}", raw_url):
        flag(5, "Encoded characters", "The URL contains percent-encoded characters.")

    score = min(score, 100)
    if score >= 40:
        risk = "High Risk"
        category = "high"
        summary = "Several warning signs were found. Avoid opening this link unless independently verified."
    elif score >= 20:
        risk = "Suspicious"
        category = "medium"
        summary = "Some warning signs were found. Verify the domain through an official source before proceeding."
    else:
        risk = "Low Risk Indicators"
        category = "low"
        summary = "Few rule-based warning signs were detected. This does not prove the website is legitimate."

    if not findings:
        findings.append({
            "title": "No listed warning pattern detected",
            "detail": "The URL did not match the limited rules in this educational checker.",
            "points": 0
        })

    return {
        "url": raw_url,
        "hostname": hostname,
        "risk": risk,
        "category": category,
        "score": score,
        "summary": summary,
        "findings": findings,
        "https": parsed.scheme == "https"
    }
