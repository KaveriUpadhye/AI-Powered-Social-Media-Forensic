
import re
import ipaddress
from urllib.parse import urlparse

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "cutt.ly", "is.gd", "shorturl.at"
]

SUSPICIOUS_WORDS = [
    "login", "verify", "password",
    "free-money", "claim-prize",
    "urgent-payment", "account-update"
]


def check_url(url):

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    risks = []

    if not domain:
        risks.append("Invalid or missing domain")

    if parsed.scheme != "https":
        risks.append("URL does not use HTTPS")

    if "@" in parsed.netloc:
        risks.append("URL contains an @ symbol")

    if domain.startswith("xn--") or ".xn--" in domain:
        risks.append("Domain uses internationalized encoding")

    try:
        ipaddress.ip_address(domain)
        risks.append("URL uses an IP address instead of a domain")
    except ValueError:
        pass

    if domain.lower() in SHORTENERS:
        risks.append("URL uses a shortened link")

    if any(word in url.lower() for word in SUSPICIOUS_WORDS):
        risks.append("URL contains suspicious keywords")

    if parsed.port and parsed.port not in [80, 443]:
        risks.append("URL uses an unusual port")

    return {
        "url": url,
        "domain": domain,
        "risk_indicators": risks,
        "status": "Suspicious indicators found" if risks
                  else "No obvious suspicious indicators",
        "external_verification": "Not performed"
    }


if __name__ == "__main__":

    test_urls = [
        "https://google.com",
        "http://bit.ly/example",
        "http://192.168.1.1/login"
    ]

    for url in test_urls:
        print(check_url(url))
        print("-" * 50)
