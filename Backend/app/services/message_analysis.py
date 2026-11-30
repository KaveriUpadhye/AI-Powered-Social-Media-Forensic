
import re
from urllib.parse import urlparse


def analyze_message(message):

    if not message or not message.strip():
        raise ValueError("Please enter a message to analyze.")

    text = message.strip()
    evidence = []
    extracted_urls = []

    rules = {
        "Urgency or pressure": {
            "patterns": [
                r"\bact immediately\b",
                r"\bwithin \d+ hours\b",
                r"\blimited time\b",
                r"\baccount will be blocked\b",
                r"\bact now\b",
                r"\burgent\b"
            ],
            "risk": 10
        },

        "Payment request": {
            "patterns": [
                r"\bregistration fee\b",
                r"\bprocessing fee\b",
                r"\bpay now\b",
                r"\badvance payment\b",
                r"\btransfer money\b",
                r"\bpay.*(?:job|offer|selection)\b"
            ],
            "risk": 25
        },

        "Sensitive information request": {
            "patterns": [
                r"\bshare your otp\b",
                r"\bsend your otp\b",
                r"\bshare your password\b",
                r"\bprovide your pin\b",
                r"\bshare your bank details\b",
                r"\benter your card details\b"
            ],
            "risk": 30
        },

        "Suspicious reward or job offer": {
            "patterns": [
                r"\byou have won\b",
                r"\bclaim your prize\b",
                r"\bguaranteed income\b",
                r"\bselected for a job\b",
                r"\bwork from home.*(?:earn|income)\b"
            ],
            "risk": 15
        },

        "Threatening language": {
            "patterns": [
                r"\blegal action\b",
                r"\byour account.*suspended\b",
                r"\bpolice will arrest\b",
                r"\byour account.*blocked\b"
            ],
            "risk": 20
        }
    }

    risk_score = 0

    for category, rule in rules.items():

        matches = []

        for pattern in rule["patterns"]:
            found = re.findall(
                pattern,
                text,
                flags=re.IGNORECASE
            )
            matches.extend(found)

        if matches:
            evidence.append({
                "category": category,
                "matched_indicators": list(set(matches)),
                "risk_points": rule["risk"]
            })

            risk_score += rule["risk"]

    urls = re.findall(
        r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
        text,
        flags=re.IGNORECASE
    )

    for url in urls:

        clean_url = url.rstrip(".,!?;:)")

        if clean_url.startswith("www."):
            parsed = urlparse("http://" + clean_url)
        else:
            parsed = urlparse(clean_url)

        extracted_urls.append({
            "url": clean_url,
            "domain": parsed.netloc,
            "status": "NOT_YET_VERIFIED"
        })

        risk_score += 5

    risk_score = min(risk_score, 100)

    if risk_score >= 50:
        verdict = "SUSPICIOUS"
    elif risk_score >= 20:
        verdict = "NEEDS_REVIEW"
    else:
        verdict = "NO_SUSPICIOUS_INDICATORS_FOUND"

    return {
        "verdict": verdict,
        "risk_score": risk_score,
        "evidence": evidence,
        "extracted_urls": extracted_urls,
        "message_content": text,
        "explanation": (
            "Multiple risk indicators were detected. "
            "Verify the sender and requests before taking action."
            if evidence
            else
            "No configured suspicious patterns were detected. "
            "This does not prove that the message is genuine."
        )
    }
