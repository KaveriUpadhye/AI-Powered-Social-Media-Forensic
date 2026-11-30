
import re


def assess_image_risk(analysis_data):

    risks = []
    warnings = []

    # 1. Check extracted URLs
    for result in analysis_data.get("url_safety_results", []):
        risks.extend(result.get("risk_indicators", []))

        if result.get("status") == "Suspicious indicators found":
            risks.append("Suspicious URL detected")

   
    # 3. Check suspicious messages using OCR
    text = " ".join(
        item.get("text", "")
        for item in analysis_data.get("extracted_text", [])
    ).lower()

    suspicious_patterns = {
        "OTP request": r"\b(share|send|provide|enter)\s+(your\s+)?otp\b",
        "Password request": r"\b(share|send|provide|enter)\s+(your\s+)?password\b",
        "Bank details request": r"\b(bank details|card details|cvv|upi pin)\b",
        "Job registration fee": r"\b(registration|processing|application)\s+fee\b",
        "Payment demand": r"\b(pay now|urgent payment|send money|transfer money)\b",
        "Guaranteed job": r"\b(guaranteed job|100%\s+job|guaranteed selection)\b",
        "Prize scam": r"\b(claim your prize|you have won|lottery winner)\b",
        "Account threat": r"\b(account will be blocked|account suspended|verify immediately)\b",
        "Suspicious urgency": r"\b(act now|limited time|immediately|urgent action required)\b",
        "Remote access request": r"\b(install anydesk|install remote access|share screen)\b"
    }

    for label, pattern in suspicious_patterns.items():
        if re.search(pattern, text):
            risks.append(label)

    # 4. Final verdict
    risks = list(dict.fromkeys(risks))
    warnings = list(dict.fromkeys(warnings))

    if risks:
        verdict = "SUSPICIOUS"
        message = "Suspicious content detected. Do not trust this image without verification."

    elif warnings:
        verdict = "INCONCLUSIVE"
        message = "Further verification is required."

    else:
        verdict = "NO_SUSPICIOUS_CONTENT_FOUND"
        message = "No suspicious indicators were found in the checks performed."

    return {
        "verdict": verdict,
        "message": message,
        "risk_reasons": risks,
        "warnings": warnings
    }
