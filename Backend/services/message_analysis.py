
import re


def analyze_message(message, model, vectorizer):

    if not message or not message.strip():
        raise ValueError("Message cannot be empty")

    cleaned_message = message.strip()

    # ML prediction
    vector = vectorizer.transform([cleaned_message])
    prediction = model.predict(vector)[0]

    ml_result = str(prediction).lower()

    # Suspicious indicators
    indicators = []

    rules = {
        "Urgent language": [
            r"\bimmediately\b",
            r"\bact now\b",
            r"\blimited time\b",
            r"\bwithin 24 hours\b",
            r"\burgent\b"
        ],
        "Payment request": [
            r"\bpay\b",
            r"\bregistration fee\b",
            r"\bprocessing fee\b",
            r"\badvance payment\b",
            r"\btransfer money\b"
        ],
        "Sensitive information request": [
            r"\botp\b",
            r"\bpassword\b",
            r"\bbank details\b",
            r"\bcard number\b",
            r"\bpin\b"
        ],
        "Suspicious reward or job offer": [
            r"\byou have won\b",
            r"\bprize money\b",
            r"\bselected for a job\b",
            r"\bguaranteed income\b"
        ]
    }

    for category, patterns in rules.items():

        matches = []

        for pattern in patterns:
            found = re.findall(
                pattern,
                cleaned_message,
                flags=re.IGNORECASE
            )

            matches.extend(found)

        if matches:
            indicators.append({
                "category": category,
                "evidence": list(set(matches))
            })

    # Extract URLs
    urls = re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        cleaned_message,
        flags=re.IGNORECASE
    )

    # Final verdict
    if ml_result in ["phishing", "spam", "fake", "1"]:
        verdict = "SUSPICIOUS"

    elif ml_result in ["legitimate", "ham", "genuine", "safe", "0"]:
        verdict = (
            "SUSPICIOUS" if indicators
            else "NO_SUSPICIOUS_INDICATORS_FOUND"
        )

    else:
        verdict = "INCONCLUSIVE"

    return {
        "verdict": verdict,
        "ml_prediction": ml_result,
        "evidence": indicators,
        "extracted_urls": urls,
        "message_content": cleaned_message,
        "explanation": (
            "Suspicious indicators were found. Verify the sender "
            "and any requests before taking action."
            if verdict == "SUSPICIOUS"
            else
            "No suspicious indicators were identified by the current "
            "checks. This does not prove the message is genuine."
        )
    }
