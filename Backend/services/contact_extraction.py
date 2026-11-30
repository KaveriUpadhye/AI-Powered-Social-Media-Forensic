
import re

def extract_contacts(text):
    # Extract website URLs
    urls = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        text,
        re.IGNORECASE
    )

    # Extract email addresses
    emails = re.findall(
        r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        text
    )

    # Extract possible phone numbers
    phones = re.findall(
        r'(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)',
        text
    )

    return {
        "urls": list(set(urls)),
        "emails": list(set(emails)),
        "phone_numbers": list(set(phones))
    }


if __name__ == "__main__":
    sample_text = """
    Apply at https://example.com/jobs
    Contact: hr@example.com
    Phone: +91 9876543210
    """

    print(extract_contacts(sample_text))
