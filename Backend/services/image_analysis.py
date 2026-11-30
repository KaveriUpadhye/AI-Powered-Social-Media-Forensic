
import os

from services.ocr import extract_text
from services.contact_extraction import extract_contacts
from services.url_safety import check_url
from services.risk_assessment import assess_image_risk


def analyze_image(image_path):

    # Step 1: Extract text
    ocr_result = extract_text(image_path)

    if "error" in ocr_result:
        return ocr_result

    # Step 2: Combine extracted text
    full_text = " ".join(
        item["text"]
        for item in ocr_result["extracted_text"]
    )

    # Step 3: Extract contacts
    contacts = extract_contacts(full_text)

    # Step 4: Check URLs
    url_results = [
        check_url(url)
        for url in contacts["urls"]
    ]

    # Step 5: Detect QR code
    
    # Step 7: Prepare risk assessment
    analysis_data = {
    "url_safety_results": url_results,
    "extracted_text": ocr_result["extracted_text"]
}

    # Step 8: Calculate final risk
    risk_result = assess_image_risk(analysis_data)

    # Step 9: Return report
    return {
        "image": os.path.basename(image_path),

        "content_risk": {
            "verdict": risk_result.get("verdict", "INCONCLUSIVE"),
            "details": risk_result
        },

        "text_analysis": {
            "total_text_found": ocr_result["total_text_found"],
            "extracted_text": ocr_result["extracted_text"]
        },

        "contacts": contacts,
        "url_safety_results": url_results,
       
    }


if __name__ == "__main__":
    image_path = os.path.join(
        os.path.dirname(__file__),
        "offer.jpg"
    )

    result = analyze_image(image_path)
    print(result)
