
from PIL import Image
import pytesseract
from pytesseract import Output
import os


def extract_text(image_path):
    if not os.path.exists(image_path):
        return {"error": "Image file not found"}

    try:
        image = Image.open(image_path).convert("RGB")

        # Resize large images to reduce memory usage
        max_dimension = 1600

        if max(image.size) > max_dimension:
            image.thumbnail((max_dimension, max_dimension))

        results = pytesseract.image_to_data(
            image,
            output_type=Output.DICT,
            config="--psm 6"
        )

        extracted_text = []

        for i, text in enumerate(results["text"]):
            text = text.strip()

            if text:
                try:
                    confidence = float(results["conf"][i]) / 100
                except (ValueError, TypeError):
                    confidence = 0.0

                if confidence >= 0:
                    extracted_text.append({
                        "text": text,
                        "confidence": round(confidence, 3)
                    })

        return {
            "total_text_found": len(extracted_text),
            "extracted_text": extracted_text
        }

    except Exception as e:
        return {"error": f"Image processing failed: {str(e)}"}
