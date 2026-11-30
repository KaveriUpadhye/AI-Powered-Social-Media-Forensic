
from PIL import Image
import numpy as np
import easyocr
import os

# Load OCR model only once
reader = easyocr.Reader(['en'], gpu=False)

def extract_text(image_path):
    if not os.path.exists(image_path):
        return {"error": "Image file not found"}

    try:
        image = Image.open(image_path).convert("RGB")

        # Resize only very large images
        max_dimension = 1600

        if max(image.size) > max_dimension:
            image.thumbnail((max_dimension, max_dimension))

        image_array = np.array(image)

        # Optimised OCR
        results = reader.readtext(
            image_array,
            detail=1,
            paragraph=False,
            batch_size=1,
            workers=0
        )

    except Exception as e:
        return {"error": f"Image processing failed: {str(e)}"}

    extracted_text = []

    for item in results:
        extracted_text.append({
            "text": item[1],
            "confidence": round(float(item[2]), 3)
        })

    return {
        "total_text_found": len(extracted_text),
        "extracted_text": extracted_text
    }
