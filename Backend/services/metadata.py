
from PIL import Image, ExifTags
import hashlib
import os
import subprocess
import json

# Project paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXIFTOOL_PATH = os.path.join(
    BASE_DIR, "tools", "exiftool", "exiftool.exe"
)


def calculate_hash(image_path):
    sha256 = hashlib.sha256()

    with open(image_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def get_exiftool_metadata(image_path):
    try:
        result = subprocess.run(
            [EXIFTOOL_PATH, "-json", image_path],
            capture_output=True,
            text=True,
            check=True
        )

        metadata = json.loads(result.stdout)
        return metadata[0] if metadata else {}

    except Exception as error:
        return {"error": str(error)}


def analyze_image(image_path):
    image = Image.open(image_path)

    result = {
        "filename": os.path.basename(image_path),
        "format": image.format,
        "width": image.width,
        "height": image.height,
        "file_size": os.path.getsize(image_path),
        "sha256": calculate_hash(image_path),
        "basic_metadata": {},
        "detailed_metadata": get_exiftool_metadata(
            os.path.abspath(image_path)
        )
    }

    exif_data = image.getexif()

    for tag_id, value in exif_data.items():
        tag_name = ExifTags.TAGS.get(tag_id, tag_id)
        result["basic_metadata"][str(tag_name)] = str(value)

    return result


if __name__ == "__main__":
    image_path = os.path.join(
        BASE_DIR, "services", "test.jpg"
    )

    if os.path.exists(image_path):
        data = analyze_image(image_path)
        print("\nIMAGE ANALYSIS RESULT")
        print("---------------------")
        print(json.dumps(data, indent=4, default=str))
    else:
        print("Image not found:", image_path)
