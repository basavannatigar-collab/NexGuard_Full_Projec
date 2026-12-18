"""QR code image decoder and safe content classifier.

Never opens, fetches, or executes decoded QR content.
Uses OpenCV QRCodeDetector (with Pillow fallback for image loading) to detect
single or multiple QR codes in uploaded images or camera frames.
"""
import io
import re
from urllib.parse import urlparse

try:
    import cv2
    import numpy as np
    CV2_AVAILABLE = True
except Exception:
    cv2 = None
    np = None
    CV2_AVAILABLE = False

try:
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = 25_000_000
    PIL_AVAILABLE = True
except Exception:
    Image = None
    PIL_AVAILABLE = False

MAX_QR_PIXELS = 25_000_000

AVAILABLE = CV2_AVAILABLE

WIFI_RE = re.compile(r"^WIFI:", re.I)
MAILTO_RE = re.compile(r"^mailto:", re.I)
TEL_RE = re.compile(r"^tel:", re.I)
SMS_RE = re.compile(r"^smsto?:|^sms:", re.I)
VCARD_RE = re.compile(r"^BEGIN:VCARD", re.I)


def _load_image_array(image_bytes):
    """Decode raw image bytes into a BGR numpy array without touching disk paths."""
    if not CV2_AVAILABLE or not image_bytes:
        return None
    if PIL_AVAILABLE:
        try:
            with Image.open(io.BytesIO(image_bytes)) as pil_img:
                if pil_img.width * pil_img.height > MAX_QR_PIXELS:
                    return None
        except Image.DecompressionBombError:
            return None
        except Exception:
            pass
    buf = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(buf, cv2.IMREAD_COLOR)
    if img is not None:
        if img.shape[0] * img.shape[1] > MAX_QR_PIXELS:
            return None
        return img
    if PIL_AVAILABLE:
        try:
            with Image.open(io.BytesIO(image_bytes)) as pil_img:
                if pil_img.width * pil_img.height > MAX_QR_PIXELS:
                    return None
                rgb = pil_img.convert("RGB")
                arr = np.array(rgb)
                return arr[:, :, ::-1].copy()
        except Exception:
            return None
    return None


def decode_qr_bytes(image_bytes):
    """Decode QR code(s) from image bytes.

    Returns a dict with:
      ok: bool
      decoded_content: str | None
      codes: list[str]
      error_code: str | None
      error_message: str | None
      next_actions: list[str]
    """
    if not CV2_AVAILABLE:
        return {
            "ok": False,
            "decoded_content": None,
            "codes": [],
            "error_code": "QR_ENGINE_UNAVAILABLE",
            "error_message": "QR image decoding is currently unavailable on the server.",
            "next_actions": [
                "Install opencv-python-headless on the backend or paste the link directly into the URL Scanner.",
            ],
        }
    img = _load_image_array(image_bytes)
    if img is None:
        return {
            "ok": False,
            "decoded_content": None,
            "codes": [],
            "error_code": "QR_UNREADABLE_IMAGE",
            "error_message": "We could not read that image file as a valid picture.",
            "next_actions": [
                "Upload a clear PNG, JPG, WEBP, or BMP image containing a QR code.",
                "If scanning with a camera, hold steady and try capturing again.",
            ],
        }

    detector = cv2.QRCodeDetector()
    codes = []
    try:
        found, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
        if found and decoded_info is not None:
            codes = [c.strip() for c in decoded_info if isinstance(c, str) and c.strip()]
    except Exception:
        codes = []

    if not codes:
        try:
            single, _, _ = detector.detectAndDecode(img)
            if isinstance(single, str) and single.strip():
                codes = [single.strip()]
        except Exception:
            pass

    if not codes:
        return {
            "ok": False,
            "decoded_content": None,
            "codes": [],
            "error_code": "QR_NOT_FOUND",
            "error_message": "No readable QR code was found in this image.",
            "next_actions": [
                "Crop closer to the QR code so it fills most of the frame.",
                "Ensure bright, even lighting with no glare or blur.",
                "If you already know the link, paste it directly into the URL Scanner.",
            ],
        }

    unique_codes = list(dict.fromkeys(codes))
    if len(unique_codes) > 1:
        return {
            "ok": False,
            "decoded_content": None,
            "codes": unique_codes,
            "error_code": "QR_MULTIPLE_CODES",
            "error_message": f"Multiple QR codes ({len(unique_codes)}) were detected in this image.",
            "next_actions": [
                "Crop the image so only one QR code is visible, then scan again.",
                "Do not open unknown QR links without checking each one individually.",
            ],
        }

    return {
        "ok": True,
        "decoded_content": unique_codes[0],
        "codes": unique_codes,
        "error_code": None,
        "error_message": None,
        "next_actions": [],
    }


def classify_qr_content(content):
    """Classify decoded QR text safely without visiting or executing it."""
    text = (content or "").strip()
    if not text:
        return {"content_type": "empty", "is_url": False, "label": "Empty QR content", "safe_display": ""}

    if WIFI_RE.match(text):
        return {"content_type": "wifi", "is_url": False, "label": "Wi-Fi network configuration", "safe_display": text}
    if MAILTO_RE.match(text):
        return {"content_type": "mailto", "is_url": False, "label": "Email address action (mailto)", "safe_display": text}
    if TEL_RE.match(text):
        return {"content_type": "tel", "is_url": False, "label": "Phone number action (tel)", "safe_display": text}
    if SMS_RE.match(text):
        return {"content_type": "sms", "is_url": False, "label": "SMS message action", "safe_display": text}
    if VCARD_RE.match(text):
        return {"content_type": "vcard", "is_url": False, "label": "Contact card (vCard)", "safe_display": text}

    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("http", "https") and parsed.netloc:
        return {"content_type": "url", "is_url": True, "label": "Website URL", "safe_display": text}
    if scheme and scheme not in ("http", "https"):
        return {
            "content_type": "other",
            "is_url": False,
            "label": f"Non-web URI scheme ({scheme}:)",
            "safe_display": text,
        }

    # Check if it's a bare domain without scheme (e.g. "example.com/login")
    if " " not in text and "." in text and not text.startswith(".") and "/" in text or (
        " " not in text and re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,63}(?::\d+)?(?:/[^\s]*)?", text)
    ):
        return {"content_type": "url", "is_url": True, "label": "Website URL", "safe_display": "https://" + text}

    return {"content_type": "text", "is_url": False, "label": "Plain text", "safe_display": text}
