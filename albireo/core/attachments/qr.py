"""QR codes in images ("quishing"): decoded locally, never followed."""

from __future__ import annotations

import io
import warnings

import zxingcpp
from PIL import Image

# Pillow decodes only these formats here; anything else is refused before decoding.
_FORMATS = ("PNG", "JPEG", "GIF", "BMP", "WEBP", "TIFF")


def decode_qr(data: bytes, max_pixels: int) -> tuple[list[str], str | None]:
    """(texts, error). Images larger than ``max_pixels`` are refused before decoding."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=_FORMATS) as image:
                width, height = image.size
                if width * height > max_pixels:
                    return [], f"image too large to scan ({width}x{height})"
                image.seek(0)  # first frame of animations
                gray = image.convert("L")
    except (OSError, ValueError, SyntaxError, EOFError, Image.DecompressionBombError,
            Image.DecompressionBombWarning) as exc:  # fmt: skip
        return [], f"cannot decode image: {type(exc).__name__}"
    try:
        results = zxingcpp.read_barcodes(gray, formats=zxingcpp.BarcodeFormat.QRCode)
    except (RuntimeError, ValueError) as exc:
        return [], f"QR scan failed: {type(exc).__name__}"
    texts: list[str] = []
    for result in results:
        if result.valid and result.text and result.text not in texts:
            texts.append(result.text[:4096])
    return texts, None
