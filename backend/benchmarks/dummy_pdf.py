"""Valid dummy PDF manuscripts of an exact size, built with reportlab (proposal section 7.2.1)."""

import io
import os

from PIL import Image
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

_SIDE = 400            # one noise image is 400 x 400 x 3 = 480 kB and cannot be compressed


def _build(images, padding: int) -> bytes:
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pageCompression=0, invariant=1)
    c.setTitle("Dummy manuscript")
    c.setKeywords("x" * padding)                       # fills up to the exact size
    c.drawString(72, 780, "Dummy manuscript for benchmarking")
    for y in range(40):
        c.drawString(72, 750 - 15 * y, "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod.")
    c.showPage()
    for image in images:
        c.drawImage(image, 72, 300, 400, 400)
        c.showPage()
    c.save()
    return buffer.getvalue()


def dummy_pdf(size_bytes: int) -> bytes:
    images = []
    if size_bytes > 700_000:
        per_image = len(_build([_noise()], 0)) - len(_build([], 0))
        images = [_noise() for _ in range((size_bytes - 20_000) // per_image)]
    padding = size_bytes - len(_build(images, 0))
    for _ in range(20):
        if padding < 0:
            break
        pdf = _build(images, padding)
        if len(pdf) == size_bytes:
            return pdf
        padding += size_bytes - len(pdf)
    raise ValueError(f"cannot build a PDF of exactly {size_bytes} bytes")


def _noise() -> ImageReader:
    return ImageReader(Image.frombytes("RGB", (_SIDE, _SIDE), os.urandom(_SIDE * _SIDE * 3)))
