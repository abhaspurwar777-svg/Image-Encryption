"""
image_handler.py
================
Image loading, validation, thumbnail/preview generation, and metadata
extraction using Pillow.
"""

import io
from pathlib import Path
from PIL import Image, ImageTk


# Supported image formats
SUPPORTED_FORMATS = {
    '.png', '.jpg', '.jpeg', '.bmp', '.gif',
    '.tiff', '.tif', '.webp', '.ico'
}


def is_supported_image(filepath: str) -> bool:
    """Return True if the file extension is a supported image format."""
    return Path(filepath).suffix.lower() in SUPPORTED_FORMATS


def load_image_bytes(filepath: str) -> bytes:
    """
    Read raw bytes of any file.

    Args:
        filepath: Path to the image file.

    Returns:
        Raw bytes of the file.
    """
    with open(filepath, 'rb') as f:
        return f.read()


def save_image_bytes(data: bytes, filepath: str) -> None:
    """
    Write raw bytes to a file.

    Args:
        data:     Bytes to write.
        filepath: Destination path.
    """
    with open(filepath, 'wb') as f:
        f.write(data)


def get_image_metadata(filepath: str) -> dict:
    """
    Extract image metadata using Pillow.

    Args:
        filepath: Path to the image file.

    Returns:
        Dict with format, mode, width, height, file_size.
    """
    path = Path(filepath)
    with Image.open(filepath) as img:
        return {
            'format':    img.format or path.suffix.lstrip('.').upper(),
            'mode':      img.mode,
            'width':     img.width,
            'height':    img.height,
            'file_size': path.stat().st_size,
        }


def create_thumbnail(
    source: str | bytes,
    max_size: tuple = (280, 280),
    from_bytes: bool = False
) -> ImageTk.PhotoImage:
    """
    Create a Tkinter-compatible thumbnail from an image file or bytes.

    Args:
        source:     File path (str) or raw image bytes.
        max_size:   Maximum (width, height) for the thumbnail.
        from_bytes: If True, treat source as raw bytes.

    Returns:
        ImageTk.PhotoImage object suitable for Tkinter labels.
    """
    if from_bytes:
        img = Image.open(io.BytesIO(source))
    else:
        img = Image.open(source)

    img = img.convert('RGBA') if img.mode == 'P' else img
    img.thumbnail(max_size, Image.LANCZOS)

    # Add subtle border padding
    padded = Image.new('RGBA', (max_size[0], max_size[1]), (30, 30, 46, 255))
    x = (max_size[0] - img.width) // 2
    y = (max_size[1] - img.height) // 2
    if img.mode == 'RGBA':
        padded.paste(img, (x, y), img)
    else:
        padded.paste(img.convert('RGBA'), (x, y))

    return ImageTk.PhotoImage(padded)


def create_encrypted_preview(max_size: tuple = (280, 280)) -> ImageTk.PhotoImage:
    """
    Generate a visual 'encrypted' placeholder image (noise pattern).

    Args:
        max_size: Size of the placeholder image.

    Returns:
        ImageTk.PhotoImage with a random noise pattern.
    """
    import random
    w, h = max_size
    img = Image.new('RGB', (w, h))
    pixels = []
    for _ in range(w * h):
        r = random.randint(0, 60)
        g = random.randint(0, 60)
        b = random.randint(30, 90)
        pixels.append((r, g, b))
    img.putdata(pixels)
    return ImageTk.PhotoImage(img)


def format_size(size_bytes: int) -> str:
    """Human-readable file size string."""
    for unit in ('B', 'KB', 'MB', 'GB'):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"
