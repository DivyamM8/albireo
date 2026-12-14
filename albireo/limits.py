"""Hard limits that keep a crafted email from exhausting memory or time."""

from dataclasses import dataclass

MIB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_bytes: int = 25 * MIB
    max_headers: int = 1000
    max_header_value_chars: int = 64 * 1024
    max_mime_parts: int = 500
    max_mime_depth: int = 10
    max_received_hops: int = 100
    max_auth_results_per_header: int = 50
    max_body_chars: int = 2_000_000
    max_html_elements: int = 50_000
    max_links: int = 1000
    max_language_chars: int = 200_000
    max_examples_per_signal: int = 10
    max_archive_depth: int = 3
    max_archive_members: int = 1000
    max_archive_read_bytes: int = 50 * MIB  # total decompressed bytes read per email
    max_archive_declared_bytes: int = 1024 * MIB
    max_compression_ratio: int = 100
    max_image_pixels: int = 40_000_000
    max_qr_images: int = 20
    max_pdf_pages: int = 50
    max_pdf_images: int = 10
    max_script_scan_chars: int = 5_000_000


DEFAULT_LIMITS = Limits()
