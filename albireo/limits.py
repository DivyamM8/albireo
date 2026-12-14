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


DEFAULT_LIMITS = Limits()
