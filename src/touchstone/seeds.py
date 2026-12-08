"""One master seed per run; everything else is derived from it."""

import hashlib
import secrets


def draw_master_seed() -> int:
    """Drawn, never chosen. 48 bits, so it survives any JSON reader."""
    return secrets.randbits(48)


def derive(master: int, *parts: str | int) -> int:
    text = "|".join(str(part) for part in (master, *parts))
    return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big")
