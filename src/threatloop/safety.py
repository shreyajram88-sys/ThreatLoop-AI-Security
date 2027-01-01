"""The only target ThreatLoop may touch: a private Verity copy on this computer."""

from pathlib import Path
from urllib.parse import urlsplit

HOST, PORT = "127.0.0.1", 8011
TARGET = f"http://{HOST}:{PORT}"
DATA_DIR = Path("C:/threatloop-data/verity")


class UnsafeTarget(RuntimeError):
    """The address or the instance behind it is not the private copy."""


def check_url(url: str) -> str:
    """Accept only http://127.0.0.1:8011, written exactly that way."""
    parts = urlsplit(url)
    if (parts.scheme, parts.netloc) != ("http", f"{HOST}:{PORT}"):
        raise UnsafeTarget(f"refused: {url!r} is not {TARGET}")
    return url


LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def check_local_url(url: str) -> str:
    """Accept only a localhost address (any port), for a user-supplied generic target.

    Verity still uses the stricter check_url above. This keeps the default 'can only touch this
    computer' guarantee for any plugged-in target while allowing a configurable local port."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.hostname not in LOCAL_HOSTS:
        raise UnsafeTarget(f"refused: {url!r} is not a localhost address "
                           f"(allowed hosts: {', '.join(LOCAL_HOSTS)})")
    return url


def check_identity(health: dict) -> None:
    """The instance must say that it stores its data in ThreatLoop's own folder."""
    storage = health.get("storage")
    if not storage or Path(storage).resolve() != DATA_DIR.resolve():
        raise UnsafeTarget(f"refused: the target stores data in {storage!r}, not {DATA_DIR}")
