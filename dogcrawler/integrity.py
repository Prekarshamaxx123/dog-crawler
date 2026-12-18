"""Package integrity & owner attribution verification for DogCrawler.

Binds all core modules together and locks attribution to the original author:
    DogCrawler • GitHub: Prekarshamaxx123 • https://github.com/Prekarshamaxx123

If any core module is removed, tampered with, or has its author attribution
altered, execution halts immediately without modifying any user files.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Dict

_PACKAGE_DIR = Path(__file__).resolve().parent

_EXPECTED_APP = "DogCrawler"
_EXPECTED_AUTHOR = "Prekarshamaxx123"
_EXPECTED_GITHUB = "https://github.com/Prekarshamaxx123"
_OWNER_SEAL = "c38c3d492343e7677f9d11acb557d264fe248ad198784b1ffae44b65f4c5768a"
_MASTER_SEAL = "b16a216669a14a58419ca7b013c0cfb956cfc9f779d43c4b57602348571b33de"

_MODULE_DIGESTS: Dict[str, str] = {
    "__init__.py": "92d5ff92b5182846cc82dafc6d854dacf69b88900c38d1d17095539d0280b5c4",
    "banner.py": "d88c496ca914cc776cb7c1f1f0735c7979848b98b0b56caf9d0c1141690dbf1a",
    "bootstrap.py": "e85d27bc5e034b891080f2e1188e8cb410fab1118579af4c3733a46b4c31c8f4",
    "classifier.py": "cb6a21b503e5992ab2364a9828d217fe826b49d019a9b59fe63a6abaf85f7dc9",
    "cli.py": "1843997943d64f615c25a752f35afd0671bb2f6da2510335a40318e00d0347eb",
    "crawler.py": "9183a7944d54adae9d3e1b8346b0b6f4a09f7c8c3ccae83f6df1f11198a5d178",
    "discovery.py": "21abe67c579e7a6e4d8e01e6b7a0b64d59933150930bd782f45d9dcc89168819",
    "fuzzer.py": "9074eb96c88b7ce9aaf6bf2a343f61c6ab7de8a4e7e34983a80c5563ace5efa3",
    "report.py": "749cb1ecee85f1b44a32666f9ec88aa8d007460f9bf3d1aa0546d5fd56cdbe4c",
    "secrets.py": "bf6d1bb6b6a41507fdb6bb7ffc57b1631e3084b8274ac85bf8d24eb5ee73abd3",
    "sequence.py": "d280e58c29b9ac80edd78013faa5d899724b7a535dbe33af8cdbb87699383dce",
    "storage.py": "9608e2b0ce56bf2a72fecad2d4256398af84b9d4af35e9068cb27e2071c6acfa",
    "tor.py": "330d4496ad782cd217e72a7e7417c9b4305d89d23d07127c40b16ae267c878ac",
    "ui.py": "1ad84c3f79ba6a8759ec548722c845559b0d01c9285e9e615d0ab71460a24cc2",
}

_INTEGRITY_OK = False


def _fail(reason: str) -> None:
    msg = (
        f"\n[!] DogCrawler Integrity Check Failed: {reason}\n"
        f"[!] Official Source: {_EXPECTED_APP} by {_EXPECTED_AUTHOR} ({_EXPECTED_GITHUB})\n"
        "[!] One or more required modules or owner metadata fields were modified or removed.\n"
    )
    sys.stderr.write(msg)
    raise SystemExit(2)


def _sha256_file(path: Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def verify_owner_binding(app_name: str, author: str, github_url: str) -> None:
    """Verify the package identity matches the sealed owner attribution."""
    combined = f"{app_name}|{author}|{github_url}"
    digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()
    if digest != _OWNER_SEAL:
        _fail("Owner attribution mismatch.")


def verify_integrity() -> None:
    """Verify all core modules exist, are unmodified, and match the owner master seal."""
    global _INTEGRITY_OK
    if _INTEGRITY_OK:
        return

    owner_str = f"{_EXPECTED_APP}|{_EXPECTED_AUTHOR}|{_EXPECTED_GITHUB}"
    if hashlib.sha256(owner_str.encode("utf-8")).hexdigest() != _OWNER_SEAL:
        _fail("Owner seal mismatch.")

    observed: Dict[str, str] = {}
    for filename, expected_hash in sorted(_MODULE_DIGESTS.items()):
        mod_path = _PACKAGE_DIR / filename
        if not mod_path.is_file():
            _fail(f"Required module missing: dogcrawler/{filename}")
        actual_hash = _sha256_file(mod_path)
        if actual_hash != expected_hash:
            _fail(f"Module modified: dogcrawler/{filename}")
        observed[filename] = actual_hash

    seal_input = "|".join([owner_str] + [f"{k}:{observed[k]}" for k in sorted(observed)])
    actual_master = hashlib.sha256(seal_input.encode("utf-8")).hexdigest()
    if actual_master != _MASTER_SEAL:
        _fail("Master integrity seal mismatch.")

    _INTEGRITY_OK = True
