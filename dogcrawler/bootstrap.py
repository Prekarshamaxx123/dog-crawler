"""First-run auto-installer for DogCrawler dependencies (packages + Chromium)."""

from __future__ import annotations

import importlib.util
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

REQUIRED_PACKAGES = [
    ("aiohttp", "aiohttp>=3.9.0"),
    ("httpx", "httpx>=0.26.0"),
    ("rich", "rich>=13.7.0"),
    ("tldextract", "tldextract>=5.1.0"),
]

CHROMIUM_BINARIES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
)


def _missing_packages() -> List[str]:
    missing: List[str] = []
    for import_name, pip_spec in REQUIRED_PACKAGES:
        if importlib.util.find_spec(import_name) is None:
            missing.append(pip_spec)
    return missing


def _find_chromium() -> str | None:
    for binary in CHROMIUM_BINARIES:
        found = shutil.which(binary)
        if found:
            return found
    return None


def _install_python_packages(specs: List[str]) -> None:
    print(f"[DogCrawler] Installing missing Python packages: {', '.join(specs)}")
    base_cmd = [sys.executable, "-m", "pip", "install", "--quiet"]
    res = subprocess.run(base_cmd + specs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode == 0:
        return

    try:
        subprocess.check_call(base_cmd + ["--break-system-packages"] + specs)
    except subprocess.CalledProcessError as exc:
        print(f"[DogCrawler] Warning: Failed to auto-install packages: {exc}")
        print(f"[DogCrawler] Please run: pip install {' '.join(specs)}")
        sys.exit(1)


def _install_chromium() -> None:
    print("[DogCrawler] Chromium/Chrome not found. Attempting automatic installation...")
    system = platform.system().lower()
    # Use sudo only when not running as root on Unix
    prefix: List[str] = []
    if system == "linux":
        try:
            import os
            if os.geteuid() != 0 and shutil.which("sudo"):
                prefix = ["sudo"]
        except AttributeError:
            pass

    if system == "linux":
        if shutil.which("apt-get"):
            cmds = [
                prefix + ["apt-get", "update", "-qq"],
                prefix + ["apt-get", "install", "-y", "chromium"],
            ]
            for cmd in cmds:
                res = subprocess.run(cmd)
                if res.returncode != 0:
                    # Fallback package name on some Debian/Ubuntu releases
                    if cmd[-1] == "chromium":
                        res2 = subprocess.run(prefix + ["apt-get", "install", "-y", "chromium-browser"])
                        if res2.returncode == 0:
                            break
                    print("[DogCrawler] Failed to install Chromium via apt-get.")
                    print("[DogCrawler] Please install Chromium manually: sudo apt install chromium")
                    sys.exit(1)
        elif shutil.which("dnf"):
            res = subprocess.run(prefix + ["dnf", "install", "-y", "chromium"])
            if res.returncode != 0:
                sys.exit(1)
        elif shutil.which("pacman"):
            res = subprocess.run(prefix + ["pacman", "-S", "--noconfirm", "chromium"])
            if res.returncode != 0:
                sys.exit(1)
        else:
            print("[DogCrawler] Please install Chromium or Google Chrome manually.")
            sys.exit(1)
    elif system == "darwin":
        if shutil.which("brew"):
            res = subprocess.run(["brew", "install", "--cask", "chromium"])
            if res.returncode != 0:
                sys.exit(1)
        else:
            print("[DogCrawler] Please install Google Chrome or Chromium manually.")
            sys.exit(1)
    else:
        print("[DogCrawler] Please install Google Chrome or Chromium manually.")
        sys.exit(1)


def ensure_environment() -> None:
    """Ensure required Python packages and Chromium binary are installed before running."""
    missing = _missing_packages()
    if missing:
        _install_python_packages(missing)

    if _find_chromium() is None:
        _install_chromium()
        if _find_chromium() is None:
            print("[DogCrawler] Chromium installation completed, but binary was not found in PATH.")
            sys.exit(1)
