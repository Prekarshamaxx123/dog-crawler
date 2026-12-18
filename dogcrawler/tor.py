"""Tor SOCKS5 detection, .onion helpers, and proxy normalization for DogCrawler."""

from __future__ import annotations

import importlib.util
import socket
import subprocess
import sys
from urllib.parse import urlparse

DEFAULT_TOR_PORTS = (9050, 9150)


def is_onion_host(host: str) -> bool:
    """Return True if host is a Tor .onion hidden service address."""
    return host.strip().lower().endswith(".onion")


def is_onion_url(raw_url: str) -> bool:
    """Return True if a raw URL or hostname targets a .onion hidden service."""
    text = raw_url.strip().lower()
    if "://" not in text:
        text = f"http://{text}"
    try:
        parsed = urlparse(text)
        return is_onion_host(parsed.hostname or "")
    except Exception:
        return False


def is_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """Return True if a TCP service is listening on host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_tor_port(preferred_port: int | None = None) -> int | None:
    """Auto-detect a listening Tor SOCKS5 proxy port (9050 daemon or 9150 Tor Browser)."""
    candidates = [preferred_port] if preferred_port else list(DEFAULT_TOR_PORTS)
    for port in candidates:
        if port and is_port_open("127.0.0.1", port):
            return port
    return None


def ensure_socksio() -> bool:
    """Ensure `socksio` is available so httpx can speak socks5h:// with remote DNS."""
    if importlib.util.find_spec("socksio") is not None:
        return True
    spec = "socksio>=1.0.0"
    base_cmd = [sys.executable, "-m", "pip", "install", "--quiet"]
    res = subprocess.run(base_cmd + [spec], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode == 0:
        return True
    res2 = subprocess.run(base_cmd + ["--break-system-packages", spec])
    return res2.returncode == 0


def tor_httpx_proxy(port: int) -> str:
    """Return remote-DNS SOCKS5h URL for httpx/aiohttp requests over Tor."""
    return f"socks5h://127.0.0.1:{port}"


def tor_chromium_proxy(port: int) -> str:
    """Return SOCKS5 URL for Chromium --proxy-server."""
    return f"socks5://127.0.0.1:{port}"


def normalize_httpx_proxy(proxy: str | None) -> str | None:
    """Upgrade socks5:// to socks5h:// so DNS resolution happens through the proxy."""
    if not proxy:
        return None
    if proxy.lower().startswith("socks5://"):
        return "socks5h://" + proxy[len("socks5://"):]
    return proxy


def normalize_chromium_proxy(proxy: str | None) -> str | None:
    """Normalize socks5h:// to socks5:// for Chromium (paired with host-resolver-rules)."""
    if not proxy:
        return None
    if proxy.lower().startswith("socks5h://"):
        return "socks5://" + proxy[len("socks5h://"):]
    return proxy
