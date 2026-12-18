"""URL normalization, classification, hash-route handling, and directory-tree extraction."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

import tldextract

# Non-HTTP schemes to ignore
IGNORED_SCHEMES = {
    "javascript",
    "mailto",
    "tel",
    "sms",
    "data",
    "blob",
    "about",
    "chrome",
    "chrome-extension",
    "file",
    "ftp",
    "ws",
    "wss",
    "view-source",
}

# Static/direct resource extensions routed to other.txt
OTHER_EXTENSIONS = {
    # Images
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".tiff", ".tif", ".avif", ".heic", ".jfif",
    # Scripts & Styles
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss",
    ".sass", ".less", ".map",
    # Documents & Data
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
    ".ods", ".odp", ".rtf", ".txt", ".csv", ".xml", ".json", ".yaml",
    ".yml", ".rss", ".atom", ".wsdl",
    # Archives & Binaries
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".rar", ".7z",
    ".exe", ".dmg", ".iso", ".bin", ".apk", ".wasm", ".deb", ".rpm",
    # Media
    ".mp3", ".mp4", ".avi", ".mov", ".wmv", ".flv", ".mkv", ".webm",
    ".m4a", ".m4v", ".ogg", ".ogv", ".wav", ".flac", ".aac",
    # Fonts
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
}

_SAFE_FOLDER_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def is_ip_or_localhost(host: str) -> bool:
    """Return True if host is an IP address or localhost."""
    clean = host.strip().lower().strip("[]")
    if clean == "localhost" or clean.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def get_base_domain(host: str) -> str:
    """Return the registered base domain (e.g. example.com) or the host itself."""
    clean = host.strip().lower().split(":")[0]
    if is_ip_or_localhost(clean):
        return clean
    extracted = _EXTRACTOR(clean)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return clean


def strip_www(host: str) -> str:
    """Strip a leading 'www.' prefix for canonical main-host comparison."""
    h = host.strip().lower()
    if h.startswith("www."):
        return h[4:]
    return h


def sanitize_folder_name(url: str) -> str:
    """Produce a filesystem-safe folder name from the target URL's host."""
    parsed = urlparse(url)
    host = (parsed.hostname or parsed.netloc or "target").lower()
    if parsed.port and parsed.port not in (80, 443):
        host = f"{host}_{parsed.port}"
    return _SAFE_FOLDER_RE.sub("_", host).strip("_") or "target"


def normalize_target_url(raw_url: str) -> str:
    """Ensure the user-supplied target URL has a scheme and clean formatting."""
    url = raw_url.strip()
    if not url:
        raise ValueError("Target URL cannot be empty.")
    if not re.match(r"^https?://", url, re.IGNORECASE):
        default_scheme = "http" if url.split("/", 1)[0].split(":", 1)[0].lower().endswith(".onion") else "https"
        url = f"{default_scheme}://{url}"
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"Invalid target URL: {raw_url}")
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if (scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443):
        netloc = parsed.hostname.lower() if parsed.hostname else netloc
    path = parsed.path or "/"
    frag = parsed.fragment if parsed.fragment.startswith(("/", "!/")) else ""
    return urlunparse((scheme, netloc, path, "", parsed.query, frag))


def parameter_signature(url: str) -> str:
    """Build a canonical signature for parameter deduplication (host + path + param names)."""
    parsed = urlparse(url)
    params = tuple(sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}))
    frag_path = ""
    if parsed.fragment.startswith(("/", "!/")):
        frag_base = parsed.fragment.split("?", 1)[0]
        frag_query = parsed.fragment.split("?", 1)[1] if "?" in parsed.fragment else ""
        if frag_query:
            fparams = tuple(sorted({k for k, _ in parse_qsl(frag_query, keep_blank_values=True)}))
            params = tuple(sorted(set(params) | set(fparams)))
        frag_path = f"#{frag_base}"
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}{frag_path}?{'&'.join(params)}"


@dataclass(frozen=True)
class Classification:
    """Classification result for a discovered URL."""

    normalized_url: str
    categories: tuple[str, ...]  # subset of: internal, external, other, parameter, subdomain
    is_crawlable_page: bool
    directory_path: Optional[str]  # e.g. "/admin/users/" for internal URLs
    depth: int
    excluded: bool = False


class URLClassifier:
    """Classifies URLs relative to a target website."""

    def __init__(
        self,
        target_url: str,
        *,
        follow_subdomains: bool = False,
        exclude_pattern: str | None = None,
        preserve_hash_routes: bool = True,
    ) -> None:
        self.target_url = normalize_target_url(target_url)
        parsed = urlparse(self.target_url)
        self.scheme = parsed.scheme.lower()
        self.target_host = (parsed.hostname or "").lower()
        self.canonical_host = strip_www(self.target_host)
        self.target_netloc = parsed.netloc.lower()
        self.base_domain = get_base_domain(self.target_host)
        self.origin = f"{self.scheme}://{self.target_netloc}"
        self._is_ip = is_ip_or_localhost(self.target_host)
        self.follow_subdomains = follow_subdomains
        self.preserve_hash_routes = preserve_hash_routes
        self._exclude_re = re.compile(exclude_pattern, re.IGNORECASE) if exclude_pattern else None

    def is_infra_noise(self, path: str) -> bool:
        """Return True for CDN/WAF internal paths (e.g. /cdn-cgi/) that are not real app routes."""
        low = (path or "/").lower()
        return low == "/cdn-cgi" or low.startswith("/cdn-cgi/")

    def is_excluded(self, url: str) -> bool:
        """Return True if URL matches the user's --exclude regex."""
        return bool(self._exclude_re and self._exclude_re.search(url))

    def normalize(self, raw_url: str, base_url: Optional[str] = None) -> Optional[str]:
        """Resolve and normalize a URL, preserving SPA hash routes (#/..., #!/...)."""
        if not raw_url:
            return None
        raw = raw_url.strip()
        if not raw:
            return None

        # Plain anchors (#top) are ignored; SPA hash routes (#/..., #!/...) are preserved
        if raw.startswith("#"):
            if not (self.preserve_hash_routes and raw.startswith(("#/", "#!/"))):
                return None

        scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", raw)
        if scheme_match and scheme_match.group(1).lower() in IGNORED_SCHEMES:
            return None

        try:
            joined = urljoin(base_url or self.origin, raw)
            parsed = urlparse(joined)
        except Exception:
            return None

        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        if not parsed.hostname:
            return None

        host = parsed.hostname.lower()
        port = parsed.port
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{host}:{port}"
        else:
            netloc = host

        path = parsed.path or "/"
        path = re.sub(r"/{2,}", "/", path)

        frag = ""
        if self.preserve_hash_routes and parsed.fragment.startswith(("/", "!/")):
            frag = parsed.fragment

        return urlunparse((scheme, netloc, path, "", parsed.query, frag))

    def is_other_extension(self, path: str) -> bool:
        """Return True if path ends with a static/direct asset extension."""
        lower = path.lower()
        for ext in OTHER_EXTENSIONS:
            if lower.endswith(ext):
                return True
        return False

    def is_same_main_host(self, host: str) -> bool:
        """Return True if host is the main target host (ignoring www. alias)."""
        h = host.lower()
        if self._is_ip:
            return h == self.target_host
        return strip_www(h) == self.canonical_host

    def is_subdomain(self, host: str) -> bool:
        """Return True if host is a subdomain of the target's base domain."""
        if self._is_ip:
            return False
        h = host.lower()
        if self.is_same_main_host(h):
            return False
        return h.endswith(f".{self.base_domain}") and h != self.base_domain

    def in_crawl_scope(self, host: str) -> bool:
        """Return True if host is allowed for active crawling."""
        return self.is_same_main_host(host) or (self.follow_subdomains and self.is_subdomain(host))

    def extract_directory(self, path: str) -> str:
        """Extract the parent directory path (always starting and ending with '/')."""
        if not path or path == "/":
            return "/"
        if path.endswith("/"):
            return path
        last_segment = path.rsplit("/", 1)[-1]
        if "." in last_segment:
            parent = path.rsplit("/", 1)[0]
            return f"{parent}/" if parent else "/"
        return f"{path}/"

    def extract_all_parent_dirs(self, path: str) -> list[str]:
        """Return all ancestor directories in the URL path tree."""
        directory = self.extract_directory(path)
        parts = [p for p in directory.strip("/").split("/") if p]
        dirs = ["/"]
        current = ""
        for part in parts:
            current = f"{current}/{part}"
            dirs.append(f"{current}/")
        return dirs

    def compute_depth(self, path: str, fragment: str = "") -> int:
        """Compute tree depth based on path (and SPA hash-route) segments."""
        stripped = path.strip("/")
        depth = len(stripped.split("/")) if stripped else 0
        if fragment.startswith(("/", "!/")):
            frag_path = fragment.lstrip("!").split("?", 1)[0].strip("/")
            if frag_path:
                depth += len(frag_path.split("/"))
        return depth

    def classify(self, raw_url: str, base_url: Optional[str] = None) -> Optional[Classification]:
        """Normalize and classify a URL into one or more output categories."""
        normalized = self.normalize(raw_url, base_url=base_url)
        if not normalized:
            return None

        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        query = parsed.query or ""
        fragment = parsed.fragment or ""

        has_param = ("=" in query) or ("=" in fragment)
        is_asset = self.is_other_extension(path)
        same_host = self.is_same_main_host(host)
        sub_host = self.is_subdomain(host)
        excluded = self.is_excluded(normalized) or self.is_infra_noise(path)

        categories: list[str] = []
        is_crawlable = False
        directory_path: Optional[str] = None

        if same_host:
            if not self.is_infra_noise(path):
                directory_path = self.extract_directory(path)
            if is_asset:
                categories.append("other")
            else:
                categories.append("internal")
                is_crawlable = not excluded
            if has_param:
                categories.append("parameter")
        elif sub_host:
            categories.append("subdomain")
            if is_asset:
                categories.append("other")
            elif self.follow_subdomains and not excluded:
                is_crawlable = True
            if has_param:
                categories.append("parameter")
        else:
            categories.append("external")

        depth = self.compute_depth(path, fragment) if (same_host or sub_host) else 0
        return Classification(
            normalized_url=normalized,
            categories=tuple(categories),
            is_crawlable_page=is_crawlable,
            directory_path=directory_path,
            depth=depth,
            excluded=excluded,
        )
