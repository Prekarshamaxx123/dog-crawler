"""Phase 3: High-speed async recursive wordlist fuzzing with strong soft-404 filtering."""

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Deque, Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from .classifier import URLClassifier
from .secrets import scan_text_for_secrets
from .storage import ResultStore
from .ui import LiveDashboard

DEFAULT_MATCH_STATUSES = {200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405, 500}
DEFAULT_EXTENSIONS: Tuple[str, ...] = (
    "php",
    "bak",
    "old",
    "orig",
    "save",
    "swp",
    "txt",
    "zip",
    "tar.gz",
    "sql",
    "env",
    "conf",
    "config",
    "ini",
    "json",
    "xml",
    "log",
    "inc",
    "dist",
    "js",
    "html",
    "asp",
    "aspx",
    "jsp",
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class _BaselineProbe:
    status: int
    length: int
    title: str
    body_hash: str


def _extract_title(text: str) -> str:
    m = _TITLE_RE.search(text or "")
    if not m:
        return ""
    return _WHITESPACE_RE.sub(" ", m.group(1)).strip().lower()


def _normalized_hash(text: str, token: str) -> str:
    # Strip the random probe token so reflected 404 pages still match
    cleaned = (text or "").replace(token, "")
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return hashlib.sha1(cleaned.encode("utf-8", errors="ignore")).hexdigest()


def load_extensions(raw_value: str | None) -> List[str] | None:
    """Resolve -e/--extensions from default list, 'none', comma-separated list, or file path."""
    if raw_value is None:
        return list(DEFAULT_EXTENSIONS)

    val = raw_value.strip()
    if not val or val.lower() in ("none", "off"):
        return None

    candidate_path = Path(val).expanduser()
    if candidate_path.is_file():
        exts: List[str] = []
        seen: Set[str] = set()
        with open(candidate_path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                ext = line.strip()
                if not ext or ext.startswith("#"):
                    continue
                ext = ext.lstrip(".")
                if ext and ext not in seen:
                    seen.add(ext)
                    exts.append(ext)
        return exts or None

    # If it looks like a file path (contains slash or ends in .txt/.lst/.ext) but doesn't exist, fail clearly
    if ("/" in val or "\\" in val or val.lower().endswith((".txt", ".lst", ".ext"))) and "," not in val:
        raise FileNotFoundError(f"Extensions wordlist not found: {candidate_path}")

    exts = []
    seen = set()
    for part in val.split(","):
        ext = part.strip().lstrip(".")
        if ext and ext not in seen:
            seen.add(ext)
            exts.append(ext)
    return exts or None


def load_wordlist(wordlist_path: str | Path, extensions: List[str] | None = None) -> List[str]:
    """Load wordlist entries and optionally expand them with extensions (e.g. php,bak,zip)."""
    path = Path(wordlist_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Wordlist not found: {path}")

    clean_exts = [e.strip().lstrip(".") for e in (extensions or []) if e.strip().lstrip(".")]
    words: List[str] = []
    seen: Set[str] = set()
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip()
            if not w or w.startswith("#"):
                continue
            w = w.lstrip("/")
            if not w:
                continue
            if w not in seen:
                seen.add(w)
                words.append(w)
            # Append extensions only for entries that don't already end with an extension
            last_seg = w.rsplit("/", 1)[-1]
            if clean_exts and "." not in last_seg:
                for ext in clean_exts:
                    expanded = f"{w}.{ext}"
                    if expanded not in seen:
                        seen.add(expanded)
                        words.append(expanded)
    return words


async def _probe_soft_404(
    client: httpx.AsyncClient,
    base_url: str,
) -> List[_BaselineProbe]:
    """Send two random nonexistent probes to fingerprint soft-404 responses."""
    probes: List[_BaselineProbe] = []
    for _ in range(2):
        token = f"dogcrawler_probe_{secrets.token_hex(6)}"
        probe_url = urljoin(base_url, token)
        try:
            resp = await client.get(probe_url, follow_redirects=False)
            text = resp.text if len(resp.content) <= 200_000 else ""
            probes.append(
                _BaselineProbe(
                    status=resp.status_code,
                    length=len(resp.content),
                    title=_extract_title(text),
                    body_hash=_normalized_hash(text, token),
                )
            )
        except Exception:
            probes.append(_BaselineProbe(status=404, length=-1, title="", body_hash=""))
    return probes


def _is_soft_404(
    status: int,
    content_bytes: bytes,
    text: str,
    word: str,
    baselines: List[_BaselineProbe],
) -> bool:
    """Detect soft-404s by comparing status, normalized body hash, title, and byte length."""
    length = len(content_bytes)
    title = _extract_title(text)
    body_hash = _normalized_hash(text, word)

    for b in baselines:
        if b.status == 404 or b.length < 0:
            continue
        if status != b.status:
            continue
        # Exact normalized body match (handles reflected paths)
        if b.body_hash and body_hash == b.body_hash:
            return True
        # Matching title + very similar size (handles dynamic timestamps/nonces)
        tolerance = max(64, int(b.length * 0.05))
        if abs(length - b.length) <= tolerance:
            if not b.title or title == b.title:
                return True
    return False


def _looks_like_directory(resp: httpx.Response, word: str, candidate_url: str) -> bool:
    """Heuristic check if a wordlist hit represents a real directory worth recursing into."""
    if word.endswith("/"):
        return True
    if resp.status_code in (301, 302, 307, 308):
        loc = resp.headers.get("location", "")
        if loc.endswith("/") and urlparse(urljoin(candidate_url, loc)).path.rstrip("/") == urlparse(candidate_url).path.rstrip("/"):
            return True
    return False


async def run_wordlist_fuzz(
    classifier: URLClassifier,
    store: ResultStore,
    dashboard: LiveDashboard,
    wordlist_path: str | Path,
    *,
    extensions: List[str] | None = None,
    match_codes: Set[int] | None = None,
    filter_codes: Set[int] | None = None,
    max_fuzz_depth: int = 2,
    concurrency: int = 25,
    timeout: float = 8.0,
    delay_ms: int = 0,
    scan_secrets: bool = True,
    extra_headers: Dict[str, str] | None = None,
    cookies: Dict[str, str] | None = None,
    user_agent: str,
    verify_ssl: bool = False,
    proxy: str | None = None,
    new_pages: List[str] | None = None,
) -> int:
    """Recursively fuzz discovered directory paths with words from the wordlist."""
    words = load_wordlist(wordlist_path, extensions=extensions)
    if not words:
        return 0

    allowed_statuses = match_codes if match_codes else DEFAULT_MATCH_STATUSES
    blocked_statuses = filter_codes or set()
    base_delay_s = max(0.0, delay_ms / 1000.0)
    current_delay_s = base_delay_s

    initial_dirs = sorted(store.directories)
    dir_queue: Deque[Tuple[str, int]] = deque((d, 0) for d in initial_dirs)
    fuzzed_dirs: Set[str] = set(initial_dirs)
    total_tasks = len(initial_dirs) * len(words)
    completed = 0
    found_new = 0
    throttle_hits = 0
    lock = asyncio.Lock()
    sem = asyncio.Semaphore(max(1, concurrency))

    headers = {"User-Agent": user_agent}
    if extra_headers:
        headers.update(extra_headers)

    client_kwargs: dict = {
        "headers": headers,
        "timeout": httpx.Timeout(timeout),
        "verify": verify_ssl,
        "limits": httpx.Limits(
            max_connections=max(20, concurrency * 2),
            max_keepalive_connections=max(10, concurrency),
        ),
    }
    if cookies:
        client_kwargs["cookies"] = cookies
    if proxy:
        client_kwargs["proxy"] = proxy

    async with httpx.AsyncClient(**client_kwargs) as client:
        while dir_queue:
            directory, depth = dir_queue.popleft()
            dir_url = urljoin(classifier.origin, directory)
            baselines = await _probe_soft_404(client, dir_url)

            async def _probe_one(word: str) -> None:
                nonlocal completed, found_new, total_tasks, current_delay_s, throttle_hits
                candidate_url = urljoin(dir_url, word)
                async with sem:
                    if current_delay_s > 0:
                        await asyncio.sleep(current_delay_s)
                    try:
                        resp = await client.get(candidate_url, follow_redirects=False)
                        status = resp.status_code
                        if status == 429:
                            async with lock:
                                throttle_hits += 1
                                current_delay_s = min(2.0, max(0.25, current_delay_s * 1.5))
                            await asyncio.sleep(current_delay_s)
                            resp = await client.get(candidate_url, follow_redirects=False)
                            status = resp.status_code

                        ctype = resp.headers.get("content-type", "")
                        body_bytes = resp.content
                        text = resp.text if len(body_bytes) <= 200_000 else ""

                        valid = (status in allowed_statuses) and (status not in blocked_statuses)
                        if valid and not _is_soft_404(status, body_bytes, text, word, baselines):
                            cls = classifier.classify(candidate_url)
                            if cls and not cls.excluded:
                                is_new = store.add(cls, classifier)
                                store.record_meta(
                                    cls.normalized_url,
                                    status=status,
                                    content_type=ctype,
                                    size=len(body_bytes),
                                    source="fuzz",
                                    categories=cls.categories,
                                )
                                if is_new:
                                    async with lock:
                                        found_new += 1
                                        if new_pages is not None and status == 200 and cls.is_crawlable_page and "html" in ctype.lower():
                                            new_pages.append(cls.normalized_url)

                                if scan_secrets and status == 200 and text:
                                    low_ct = ctype.lower()
                                    if any(t in low_ct for t in ("javascript", "json", "text", "xml", "html")):
                                        for finding in scan_text_for_secrets(text, cls.normalized_url):
                                            store.add_secret(finding)

                                # Recursive directory fuzzing
                                if depth < max_fuzz_depth and _looks_like_directory(resp, word, candidate_url):
                                    new_dir = classifier.extract_directory(urlparse(cls.normalized_url).path or "/")
                                    async with lock:
                                        if new_dir not in fuzzed_dirs:
                                            fuzzed_dirs.add(new_dir)
                                            dir_queue.append((new_dir, depth + 1))
                                            total_tasks += len(words)

                            loc = resp.headers.get("location")
                            if loc:
                                loc_cls = classifier.classify(loc, base_url=candidate_url)
                                if loc_cls and not loc_cls.excluded:
                                    if store.add(loc_cls, classifier):
                                        async with lock:
                                            found_new += 1
                    except Exception:
                        pass
                    finally:
                        async with lock:
                            completed += 1
                            if completed % 10 == 0 or completed == total_tasks:
                                note = (
                                    f"Folders: {len(fuzzed_dirs)} • Words: {len(words)} • Hits: {found_new}"
                                )
                                if throttle_hits:
                                    note += f" • 429-Backoff: {current_delay_s:.2f}s"
                                dashboard.update(
                                    phase="Phase 3: Wordlist Fuzz",
                                    current_url=candidate_url,
                                    counts=store.counts(),
                                    completed=completed,
                                    total=total_tasks,
                                    status_note=note,
                                )

            chunk_size = max(100, concurrency * 20)
            coros = []
            for word in words:
                coros.append(_probe_one(word))
                if len(coros) >= chunk_size:
                    await asyncio.gather(*coros)
                    coros.clear()
            if coros:
                await asyncio.gather(*coros)

    dashboard.update(
        phase="Phase 3: Wordlist Fuzz",
        current_url=classifier.origin,
        counts=store.counts(),
        completed=total_tasks,
        total=total_tasks,
        status_note=f"Wordlist fuzz complete ({found_new} new URLs across {len(fuzzed_dirs)} folders).",
    )
    return found_new
