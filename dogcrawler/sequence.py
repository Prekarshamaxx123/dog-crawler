"""Phase 2.5: Smart numeric & alphabetic sequence pattern detector and enumerator.

Detects repeating endpoint patterns across discovered URLs such as:
  - Query parameters:  /item?id=1, /item?id=2   -> probes 3, 4, 5, ...
  - Zero-padded IDs:   /doc?no=01, /doc?no=02   -> probes 03, 04, ...
  - Alphabetic params: /list?tab=a, /list?tab=b -> probes c, d, ... z
  - Path segments:     /users/10, /users/11     -> probes 12, 13, ...

Uses soft-404 baseline probing and continues past missing items (e.g. 404 on
id=44 while id=50 exists) up to `gap_limit` consecutive misses.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Dict, Iterable, List, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from .classifier import URLClassifier
from .secrets import scan_text_for_secrets
from .storage import ResultStore
from .ui import LiveDashboard

VALID_SEQ_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403}
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_WS_RE = re.compile(r"\s+")
_NUM_RE = re.compile(r"^\d+$")
_ALPHA_RE = re.compile(r"^[a-zA-Z]$")
_HREF_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)


@dataclass(frozen=True)
class SequencePattern:
    """Represents a detected numeric or alphabetic sequence on one URL slot."""

    kind: str  # "query" or "path"
    value_type: str  # "int" or "alpha"
    key: str  # parameter name for query, or "" for path
    seg_index: int  # segment index for path, or -1 for query
    template_scheme: str
    template_netloc: str
    template_path: str
    base_params: Tuple[Tuple[str, str], ...]
    observed_values: Tuple[str, ...]
    pad_width: int  # >0 for zero-padded ints like 01, 02

    def build_url(self, value: str) -> str:
        if self.kind == "query":
            new_params = []
            for k, v in self.base_params:
                new_params.append((k, value if k == self.key else v))
            return urlunparse(
                (self.template_scheme, self.template_netloc, self.template_path, "", urlencode(new_params), "")
            )
        # Path segment substitution
        parts = self.template_path.split("/")
        if 0 <= self.seg_index < len(parts):
            parts[self.seg_index] = value
        new_path = "/".join(parts)
        return urlunparse(
            (self.template_scheme, self.template_netloc, new_path, "", urlencode(self.base_params), "")
        )

    def label(self) -> str:
        if self.kind == "query":
            return f"{self.template_path}?{self.key}=<{self.value_type}>"
        parts = self.template_path.split("/")
        if 0 <= self.seg_index < len(parts):
            parts[self.seg_index] = f"<{self.value_type}>"
        return "/".join(parts)


def _format_int(val: int, pad_width: int) -> str:
    return f"{val:0{pad_width}d}" if pad_width > 0 else str(val)


def _is_int_value(v: str) -> bool:
    return bool(_NUM_RE.match(v)) and len(v) <= 9


def _is_alpha_value(v: str) -> bool:
    return bool(_ALPHA_RE.match(v))


def _infer_pad_width(values: List[str]) -> int:
    for v in values:
        if len(v) > 1 and v.startswith("0"):
            return max(len(x) for x in values)
    return 0


def detect_sequences(
    urls: Iterable[str],
    classifier: URLClassifier,
    *,
    min_samples: int = 2,
) -> List[SequencePattern]:
    """Detect repeating numeric/alphabetic patterns from a collection of URLs."""
    # Group query param values: (scheme, netloc, path, param_names, param_key) -> list of (url, base_params, val)
    query_groups: Dict[Tuple[str, str, str, Tuple[str, ...], str], List[Tuple[Tuple[Tuple[str, str], ...], str]]] = {}
    # Group path segment values: (scheme, netloc, template_with_placeholder, seg_idx, param_names) -> list of (base_params, path, val)
    path_groups: Dict[Tuple[str, str, str, int, Tuple[str, ...]], List[Tuple[Tuple[Tuple[str, str], ...], str, str]]] = {}

    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not classifier.in_crawl_scope(host):
            continue
        if classifier.is_excluded(url):
            continue
        if classifier.is_other_extension(parsed.path or "/"):
            continue

        params = tuple(parse_qsl(parsed.query, keep_blank_values=True))
        param_names = tuple(sorted(k for k, _ in params))

        # 1. Inspect query parameter values
        for k, v in params:
            if _is_int_value(v) or _is_alpha_value(v):
                gkey = (parsed.scheme, parsed.netloc, parsed.path, param_names, k)
                query_groups.setdefault(gkey, []).append((params, v))

        # 2. Inspect path segments (e.g. /users/1, /posts/42)
        parts = (parsed.path or "/").split("/")
        for idx, seg in enumerate(parts):
            if not seg:
                continue
            if _is_int_value(seg):
                masked = parts[:]
                masked[idx] = "{NUM}"
                pkey = (parsed.scheme, parsed.netloc, "/".join(masked), idx, param_names)
                path_groups.setdefault(pkey, []).append((params, parsed.path or "/", seg))

    patterns: List[SequencePattern] = []
    seen_labels: Set[Tuple[str, str, str]] = set()

    # Build query patterns
    for (scheme, netloc, path, _pnames, key), entries in query_groups.items():
        # Filter down to only entries sharing the same other param values when multiple exist
        unique_vals = sorted(set(v for _, v in entries))
        if len(unique_vals) < min_samples:
            continue

        int_vals = [v for v in unique_vals if _is_int_value(v)]
        alpha_vals = [v for v in unique_vals if _is_alpha_value(v)]

        if len(int_vals) >= min_samples:
            # Ensure values are close enough to look like an actual sequence (not random hashes)
            nums = sorted(int(v) for v in int_vals)
            if (nums[-1] - nums[0]) <= 2000:
                sig = (netloc, path, f"q:{key}:int")
                if sig not in seen_labels:
                    seen_labels.add(sig)
                    patterns.append(
                        SequencePattern(
                            kind="query",
                            value_type="int",
                            key=key,
                            seg_index=-1,
                            template_scheme=scheme,
                            template_netloc=netloc,
                            template_path=path,
                            base_params=entries[0][0],
                            observed_values=tuple(int_vals),
                            pad_width=_infer_pad_width(int_vals),
                        )
                    )
        elif len(alpha_vals) >= min_samples:
            # Require consistent case
            lower_only = [v for v in alpha_vals if v.islower()]
            upper_only = [v for v in alpha_vals if v.isupper()]
            chosen = lower_only if len(lower_only) >= min_samples else (upper_only if len(upper_only) >= min_samples else [])
            if chosen:
                sig = (netloc, path, f"q:{key}:alpha")
                if sig not in seen_labels:
                    seen_labels.add(sig)
                    patterns.append(
                        SequencePattern(
                            kind="query",
                            value_type="alpha",
                            key=key,
                            seg_index=-1,
                            template_scheme=scheme,
                            template_netloc=netloc,
                            template_path=path,
                            base_params=entries[0][0],
                            observed_values=tuple(sorted(chosen)),
                            pad_width=0,
                        )
                    )

    # Build path patterns
    for (scheme, netloc, masked_path, idx, _pnames), entries in path_groups.items():
        unique_vals = sorted({v for _, _, v in entries}, key=lambda x: int(x))
        if len(unique_vals) < min_samples:
            continue
        nums = [int(v) for v in unique_vals]
        if (nums[-1] - nums[0]) > 2000:
            continue
        sig = (netloc, masked_path, f"p:{idx}:int")
        if sig in seen_labels:
            continue
        seen_labels.add(sig)
        patterns.append(
            SequencePattern(
                kind="path",
                value_type="int",
                key="",
                seg_index=idx,
                template_scheme=scheme,
                template_netloc=netloc,
                template_path=entries[0][1],
                base_params=entries[0][0],
                observed_values=tuple(unique_vals),
                pad_width=_infer_pad_width(unique_vals),
            )
        )

    return patterns


def _extract_title(text: str) -> str:
    m = _TITLE_RE.search(text or "")
    return _WS_RE.sub(" ", m.group(1)).strip().lower() if m else ""


def _normalized_hash(text: str, token: str) -> str:
    cleaned = (text or "").replace(token, "")
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return hashlib.sha1(cleaned.encode("utf-8", errors="ignore")).hexdigest()


def _next_candidates(pattern: SequencePattern, max_probes: int) -> List[str]:
    """Generate candidate values: fill gaps inside observed range first, then step forward."""
    candidates: List[str] = []
    observed_set = set(pattern.observed_values)

    if pattern.value_type == "int":
        nums = sorted(int(v) for v in pattern.observed_values)
        start = nums[0]
        # Fill any missing values in [min, max] and keep going forward
        cur = start
        while len(candidates) < max_probes:
            formatted = _format_int(cur, pattern.pad_width)
            if formatted not in observed_set:
                candidates.append(formatted)
            cur += 1
        return candidates

    # Alphabetic single-character sequence
    chars = sorted(ord(c) for c in pattern.observed_values)
    is_upper = pattern.observed_values[0].isupper()
    lo = ord("A") if is_upper else ord("a")
    hi = ord("Z") if is_upper else ord("z")
    start = max(lo, chars[0])
    for code in range(start, hi + 1):
        ch = chr(code)
        if ch not in observed_set:
            candidates.append(ch)
            if len(candidates) >= max_probes:
                break
    return candidates


async def run_sequence_enum(
    classifier: URLClassifier,
    store: ResultStore,
    dashboard: LiveDashboard,
    *,
    gap_limit: int = 5,
    max_per_pattern: int = 100,
    delay_ms: int = 0,
    timeout: float = 10.0,
    scan_secrets: bool = True,
    extra_headers: Dict[str, str] | None = None,
    cookies: Dict[str, str] | None = None,
    user_agent: str,
    verify_ssl: bool = False,
    proxy: str | None = None,
    new_pages: List[str] | None = None,
) -> int:
    """Detect numeric/alpha URL sequences and enumerate forward with gap tolerance."""
    patterns = detect_sequences(sorted(store.all_known_urls), classifier)
    if not patterns:
        return 0

    delay_s = max(0.0, delay_ms / 1000.0)
    current_delay_s = delay_s
    headers = {"User-Agent": user_agent}
    if extra_headers:
        headers.update(extra_headers)

    client_kwargs: dict = {
        "headers": headers,
        "timeout": httpx.Timeout(timeout),
        "verify": verify_ssl,
    }
    if cookies:
        client_kwargs["cookies"] = cookies
    if proxy:
        client_kwargs["proxy"] = proxy

    total_found = 0
    total_patterns = len(patterns)

    async with httpx.AsyncClient(**client_kwargs) as client:
        for idx, pattern in enumerate(patterns, start=1):
            label = pattern.label()
            # Baseline soft-404 probe using a bogus nonexistent value
            bogus_val = (
                f"9{secrets.randbelow(89999999) + 10000000}"
                if pattern.value_type == "int"
                else "~"
            )
            bogus_url = pattern.build_url(bogus_val)
            base_status, base_len, base_title, base_hash = 404, -1, "", ""
            try:
                bresp = await client.get(bogus_url, follow_redirects=False)
                btext = bresp.text if len(bresp.content) <= 200_000 else ""
                base_status = bresp.status_code
                base_len = len(bresp.content)
                base_title = _extract_title(btext)
                base_hash = _normalized_hash(btext, bogus_val)
            except Exception:
                pass

            candidates = _next_candidates(pattern, max_per_pattern)
            consecutive_misses = 0
            hits_this_pattern = 0
            seen_max_observed = (
                max(int(v) for v in pattern.observed_values)
                if pattern.value_type == "int"
                else max(ord(v) for v in pattern.observed_values)
            )

            for val in candidates:
                candidate_url = pattern.build_url(val)
                dashboard.update(
                    phase="Phase 2.5: Sequence Enum",
                    current_url=candidate_url,
                    counts=store.counts(),
                    completed=idx - 1,
                    total=total_patterns,
                    status_note=f"Pattern {idx}/{total_patterns}: {label} • Hits: {hits_this_pattern} • Gap: {consecutive_misses}/{gap_limit}",
                )
                if current_delay_s > 0:
                    await asyncio.sleep(current_delay_s)

                is_hit = False
                try:
                    resp = await client.get(candidate_url, follow_redirects=False)
                    status = resp.status_code
                    if status == 429:
                        current_delay_s = min(2.0, max(0.25, current_delay_s * 1.5))
                        await asyncio.sleep(current_delay_s)
                        resp = await client.get(candidate_url, follow_redirects=False)
                        status = resp.status_code

                    body_bytes = resp.content
                    text = resp.text if len(body_bytes) <= 200_000 else ""
                    ctype = resp.headers.get("content-type", "")

                    if status in VALID_SEQ_STATUSES:
                        is_soft_404 = False
                        if base_status != 404 and base_len >= 0 and status == base_status:
                            bhash = _normalized_hash(text, val)
                            title = _extract_title(text)
                            tol = max(64, int(base_len * 0.05))
                            if bhash == base_hash or (
                                abs(len(body_bytes) - base_len) <= tol and (not base_title or title == base_title)
                            ):
                                is_soft_404 = True

                        if not is_soft_404:
                            is_hit = True
                            cls = classifier.classify(candidate_url)
                            if cls and not cls.excluded:
                                if store.add(cls, classifier):
                                    total_found += 1
                                    hits_this_pattern += 1
                                store.record_meta(
                                    cls.normalized_url,
                                    status=status,
                                    content_type=ctype,
                                    size=len(body_bytes),
                                    source="sequence",
                                    categories=cls.categories,
                                )

                            # Extract any new links found inside discovered sequence page
                            if status == 200 and text and "html" in ctype.lower():
                                if new_pages is not None and cls and cls.is_crawlable_page:
                                    new_pages.append(cls.normalized_url)
                                for raw_link in _HREF_RE.findall(text):
                                    lcls = classifier.classify(raw_link, base_url=candidate_url)
                                    if lcls and not lcls.excluded:
                                        if store.add(lcls, classifier):
                                            total_found += 1
                                        if new_pages is not None and lcls.is_crawlable_page:
                                            new_pages.append(lcls.normalized_url)
                                if scan_secrets:
                                    for finding in scan_text_for_secrets(text, candidate_url):
                                        store.add_secret(finding)
                except Exception:
                    pass

                # Gap counter only kicks in AFTER we pass the highest already-known value
                cur_ord = int(val) if pattern.value_type == "int" else ord(val)
                if is_hit:
                    consecutive_misses = 0
                elif cur_ord > seen_max_observed:
                    consecutive_misses += 1
                    if consecutive_misses >= gap_limit:
                        break

    dashboard.update(
        phase="Phase 2.5: Sequence Enum",
        current_url=classifier.origin,
        counts=store.counts(),
        completed=total_patterns,
        total=total_patterns,
        status_note=f"Sequence enum complete ({total_found} new URLs from {total_patterns} pattern(s)).",
    )
    return total_found
