"""Phase 2: Native Headless Chromium (CDP) tree-based runtime web crawler v3.0.

Drives Google Chrome / Chromium directly via Chrome DevTools Protocol (CDP)
over aiohttp WebSockets — no Node.js driver dependency. Captures:
  - Runtime network requests (XHR, fetch, scripts, CSS, images, PDFs, redirects)
  - HTTP methods & POST/PUT parameter key names
  - WebSocket endpoints (ws://, wss://)
  - Open Shadow DOM, HTML comments, <meta refresh>, <base>, onclick/formaction
  - HTML <form> structures (action, method, input field names)
  - CSS url(...) & @import from <style>, inline style, and external .css files
  - JSON API response recursive URL/path extraction
  - Framework hydration data (__NEXT_DATA__, __NUXT__, __INITIAL_STATE__)
  - Dynamic JS import()/require(), relative paths (./, ../), hash routes, 5 MB bundles
  - Source maps (.js.map), secret scanning, auto-scroll, safe tab/menu clicking
  - Asset ancestor folder walking (/assets/ -> /assets/vendor/ -> /assets/vendor/js/)
  - Auth headers & cookies, Tor/SOCKS5 DNS-leak protection, 429 backoff, checkpoints
"""

from __future__ import annotations

import asyncio
import heapq
import json
import re
import shutil
import socket
import subprocess
import tempfile
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

import aiohttp
import httpx

from . import __app_name__, __author__, __github__
from .classifier import URLClassifier
from .integrity import verify_integrity, verify_owner_binding
from .secrets import scan_text_for_secrets
from .storage import ResultStore
from .tor import normalize_chromium_proxy, normalize_httpx_proxy
from .ui import LiveDashboard

verify_owner_binding(__app_name__, __author__, __github__)

# Max response body sizes to inspect
_MAX_JS_BYTES = 5_000_000
_MAX_JSON_BYTES = 2_000_000
_MAX_CSS_BYTES = 2_000_000

# Real JS endpoint / URL extraction regexes (no hardcoded api/admin word guesses)
_ABS_URL_RE = re.compile(r"""https?://[a-zA-Z0-9._\-]+(?::\d+)?(?:/[^\s"'`<>()\\]*)?""")
_WS_URL_RE = re.compile(r"""wss?://[a-zA-Z0-9._\-]+(?::\d+)?(?:/[^\s"'`<>()\\]*)?""", re.IGNORECASE)
_JS_CALL_PATH_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch|head|options))?|\.open\(\s*["'][A-Z]+["']\s*,|router\.(?:push|replace)|history\.(?:pushState|replaceState)\([^,]*,[^,]*,)\s*\(\s*["'`]([^"'`\s<>]+)["'`]""",
    re.IGNORECASE,
)
_JS_IMPORT_RE = re.compile(
    r"""(?:import|require)\s*\(\s*["'`]((?:\.\.?\/|\/)[^"'`\s<>]+\.(?:js|mjs|cjs|jsx|ts|tsx|css|json)(?:\?[^"'`\s<>]*)?)["'`]\s*\)""",
    re.IGNORECASE,
)
_JS_LOCATION_RE = re.compile(
    r"""(?:window\.location(?:\.href)?|location\.href|location\.assign|location\.replace|window\.open)\s*(?:=|\()\s*["'`]([^"'`\s<>]+)["'`]""",
    re.IGNORECASE,
)
_JS_HASH_ROUTE_RE = re.compile(
    r"""["'`](#!?(?:/[a-zA-Z0-9._~\-][a-zA-Z0-9._~\-\/?=&%+@:]*))["'`]"""
)
_JS_REL_PATH_RE = re.compile(
    r"""["'`](\/(?!\/)[a-zA-Z0-9._~\-][a-zA-Z0-9._~\-\/]*(?:\?[a-zA-Z0-9._~\-=&%+@:/]*)?)["'`]"""
)
_JS_DOT_REL_RE = re.compile(
    r"""["'`](\.\.?\/[a-zA-Z0-9._~\-\/]+\.(?:js|mjs|css|json|html|php|asp|aspx|jsp|svg|png|jpg|jpeg|gif|webp|woff2?|pdf|xml)(?:\?[a-zA-Z0-9._~\-=&%+@:/]*)?)["'`]""",
    re.IGNORECASE,
)
_CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')\s]+)["']?\s*\)""", re.IGNORECASE)
_CSS_IMPORT_RE = re.compile(r"""@import\s+(?:url\(\s*)?["']([^"'\s)]+)["']""", re.IGNORECASE)
_META_REFRESH_RE = re.compile(r"""url\s*=\s*["']?([^"';\s]+)""", re.IGNORECASE)
_ONCLICK_URL_RE = re.compile(
    r"""(?:location(?:\.href)?\s*=\s*|window\.open\(\s*|location\.(?:assign|replace)\(\s*)["']([^"'\s]+)["']""",
    re.IGNORECASE,
)
_SOURCEMAP_COMMENT_RE = re.compile(r"""//[#@]\s*sourceMappingURL\s*=\s*(\S+)""")
_MIME_PREFIXES = (
    "/plain", "/html", "/json", "/xml", "/javascript", "/css",
    "/png", "/jpeg", "/gif", "/svg+xml", "/webp", "/pdf",
    "/octet-stream", "/form-data", "/x-www-form-urlencoded",
)

# JavaScript executed inside the live rendered DOM (incl. Open Shadow DOM, forms, comments, CSS, hydration data)
_DOM_EXTRACT_JS = r"""
(() => {
  if (/^(chrome-error|chrome|about|devtools):/i.test(window.location.href || '')) {
    return null;
  }
  const urls = new Set();
  const wsUrls = new Set();
  const cssTexts = [];
  const comments = [];
  const scripts = [];
  const forms = [];
  const onclicks = [];

  const add = (val) => {
    if (val && typeof val === 'string') {
      const trimmed = val.trim();
      if (!trimmed) return;
      if (/^wss?:\/\//i.test(trimmed)) wsUrls.add(trimmed);
      else urls.add(trimmed);
    }
  };

  const attrSelectors = [
    ['a[href]', 'href'],
    ['area[href]', 'href'],
    ['link[href]', 'href'],
    ['script[src]', 'src'],
    ['img[src]', 'src'],
    ['img[data-src]', 'data-src'],
    ['img[data-lazy-src]', 'data-lazy-src'],
    ['iframe[src]', 'src'],
    ['frame[src]', 'src'],
    ['source[src]', 'src'],
    ['video[src]', 'src'],
    ['video[poster]', 'poster'],
    ['audio[src]', 'src'],
    ['form[action]', 'action'],
    ['[formaction]', 'formaction'],
    ['object[data]', 'data'],
    ['embed[src]', 'src'],
    ['[data-href]', 'data-href'],
    ['[data-url]', 'data-url'],
    ['[data-endpoint]', 'data-endpoint'],
    ['[data-api]', 'data-api'],
    ['base[href]', 'href'],
  ];

  const jsonScripts = [];
  const extractFromRoot = (root) => {
    for (const [sel, attr] of attrSelectors) {
      root.querySelectorAll(sel).forEach(el => add(el.getAttribute(attr)));
    }

    root.querySelectorAll('img[srcset], source[srcset]').forEach(el => {
      const srcset = el.getAttribute('srcset') || '';
      srcset.split(',').forEach(part => {
        const candidate = part.trim().split(/\s+/)[0];
        if (candidate) add(candidate);
      });
    });

    // Meta refresh & OpenGraph / Twitter media URLs
    root.querySelectorAll('meta[http-equiv], meta[property], meta[name]').forEach(el => {
      const he = (el.getAttribute('http-equiv') || '').toLowerCase();
      const prop = (el.getAttribute('property') || el.getAttribute('name') || '').toLowerCase();
      const content = el.getAttribute('content') || '';
      if (he === 'refresh' && content) {
        const m = content.match(/url\s*=\s*["']?([^"';\s]+)/i);
        if (m) add(m[1]);
      } else if ((prop === 'og:url' || prop === 'og:image' || prop === 'twitter:image') && content) {
        add(content);
      }
    });

    // Inline style="..." and <style> blocks
    root.querySelectorAll('[style]').forEach(el => {
      const st = el.getAttribute('style') || '';
      if (st.includes('url(')) cssTexts.push(st);
    });
    root.querySelectorAll('style').forEach(el => {
      if (el.textContent && el.textContent.length < 300000) cssTexts.push(el.textContent);
    });

    // onclick handlers
    root.querySelectorAll('[onclick]').forEach(el => {
      const oc = el.getAttribute('onclick') || '';
      if (oc) onclicks.push(oc);
    });

    // Inline scripts + hydration blobs (__NEXT_DATA__, __NUXT__, JSON-LD)
    root.querySelectorAll('script:not([src])').forEach(el => {
      if (el.textContent && el.textContent.length < 500000) {
        const t = (el.getAttribute('type') || '').toLowerCase();
        const id = (el.getAttribute('id') || '').toLowerCase();
        if (t.includes('json') || id === '__next_data__') {
          jsonScripts.push(el.textContent);
        } else {
          scripts.push(el.textContent);
        }
      }
    });

    // HTML forms + input field names
    root.querySelectorAll('form').forEach(f => {
      const inputs = [];
      f.querySelectorAll('input[name], select[name], textarea[name]').forEach(inp => {
        const n = inp.getAttribute('name');
        if (n) inputs.push(n);
      });
      forms.push({
        action: f.getAttribute('action') || window.location.href,
        method: (f.getAttribute('method') || 'GET').toUpperCase(),
        inputs: Array.from(new Set(inputs)),
      });
    });

    // HTML comments inside this root
    try {
      const tw = document.createTreeWalker(root, NodeFilter.SHOW_COMMENT, null);
      let node;
      let count = 0;
      while ((node = tw.nextNode()) && count < 200) {
        if (node.nodeValue && node.nodeValue.trim()) {
          comments.push(node.nodeValue.trim().slice(0, 2000));
          count++;
        }
      }
    } catch (e) {}

    // Recurse into Open Shadow DOM roots
    root.querySelectorAll('*').forEach(el => {
      if (el.shadowRoot) extractFromRoot(el.shadowRoot);
    });
  };

  extractFromRoot(document);

  // Pull Nuxt / initial state globals if present
  try {
    if (window.__NUXT__) jsonScripts.push(JSON.stringify(window.__NUXT__).slice(0, 300000));
  } catch (e) {}
  try {
    if (window.__INITIAL_STATE__) jsonScripts.push(JSON.stringify(window.__INITIAL_STATE__).slice(0, 300000));
  } catch (e) {}

  return JSON.stringify({
    currentUrl: document.baseURI || window.location.href,
    urls: Array.from(urls),
    wsUrls: Array.from(wsUrls),
    cssTexts,
    comments,
    scripts,
    jsonScripts,
    forms,
    onclicks,
  });
})()
"""

_AUTO_SCROLL_JS = r"""
(async () => {
  const step = Math.max(window.innerHeight || 700, 400);
  let pos = 0;
  for (let i = 0; i < 6; i++) {
    pos += step;
    window.scrollTo(0, pos);
    await new Promise(r => setTimeout(r, 140));
    if (pos >= document.body.scrollHeight) break;
  }
  window.scrollTo(0, 0);
})()
"""

# Safe non-destructive UI interaction (tabs, accordions, details, menu toggles)
_SAFE_CLICK_JS = r"""
(async () => {
  const danger = /(logout|log.?out|sign.?out|delete|remove|destroy|drop|buy|purchase|pay|checkout|submit|cancel|unsubscribe|reset|clear|erase)/i;
  const candidates = [];
  const seen = new Set();

  const consider = (el) => {
    if (!el || seen.has(el)) return;
    const tag = (el.tagName || '').toLowerCase();
    if (tag === 'a' && el.getAttribute('href') && !el.getAttribute('href').startsWith('#')) return;
    if (el.closest('form') && (tag === 'button' && (el.type || 'submit').toLowerCase() === 'submit')) return;
    const label = `${el.innerText || ''} ${el.getAttribute('aria-label') || ''} ${el.getAttribute('id') || ''} ${el.getAttribute('class') || ''}`;
    if (danger.test(label)) return;
    seen.add(el);
    candidates.push(el);
  };

  document.querySelectorAll('[role="tab"], details:not([open]) > summary, [aria-expanded="false"]').forEach(consider);

  let clicked = 0;
  for (const el of candidates.slice(0, 8)) {
    try {
      el.click();
      clicked++;
      await new Promise(r => setTimeout(r, 120));
    } catch (e) {}
  }
  return clicked;
})()
"""


def find_chromium_binary() -> str | None:
    for candidate in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        path = shutil.which(candidate)
        if path:
            return path
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def extract_urls_from_js(js_text: str) -> Tuple[Set[str], Set[str]]:
    """Extract real HTTP(S) URLs/routes and WebSocket URLs from JS source."""
    found: Set[str] = set()
    ws_found: Set[str] = set()
    if not js_text:
        return found, ws_found
    for match in _ABS_URL_RE.findall(js_text):
        found.add(match)
    for match in _WS_URL_RE.findall(js_text):
        ws_found.add(match)
    for match in _JS_CALL_PATH_RE.findall(js_text):
        found.add(match)
    for match in _JS_IMPORT_RE.findall(js_text):
        found.add(match)
    for match in _JS_LOCATION_RE.findall(js_text):
        found.add(match)
    for match in _JS_HASH_ROUTE_RE.findall(js_text):
        found.add(match)
    for match in _JS_DOT_REL_RE.findall(js_text):
        found.add(match)
    for match in _JS_REL_PATH_RE.findall(js_text):
        lower = match.lower()
        if len(match) < 2 or lower.startswith(_MIME_PREFIXES):
            continue
        if "/" in match[1:] or "?" in match or "." in match:
            found.add(match)
    return found, ws_found


def extract_urls_from_css(css_text: str) -> Set[str]:
    """Extract resource URLs from CSS url(...) and @import rules."""
    found: Set[str] = set()
    if not css_text:
        return found
    for match in _CSS_URL_RE.findall(css_text):
        cleaned = match.strip()
        if not cleaned or cleaned.lower().startswith(("data:", "#")):
            continue
        # Ignore bare CSS class selectors like ".error-footer"
        if cleaned.startswith(".") and "/" not in cleaned:
            continue
        found.add(cleaned)
    for match in _CSS_IMPORT_RE.findall(css_text):
        cleaned = match.strip()
        if not cleaned or cleaned.lower().startswith("data:"):
            continue
        if cleaned.startswith(".") and "/" not in cleaned:
            continue
        found.add(cleaned)
    return found


def extract_urls_from_json(json_text: str) -> Tuple[Set[str], Set[str]]:
    """Recursively extract real URLs, WebSocket endpoints, and root-relative paths from JSON."""
    found: Set[str] = set()
    ws_found: Set[str] = set()
    if not json_text:
        return found, ws_found
    try:
        data = json.loads(json_text)
    except Exception:
        return extract_urls_from_js(json_text)

    def _walk(obj: Any, depth: int = 0) -> None:
        if depth > 10:
            return
        if isinstance(obj, str):
            s = obj.strip()
            if not s or len(s) > 1000:
                return
            if s.lower().startswith(("http://", "https://")):
                found.add(s)
            elif s.lower().startswith(("ws://", "wss://")):
                ws_found.add(s)
            elif s.startswith("/") and not s.startswith("//") and len(s) >= 2:
                low = s.lower()
                if " " not in s and not low.startswith(_MIME_PREFIXES) and re.match(r"^\/[a-zA-Z0-9._~\-][a-zA-Z0-9._~\-\/?=&%+@:]*$", s):
                    found.add(s)
        elif isinstance(obj, dict):
            for v in obj.values():
                _walk(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:500]:
                _walk(item, depth + 1)

    _walk(data)
    return found, ws_found


_COMMENT_PATH_RE = re.compile(r"""(?<![a-zA-Z0-9_:<])(\/(?!\/)[a-zA-Z0-9._~\-][a-zA-Z0-9._~\-\/?=&%+@:]*)""")


def extract_urls_from_comments(comments: List[str]) -> Set[str]:
    """Extract URLs and path references (quoted or unquoted) hidden inside HTML comments."""
    found: Set[str] = set()
    for text in comments:
        for match in _ABS_URL_RE.findall(text):
            found.add(match)
        for match in _COMMENT_PATH_RE.findall(text):
            low = match.lower()
            if len(match) < 3 or low.startswith(_MIME_PREFIXES):
                continue
            # Skip bare CSS class names like /.error-footer
            if match.startswith("/.") and "/" not in match[2:] and not low.startswith(("/.env", "/.git", "/.htaccess")):
                continue
            found.add(match)
        for match in re.findall(r"""href\s*=\s*["']([^"'#]+)["']""", text, re.IGNORECASE):
            found.add(match)
    return found


def extract_post_keys(post_data: str | None) -> List[str]:
    """Extract parameter key names from POST/PUT bodies (JSON or form-urlencoded) without storing secret values."""
    if not post_data:
        return []
    text = post_data.strip()
    if not text:
        return []
    keys: Set[str] = set()
    if text.startswith(("{", "[")):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for k in obj.keys():
                    if isinstance(k, str) and k.strip():
                        keys.add(k.strip())
        except Exception:
            pass
    elif "=" in text:
        for k, _ in parse_qsl(text, keep_blank_values=True):
            if k.strip():
                keys.add(k.strip())
    return sorted(keys)[:50]


class _CDPTab:
    """Lightweight async client for a single Chromium DevTools page target."""

    def __init__(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        self.ws = ws
        self._next_id = 1
        self._pending: Dict[int, asyncio.Future] = {}
        self.events: asyncio.Queue[Dict[str, Any]] = asyncio.Queue()
        self._reader_task = asyncio.create_task(self._reader())

    async def _reader(self) -> None:
        try:
            async for msg in self.ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                data = json.loads(msg.data)
                if "id" in data:
                    fut = self._pending.pop(data["id"], None)
                    if fut and not fut.done():
                        fut.set_result(data)
                else:
                    await self.events.put(data)
        except Exception:
            pass
        finally:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError("CDP socket closed"))
            self._pending.clear()

    async def send(self, method: str, params: dict | None = None, timeout: float = 15.0) -> dict:
        cmd_id = self._next_id
        self._next_id += 1
        payload: dict = {"id": cmd_id, "method": method}
        if params:
            payload["params"] = params
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[cmd_id] = fut
        await self.ws.send_json(payload)
        return await asyncio.wait_for(fut, timeout=timeout)

    async def close(self) -> None:
        if not self._reader_task.done():
            self._reader_task.cancel()
        if not self.ws.closed:
            await self.ws.close()


class TreeCrawler:
    """Asynchronous headless Chromium crawler that traverses a website like a tree."""

    def __init__(
        self,
        classifier: URLClassifier,
        store: ResultStore,
        dashboard: LiveDashboard,
        *,
        concurrency: int = 3,
        max_pages: int = 200,
        max_depth: int = 5,
        page_timeout_ms: int = 18000,
        wait_after_load_ms: int = 900,
        delay_ms: int = 0,
        scroll_enabled: bool = True,
        click_enabled: bool = True,
        parse_sourcemaps: bool = True,
        scan_secrets: bool = True,
        extra_headers: Dict[str, str] | None = None,
        cookies: Dict[str, str] | None = None,
        user_agent: str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        proxy: str | None = None,
        headless: bool = True,
    ) -> None:
        self.classifier = classifier
        self.store = store
        self.dashboard = dashboard
        self.concurrency = max(1, concurrency)
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.page_timeout_s = max(5.0, page_timeout_ms / 1000.0)
        self.wait_after_load_s = max(0.0, wait_after_load_ms / 1000.0)
        self._delay_s = max(0.0, delay_ms / 1000.0)
        self._throttle_events = 0
        self.scroll_enabled = scroll_enabled
        self.click_enabled = click_enabled
        self.parse_sourcemaps = parse_sourcemaps
        self.scan_secrets = scan_secrets
        self.extra_headers = extra_headers or {}
        self.cookies = cookies or {}
        self.user_agent = user_agent
        self.proxy = proxy
        self.headless = headless

        self._heap: List[Tuple[int, str]] = []
        self._queued: Set[str] = set()
        self._visited: Set[str] = set()
        self._scanned_assets: Set[str] = set()
        self._scanned_maps: Set[str] = set()
        self._stop_event = asyncio.Event()
        self._active_workers = 0

    @property
    def visited(self) -> Set[str]:
        return set(self._visited)

    def restore_checkpoint(self, state: Dict[str, Any] | None) -> None:
        if not state:
            return
        self._visited.update(state.get("visited", []))
        self._scanned_assets.update(state.get("scanned_js", []))
        self._scanned_maps.update(state.get("scanned_maps", []))
        for item in state.get("queue", []):
            if isinstance(item, list) and len(item) == 2:
                depth, url = int(item[0]), str(item[1])
                if url not in self._visited and url not in self._queued:
                    self._queued.add(url)
                    heapq.heappush(self._heap, (depth, url))

    def save_checkpoint(self) -> None:
        self.store.save_checkpoint(
            {
                "visited": sorted(self._visited),
                "queue": [[d, u] for d, u in self._heap],
                "scanned_js": sorted(self._scanned_assets),
                "scanned_maps": sorted(self._scanned_maps),
            }
        )

    def _enqueue(
        self,
        raw_url: str,
        base_url: str | None = None,
        *,
        status: int | None = None,
        content_type: str = "",
        size: int | None = None,
        source: str = "chromium",
        method: str = "",
        post_keys: List[str] | None = None,
    ) -> None:
        if raw_url and raw_url.strip().lower().startswith(("ws://", "wss://")):
            self.store.add_websocket(raw_url.strip())
            return

        cls = self.classifier.classify(raw_url, base_url=base_url)
        if not cls:
            return
        self.store.add(cls, self.classifier)
        if status is not None or content_type or size is not None or method or post_keys:
            self.store.record_meta(
                cls.normalized_url,
                status=status,
                content_type=content_type,
                size=size,
                source=source,
                method=method,
                post_keys=post_keys,
                categories=cls.categories,
            )

        self._enqueue_ancestor_dirs(cls)

        if not cls.is_crawlable_page:
            return
        if self.max_depth >= 0 and cls.depth > self.max_depth:
            return
        url = cls.normalized_url
        if url in self._visited or url in self._queued:
            return
        self._queued.add(url)
        heapq.heappush(self._heap, (cls.depth, url))

    def _enqueue_ancestor_dirs(self, cls) -> None:
        """Queue every parent folder of a same-host URL (including assets in other.txt)."""
        if not cls.directory_path or cls.excluded:
            return
        parsed = urlparse(cls.normalized_url)
        if not self.classifier.is_same_main_host((parsed.hostname or "").lower()):
            return
        for parent_dir in self.classifier.extract_all_parent_dirs(parsed.path or "/"):
            dir_depth = self.classifier.compute_depth(parent_dir)
            if self.max_depth >= 0 and dir_depth > self.max_depth:
                continue
            dir_url = urljoin(self.classifier.origin, parent_dir)
            if self.classifier.is_excluded(dir_url):
                continue
            if dir_url not in self._visited and dir_url not in self._queued:
                self._queued.add(dir_url)
                heapq.heappush(self._heap, (dir_depth, dir_url))

    def _current_total(self) -> int:
        discovered = len(self._visited) + len(self._queued)
        if self.max_pages > 0:
            return max(1, min(discovered, self.max_pages))
        return max(1, discovered)

    def _update_ui(self, current_url: str, note: str = "", phase: str = "Phase 2: Tree Crawl") -> None:
        self.dashboard.update(
            phase=phase,
            current_url=current_url,
            counts=self.store.counts(),
            completed=len(self._visited),
            total=self._current_total(),
            status_note=note,
        )

    async def _wait_for_cdp(self, session: aiohttp.ClientSession, port: int) -> None:
        endpoint = f"http://127.0.0.1:{port}/json/version"
        for _ in range(50):
            try:
                async with session.get(endpoint, timeout=aiohttp.ClientTimeout(total=1.0)) as resp:
                    if resp.status == 200:
                        info = await resp.json()
                        real_ua = info.get("User-Agent", "")
                        if real_ua and "Chrome/131.0.0.0" in self.user_agent:
                            self.user_agent = real_ua.replace("HeadlessChrome/", "Chrome/")
                        return
            except Exception:
                await asyncio.sleep(0.15)
        raise RuntimeError("Chromium remote debugging endpoint did not start in time.")

    async def _inspect_sourcemap(self, map_url: str, js_url: str) -> None:
        if not self.parse_sourcemaps or map_url in self._scanned_maps or map_url.startswith("data:"):
            return
        cls = self.classifier.classify(map_url, base_url=js_url)
        if not cls:
            return
        norm = cls.normalized_url
        if norm in self._scanned_maps:
            return
        parsed = urlparse(norm)
        host = (parsed.hostname or "").lower()
        if not (self.classifier.is_same_main_host(host) or self.classifier.is_subdomain(host)):
            return
        self._scanned_maps.add(norm)
        try:
            headers = {"User-Agent": self.user_agent, **self.extra_headers}
            httpx_proxy = normalize_httpx_proxy(self.proxy)
            client_kwargs: dict = {
                "headers": headers,
                "verify": False,
                "timeout": httpx.Timeout(max(8.0, min(self.page_timeout_s, 20.0))),
            }
            if self.cookies:
                client_kwargs["cookies"] = self.cookies
            if httpx_proxy:
                client_kwargs["proxy"] = httpx_proxy

            async with httpx.AsyncClient(**client_kwargs) as client:
                resp = await client.get(norm, follow_redirects=True)
                if resp.status_code != 200:
                    return
                text = resp.text
                if len(text) > 5_000_000:
                    return
                ctype = resp.headers.get("content-type", "")
                self._enqueue(norm, status=resp.status_code, content_type=ctype, size=len(resp.content), source="sourcemap")
                data = json.loads(text)
                for src_content in data.get("sourcesContent", []) or []:
                    if not isinstance(src_content, str):
                        continue
                    urls_found, ws_found = extract_urls_from_js(src_content)
                    for found in urls_found:
                        self._enqueue(found, base_url=js_url, source="sourcemap")
                    for ws_u in ws_found:
                        self.store.add_websocket(ws_u)
                    if self.scan_secrets:
                        for finding in scan_text_for_secrets(src_content, norm):
                            self.store.add_secret(finding)
        except Exception:
            pass

    def _drain_event(
        self,
        evt: Dict[str, Any],
        page_url: str,
        inspect_req_ids: Dict[str, Tuple[str, str]],
        sourcemap_urls: List[Tuple[str, str]],
        req_url_by_id: Dict[str, str],
        doc_state: Dict[str, Any],
    ) -> bool:
        """Process a single CDP event. Returns True if Page.loadEventFired was seen."""
        method = evt.get("method", "")
        params = evt.get("params", {})

        if method == "Network.requestWillBeSent":
            req_id = params.get("requestId", "")
            req_obj = params.get("request", {})
            req_url = req_obj.get("url")
            req_method = req_obj.get("method", "")
            post_keys = extract_post_keys(req_obj.get("postData"))
            if req_url:
                parsed_req = urlparse(req_url)
                if not self.classifier.is_infra_noise(parsed_req.path or "/"):
                    if req_id:
                        req_url_by_id[req_id] = req_url
                    self._enqueue(
                        req_url,
                        base_url=page_url,
                        source="network",
                        method=req_method,
                        post_keys=post_keys,
                    )
            redirect_resp = params.get("redirectResponse")
            if redirect_resp and redirect_resp.get("url"):
                if not self.classifier.is_infra_noise(urlparse(redirect_resp["url"]).path or "/"):
                    self._enqueue(
                        redirect_resp["url"],
                        base_url=page_url,
                        status=redirect_resp.get("status"),
                        content_type=redirect_resp.get("mimeType") or "",
                        source="redirect",
                    )
        elif method == "Network.webSocketCreated":
            ws_url = params.get("url")
            if ws_url:
                self.store.add_websocket(ws_url)
        elif method == "Network.responseReceived":
            resp_obj = params.get("response", {})
            resp_url = resp_obj.get("url")
            status = resp_obj.get("status")
            mime = (resp_obj.get("mimeType") or "").lower()
            encoded_len = resp_obj.get("encodedDataLength")
            headers_obj = {
                str(k).lower(): str(v)
                for k, v in (resp_obj.get("headers") or {}).items()
            }
            if params.get("type") == "Document" and resp_url:
                doc_state["status"] = status
                ra = headers_obj.get("retry-after", "").strip()
                if ra.isdigit():
                    doc_state["retry_after"] = min(15, int(ra))
            if status == 429:
                self._throttle_events += 1
                self._delay_s = min(3.0, max(0.75, self._delay_s * 1.5))

            if resp_url:
                parsed = urlparse(resp_url)
                path_low = parsed.path.lower()
                if self.classifier.is_infra_noise(path_low):
                    return False
                self._enqueue(
                    resp_url,
                    base_url=page_url,
                    status=status,
                    content_type=mime,
                    size=int(encoded_len) if isinstance(encoded_len, (int, float)) and encoded_len >= 0 else None,
                    source="network",
                )
                host = (parsed.hostname or "").lower()
                in_scope = self.classifier.is_same_main_host(host) or self.classifier.is_subdomain(host)
                is_js = "javascript" in mime or path_low.endswith((".js", ".mjs"))
                is_json = "json" in mime or path_low.endswith(".json")
                is_css = "text/css" in mime or path_low.endswith(".css")
                if in_scope and status == 200 and (is_js or is_json or is_css):
                    req_id = params.get("requestId")
                    if req_id and resp_url not in self._scanned_assets:
                        inspect_req_ids[req_id] = (resp_url, mime)
                sm_header = headers_obj.get("sourcemap") or headers_obj.get("x-sourcemap")
                if sm_header and in_scope:
                    sourcemap_urls.append((urljoin(resp_url, sm_header.strip()), resp_url))
        elif method == "Network.loadingFinished":
            req_id = params.get("requestId", "")
            total_len = params.get("encodedDataLength")
            mapped_url = req_url_by_id.get(req_id)
            if mapped_url and mapped_url in self.store.meta_map and isinstance(total_len, (int, float)) and total_len >= 0:
                self.store.record_meta(mapped_url, size=int(total_len))
        elif method == "Page.loadEventFired":
            return True
        return False

    async def _crawl_single_page(
        self,
        session: aiohttp.ClientSession,
        port: int,
        url: str,
    ) -> None:
        target_id: str | None = None
        tab: _CDPTab | None = None
        inspect_req_ids: Dict[str, Tuple[str, str]] = {}
        sourcemap_urls: List[Tuple[str, str]] = []
        req_url_by_id: Dict[str, str] = {}
        doc_state: Dict[str, Any] = {}

        try:
            async with session.put(
                f"http://127.0.0.1:{port}/json/new?about:blank",
                timeout=aiohttp.ClientTimeout(total=5.0),
            ) as resp:
                if resp.status != 200:
                    return
                info = await resp.json()
                target_id = info["id"]
                ws_url = info["webSocketDebuggerUrl"]

            ws = await session.ws_connect(ws_url, max_msg_size=16 * 1024 * 1024)
            tab = _CDPTab(ws)

            await tab.send("Network.enable")
            await tab.send("Page.enable")
            await tab.send("Network.setUserAgentOverride", {"userAgent": self.user_agent})
            await tab.send("Security.setIgnoreCertificateErrors", {"ignore": True})

            if self.extra_headers:
                await tab.send("Network.setExtraHTTPHeaders", {"headers": self.extra_headers})

            if self.cookies:
                parsed_target = urlparse(url)
                domain = parsed_target.hostname or self.classifier.target_host
                for ck_name, ck_val in self.cookies.items():
                    await tab.send(
                        "Network.setCookie",
                        {
                            "name": ck_name,
                            "value": ck_val,
                            "domain": domain,
                            "path": "/",
                            "secure": parsed_target.scheme == "https",
                        },
                    )

            max_attempts = 2 if url == self.classifier.target_url else 1
            for attempt in range(max_attempts):
                doc_state.clear()
                await tab.send("Page.navigate", {"url": url}, timeout=self.page_timeout_s)

                loop = asyncio.get_running_loop()
                deadline = loop.time() + self.page_timeout_s
                loaded_at: float | None = None

                while loop.time() < deadline:
                    if loaded_at is not None and (loop.time() - loaded_at) >= self.wait_after_load_s:
                        break
                    wait_slice = (
                        0.25
                        if loaded_at is None
                        else max(0.05, self.wait_after_load_s - (loop.time() - loaded_at))
                    )
                    try:
                        evt = await asyncio.wait_for(tab.events.get(), timeout=wait_slice)
                    except asyncio.TimeoutError:
                        continue
                    if self._drain_event(evt, url, inspect_req_ids, sourcemap_urls, req_url_by_id, doc_state):
                        if loaded_at is None:
                            loaded_at = loop.time()

                if doc_state.get("status") == 429 and attempt + 1 < max_attempts:
                    cooldown = doc_state.get("retry_after", 5)
                    self._update_ui(
                        url,
                        f"⚠ HTTP 429 rate-limited — cooling down {cooldown}s before retry...",
                    )
                    await asyncio.sleep(cooldown)
                    continue
                break

            # Do not crawl links/assets from a 429 rate-limit error page (e.g. Cloudflare Error 1015)
            if doc_state.get("status") == 429:
                self._update_ui(
                    url,
                    "⚠ Target returned HTTP 429 (Rate Limited / WAF). Retry later with --speed stealth --delay 1000",
                )
                return

            # Optional smart auto-scroll for lazy-load & infinite scroll
            if self.scroll_enabled:
                try:
                    await tab.send(
                        "Runtime.evaluate",
                        {"expression": _AUTO_SCROLL_JS, "awaitPromise": True},
                        timeout=4.0,
                    )
                except Exception:
                    pass

            # Optional safe non-destructive UI clicking (tabs, accordions, details, menu toggles)
            if self.click_enabled:
                try:
                    await tab.send(
                        "Runtime.evaluate",
                        {"expression": _SAFE_CLICK_JS, "awaitPromise": True},
                        timeout=4.0,
                    )
                except Exception:
                    pass

            # Drain events triggered by scroll / tab clicks
            while not tab.events.empty():
                evt = tab.events.get_nowait()
                self._drain_event(evt, url, inspect_req_ids, sourcemap_urls, req_url_by_id, doc_state)

            # Deep DOM extraction (Shadow DOM, forms, comments, CSS, hydration scripts, onclick, meta)
            eval_res = await tab.send(
                "Runtime.evaluate",
                {"expression": _DOM_EXTRACT_JS, "returnByValue": True},
                timeout=8.0,
            )
            raw_val = eval_res.get("result", {}).get("result", {}).get("value")
            if raw_val:
                extracted = json.loads(raw_val)
                base_href = extracted.get("currentUrl") or url
                if base_href.lower().startswith(("chrome-error:", "chrome:", "about:", "devtools:")):
                    return
                for raw_link in extracted.get("urls", []):
                    self._enqueue(raw_link, base_url=base_href, source="dom")
                for ws_u in extracted.get("wsUrls", []):
                    self.store.add_websocket(ws_u)
                for css_block in extracted.get("cssTexts", []):
                    for css_u in extract_urls_from_css(css_block):
                        self._enqueue(css_u, base_url=base_href, source="css")
                for comment_u in extract_urls_from_comments(extracted.get("comments", [])):
                    self._enqueue(comment_u, base_url=base_href, source="html_comment")
                for oc in extracted.get("onclicks", []):
                    for oc_u in _ONCLICK_URL_RE.findall(oc):
                        self._enqueue(oc_u, base_url=base_href, source="onclick")
                for script_text in extracted.get("scripts", []):
                    urls_found, ws_found = extract_urls_from_js(script_text)
                    for found in urls_found:
                        self._enqueue(found, base_url=base_href, source="inline_js")
                    for ws_u in ws_found:
                        self.store.add_websocket(ws_u)
                    if self.scan_secrets:
                        for finding in scan_text_for_secrets(script_text, base_href):
                            self.store.add_secret(finding)
                for json_text in extracted.get("jsonScripts", []):
                    urls_found, ws_found = extract_urls_from_json(json_text)
                    for found in urls_found:
                        self._enqueue(found, base_url=base_href, source="hydration_json")
                    for ws_u in ws_found:
                        self.store.add_websocket(ws_u)
                    if self.scan_secrets:
                        for finding in scan_text_for_secrets(json_text, base_href):
                            self.store.add_secret(finding)
                for form in extracted.get("forms", []):
                    action_raw = form.get("action") or base_href
                    method = form.get("method") or "GET"
                    inputs = form.get("inputs") or []
                    cls = self.classifier.classify(action_raw, base_url=base_href)
                    if cls:
                        self.store.add(cls, self.classifier)
                        self.store.add_form(cls.normalized_url, method, inputs, page_url=base_href)

            # Inspect loaded JS (<=5MB), JSON (<=2MB), and CSS (<=2MB) responses
            for req_id, (res_url, mime) in list(inspect_req_ids.items()):
                if res_url in self._scanned_assets:
                    continue
                self._scanned_assets.add(res_url)
                try:
                    body_res = await tab.send("Network.getResponseBody", {"requestId": req_id}, timeout=5.0)
                    body = body_res.get("result", {}).get("body", "")
                    if not body:
                        continue
                    path_low = urlparse(res_url).path.lower()
                    is_js = "javascript" in mime or path_low.endswith((".js", ".mjs"))
                    is_json = "json" in mime or path_low.endswith(".json")
                    is_css = "text/css" in mime or path_low.endswith(".css")

                    if is_js and len(body) <= _MAX_JS_BYTES:
                        urls_found, ws_found = extract_urls_from_js(body)
                        for found in urls_found:
                            self._enqueue(found, base_url=res_url, source="js_bundle")
                        for ws_u in ws_found:
                            self.store.add_websocket(ws_u)
                        if self.parse_sourcemaps:
                            for sm_match in _SOURCEMAP_COMMENT_RE.findall(body):
                                sourcemap_urls.append((urljoin(res_url, sm_match.strip()), res_url))
                        if self.scan_secrets:
                            for finding in scan_text_for_secrets(body, res_url, max_bytes=_MAX_JS_BYTES):
                                self.store.add_secret(finding)
                    elif is_json and len(body) <= _MAX_JSON_BYTES:
                        urls_found, ws_found = extract_urls_from_json(body)
                        for found in urls_found:
                            self._enqueue(found, base_url=res_url, source="json_api")
                        for ws_u in ws_found:
                            self.store.add_websocket(ws_u)
                        if self.scan_secrets:
                            for finding in scan_text_for_secrets(body, res_url, max_bytes=_MAX_JSON_BYTES):
                                self.store.add_secret(finding)
                    elif is_css and len(body) <= _MAX_CSS_BYTES:
                        for css_u in extract_urls_from_css(body):
                            self._enqueue(css_u, base_url=res_url, source="css")
                except Exception:
                    continue

            # Parse discovered .js.map source maps
            for map_url, js_url in sourcemap_urls:
                await self._inspect_sourcemap(map_url, js_url)
        except Exception:
            pass
        finally:
            if tab is not None:
                try:
                    await tab.close()
                except Exception:
                    pass
            if target_id is not None:
                try:
                    async with session.get(
                        f"http://127.0.0.1:{port}/json/close/{target_id}",
                        timeout=aiohttp.ClientTimeout(total=2.0),
                    ):
                        pass
                except Exception:
                    pass

    async def _worker(self, session: aiohttp.ClientSession, port: int, phase_label: str) -> None:
        while not self._stop_event.is_set():
            if self.max_pages > 0 and len(self._visited) >= self.max_pages:
                break

            if not self._heap:
                if self._active_workers == 0:
                    break
                await asyncio.sleep(0.15)
                continue

            depth, url = heapq.heappop(self._heap)
            self._queued.discard(url)
            if url in self._visited:
                continue

            if self._delay_s > 0:
                await asyncio.sleep(self._delay_s)

            self._visited.add(url)
            self._active_workers += 1
            note = f"Depth {depth} • Workers: {self._active_workers} • Queue: {len(self._heap)}"
            if self._throttle_events:
                note += f" • 429-Backoff: {self._delay_s:.1f}s"
            self._update_ui(url, note, phase=phase_label)
            try:
                await self._crawl_single_page(session, port, url)
                if len(self._visited) % 10 == 0:
                    self.save_checkpoint()
            finally:
                self._active_workers -= 1
                self._update_ui(url, note, phase=phase_label)

    async def run(self, seed_urls: List[str], *, phase_label: str = "Phase 2: Tree Crawl") -> None:
        """Launch headless Chromium and execute the tree-based CDP crawl."""
        verify_integrity()
        for seed in seed_urls:
            self._enqueue(seed, base_url=self.classifier.origin, source="seed")
        if not self._heap and not self._visited:
            self._enqueue(self.classifier.target_url, base_url=self.classifier.origin, source="seed")
        if not self._heap:
            return

        chromium_bin = find_chromium_binary()
        if not chromium_bin:
            raise RuntimeError(
                "Chromium/Chrome binary not found. Run `python3 install.py` or install chromium."
            )

        port = _pick_free_port()
        with tempfile.TemporaryDirectory(prefix="dogcrawler_chrome_", ignore_cleanup_errors=True) as profile_dir:
            cmd = [
                chromium_bin,
                f"--remote-debugging-port={port}",
                "--remote-debugging-address=127.0.0.1",
                f"--user-data-dir={profile_dir}",
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--ignore-certificate-errors",
                "--disable-blink-features=AutomationControlled",
                "--window-size=1366,850",
            ]
            if self.headless:
                cmd.append("--headless=new")
            chrome_proxy = normalize_chromium_proxy(self.proxy)
            if chrome_proxy:
                cmd.append(f"--proxy-server={chrome_proxy}")
                if chrome_proxy.lower().startswith("socks"):
                    cmd.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
            cmd.append("about:blank")

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                async with aiohttp.ClientSession() as session:
                    await self._wait_for_cdp(session, port)
                    workers = [
                        asyncio.create_task(self._worker(session, port, phase_label))
                        for _ in range(self.concurrency)
                    ]
                    await asyncio.gather(*workers)
            except asyncio.CancelledError:
                self._stop_event.set()
                self.save_checkpoint()
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)

        self.save_checkpoint()
        self._update_ui(self.classifier.target_url, f"{phase_label} complete.", phase=phase_label)
