"""Phase 1: Seed and structure discovery (robots.txt, sitemaps, feeds, OpenAPI, passive CT/Wayback)."""

from __future__ import annotations

import asyncio
import json
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Set
from urllib.parse import urljoin

import httpx

from .classifier import URLClassifier, is_ip_or_localhost
from .secrets import scan_text_for_secrets
from .storage import ResultStore
from .tor import is_onion_host
from .ui import LiveDashboard

COMMON_SITEMAPS = [
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/sitemap-index.xml",
    "/sitemap1.xml",
    "/wp-sitemap.xml",
]

META_FILES = [
    "/robots.txt",
    "/.well-known/security.txt",
    "/security.txt",
    "/manifest.json",
    "/humans.txt",
    "/crossdomain.xml",
]

FEED_FILES = [
    "/feed",
    "/feed.xml",
    "/rss",
    "/rss.xml",
    "/atom.xml",
]

OPENAPI_FILES = [
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
]

_ROBOTS_PATH_RE = re.compile(r"^\s*(?:Allow|Disallow)\s*:\s*(.+?)\s*$", re.IGNORECASE)
_ROBOTS_SITEMAP_RE = re.compile(r"^\s*Sitemap\s*:\s*(.+?)\s*$", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_MANIFEST_PATH_RE = re.compile(r"\"(?:src|start_url|scope|href|url)\"\s*:\s*\"([^\"]+)\"")


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


async def _fetch_text(
    client: httpx.AsyncClient,
    url: str,
    delay_s: float = 0.0,
) -> tuple[int, str, int, str]:
    if delay_s > 0:
        await asyncio.sleep(delay_s)
    try:
        resp = await client.get(url, follow_redirects=True)
        ctype = resp.headers.get("content-type", "")
        return resp.status_code, ctype, len(resp.content), resp.text
    except Exception:
        return 0, "", 0, ""


def _parse_openapi_json(body: str, spec_url: str, classifier: URLClassifier, store: ResultStore, seed_pages: List[str]) -> int:
    """Extract declared endpoints and server URLs from an OpenAPI / Swagger JSON document."""
    try:
        data = json.loads(body)
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0
    if "paths" not in data or not isinstance(data["paths"], dict):
        return 0

    added = 0
    base_urls: List[str] = [classifier.origin]

    # OpenAPI 3.x servers
    servers = data.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                s_url = urljoin(classifier.origin, srv["url"].strip())
                if s_url not in base_urls:
                    base_urls.append(s_url)
                sc = classifier.classify(s_url)
                if sc:
                    store.add(sc, classifier)

    # Swagger 2.0 basePath
    base_path = data.get("basePath")
    if isinstance(base_path, str) and base_path.strip():
        bp_url = urljoin(classifier.origin, base_path.strip().rstrip("/") + "/")
        if bp_url not in base_urls:
            base_urls.append(bp_url)

    for raw_path in data["paths"].keys():
        if not isinstance(raw_path, str) or not raw_path.startswith("/"):
            continue
        # Replace OpenAPI path templates like {id} with "1" only as crawlable route hint? Keep raw clean path without braces for store
        clean_path = re.sub(r"\{[^}]+\}", "1", raw_path)
        for base_u in base_urls:
            candidate = base_u.rstrip("/") + clean_path
            c = classifier.classify(candidate, base_url=spec_url)
            if c:
                if store.add(c, classifier):
                    added += 1
                store.record_meta(c.normalized_url, source="openapi", categories=c.categories)
                if c.is_crawlable_page:
                    seed_pages.append(c.normalized_url)
    return added


def _parse_feed_xml(body: str, feed_url: str, classifier: URLClassifier, store: ResultStore, seed_pages: List[str]) -> int:
    """Extract URLs from RSS / Atom XML feeds."""
    added = 0
    found_urls: Set[str] = set()
    try:
        root = ET.fromstring(body.strip())
        for el in root.iter():
            tag = _strip_xml_ns(el.tag).lower()
            if tag in ("link", "guid", "id"):
                if el.text and el.text.strip().startswith(("http://", "https://", "/")):
                    found_urls.add(el.text.strip())
                href = el.attrib.get("href")
                if href:
                    found_urls.add(href.strip())
            if tag in ("enclosure", "content", "thumbnail"):
                u = el.attrib.get("url")
                if u:
                    found_urls.add(u.strip())
    except ET.ParseError:
        for match in _URL_IN_TEXT_RE.findall(body):
            found_urls.add(match)

    for u in found_urls:
        c = classifier.classify(u, base_url=feed_url)
        if c:
            if store.add(c, classifier):
                added += 1
            store.record_meta(c.normalized_url, source="feed", categories=c.categories)
            if c.is_crawlable_page:
                seed_pages.append(c.normalized_url)
    return added


async def _parse_sitemap(
    client: httpx.AsyncClient,
    sitemap_url: str,
    classifier: URLClassifier,
    store: ResultStore,
    seen_sitemaps: Set[str],
    seed_pages: List[str],
    *,
    delay_s: float = 0.0,
    depth: int = 0,
) -> None:
    if depth > 3 or sitemap_url in seen_sitemaps:
        return
    seen_sitemaps.add(sitemap_url)

    status, ctype, size, body = await _fetch_text(client, sitemap_url, delay_s=delay_s)
    if status != 200 or not body:
        return

    cls = classifier.classify(sitemap_url)
    if cls:
        store.add(cls, classifier)
        store.record_meta(
            cls.normalized_url,
            status=status,
            content_type=ctype,
            size=size,
            source="discovery",
            categories=cls.categories,
        )

    try:
        root = ET.fromstring(body.strip())
    except ET.ParseError:
        for match in re.findall(r"<loc>\s*(.*?)\s*</loc>", body, re.IGNORECASE | re.DOTALL):
            c = classifier.classify(match.strip())
            if c:
                store.add(c, classifier)
                if c.is_crawlable_page:
                    seed_pages.append(c.normalized_url)
        return

    root_name = _strip_xml_ns(root.tag).lower()
    if root_name == "sitemapindex":
        for child in root.iter():
            if _strip_xml_ns(child.tag).lower() == "loc" and child.text:
                sub_url = child.text.strip()
                await _parse_sitemap(
                    client, sub_url, classifier, store, seen_sitemaps, seed_pages,
                    delay_s=delay_s, depth=depth + 1,
                )
    else:
        for child in root.iter():
            if _strip_xml_ns(child.tag).lower() == "loc" and child.text:
                loc_url = child.text.strip()
                c = classifier.classify(loc_url)
                if c:
                    store.add(c, classifier)
                    if c.is_crawlable_page:
                        seed_pages.append(c.normalized_url)


async def _run_passive_sources(
    classifier: URLClassifier,
    store: ResultStore,
    dashboard: LiveDashboard,
    seed_pages: List[str],
    *,
    user_agent: str,
    timeout: float = 15.0,
    proxy: str | None = None,
) -> int:
    """Query crt.sh (Certificate Transparency) and Wayback Machine CDX passively."""
    base_domain = classifier.base_domain
    if is_ip_or_localhost(base_domain) or is_onion_host(base_domain):
        return 0

    added = 0
    client_kwargs: dict = {
        "headers": {"User-Agent": user_agent},
        "timeout": httpx.Timeout(max(10.0, timeout)),
        "verify": True,
    }
    if proxy:
        client_kwargs["proxy"] = proxy

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. crt.sh Certificate Transparency subdomains
        ct_url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
        dashboard.update(
            phase="Phase 1: Passive OSINT",
            current_url=ct_url,
            counts=store.counts(),
            status_note="Querying crt.sh Certificate Transparency...",
        )
        try:
            resp = await client.get(ct_url, follow_redirects=True)
            if resp.status_code == 200:
                entries = resp.json()
                seen_hosts: Set[str] = set()
                for row in entries if isinstance(entries, list) else []:
                    name_val = str(row.get("name_value", ""))
                    for line in name_val.splitlines():
                        host = line.strip().lower().lstrip("*.")
                        if not host or host in seen_hosts or not host.endswith(base_domain):
                            continue
                        seen_hosts.add(host)
                        c = classifier.classify(f"{classifier.scheme}://{host}/")
                        if c:
                            if store.add(c, classifier):
                                added += 1
                            store.record_meta(c.normalized_url, source="crt.sh", categories=c.categories)
                            if c.is_crawlable_page:
                                seed_pages.append(c.normalized_url)
        except Exception:
            pass

        # 2. Wayback Machine CDX API archived URLs
        wb_url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{base_domain}/*&output=json&fl=original&collapse=urlkey&limit=500"
        )
        dashboard.update(
            phase="Phase 1: Passive OSINT",
            current_url=wb_url,
            counts=store.counts(),
            status_note="Querying Wayback Machine CDX archive...",
        )
        try:
            resp = await client.get(wb_url, follow_redirects=True)
            if resp.status_code == 200:
                rows = resp.json()
                for row in rows[1:] if isinstance(rows, list) and len(rows) > 1 else []:
                    if not isinstance(row, list) or not row:
                        continue
                    orig = str(row[0]).strip()
                    c = classifier.classify(orig)
                    if c:
                        if store.add(c, classifier):
                            added += 1
                        store.record_meta(c.normalized_url, source="wayback", categories=c.categories)
                        if c.is_crawlable_page:
                            seed_pages.append(c.normalized_url)
        except Exception:
            pass

    return added


async def run_discovery(
    classifier: URLClassifier,
    store: ResultStore,
    dashboard: LiveDashboard,
    *,
    user_agent: str,
    extra_headers: Dict[str, str] | None = None,
    cookies: Dict[str, str] | None = None,
    timeout: float = 12.0,
    delay_ms: int = 0,
    scan_secrets: bool = True,
    passive: bool = False,
    verify_ssl: bool = False,
    proxy: str | None = None,
) -> List[str]:
    """Probe robots.txt, sitemaps, meta files, RSS/Atom feeds, OpenAPI specs, and optional passive OSINT."""
    seed_pages: List[str] = [classifier.target_url]
    seen_sitemaps: Set[str] = set()
    sitemap_candidates: List[str] = [urljoin(classifier.origin, p) for p in COMMON_SITEMAPS]

    total_steps = len(META_FILES) + len(FEED_FILES) + len(OPENAPI_FILES) + len(sitemap_candidates)
    done = 0
    delay_s = max(0.15, delay_ms / 1000.0)
    rate_limited = False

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

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. Standard metadata files
        for rel_path in META_FILES:
            if rate_limited:
                break
            url = urljoin(classifier.origin, rel_path)
            dashboard.update(
                phase="Phase 1: Discovery",
                current_url=url,
                counts=store.counts(),
                completed=done,
                total=total_steps,
                status_note=f"Probing {rel_path} ...",
            )
            status, ctype, size, body = await _fetch_text(client, url, delay_s=delay_s)
            if status == 429:
                rate_limited = True
                dashboard.update(status_note="HTTP 429 detected in Phase 1 — pausing extra probes to protect rate limit.")
                break
            if status == 200 and body:
                c = classifier.classify(url)
                if c:
                    store.add(c, classifier)
                    store.record_meta(
                        c.normalized_url,
                        status=status,
                        content_type=ctype,
                        size=size,
                        source="discovery",
                        categories=c.categories,
                    )

                if scan_secrets:
                    for finding in scan_text_for_secrets(body, url):
                        store.add_secret(finding)

                if rel_path == "/robots.txt":
                    for line in body.splitlines():
                        sm_match = _ROBOTS_SITEMAP_RE.match(line)
                        if sm_match:
                            sm_url = urljoin(classifier.origin, sm_match.group(1).strip())
                            if sm_url not in sitemap_candidates:
                                sitemap_candidates.append(sm_url)
                                total_steps += 1
                            continue
                        path_match = _ROBOTS_PATH_RE.match(line)
                        if path_match:
                            raw_path = path_match.group(1).strip()
                            if not raw_path or raw_path == "*":
                                continue
                            clean_path = raw_path.split("*")[0].split("$")[0].strip()
                            if clean_path:
                                pc = classifier.classify(clean_path, base_url=classifier.origin)
                                if pc:
                                    store.add(pc, classifier)
                                    if pc.is_crawlable_page:
                                        seed_pages.append(pc.normalized_url)
                elif rel_path == "/manifest.json":
                    for m_path in _MANIFEST_PATH_RE.findall(body):
                        mc = classifier.classify(m_path, base_url=url)
                        if mc:
                            store.add(mc, classifier)
                            if mc.is_crawlable_page:
                                seed_pages.append(mc.normalized_url)
                else:
                    for found in _URL_IN_TEXT_RE.findall(body):
                        fc = classifier.classify(found)
                        if fc:
                            store.add(fc, classifier)
                            if fc.is_crawlable_page:
                                seed_pages.append(fc.normalized_url)
            done += 1

        # 2. RSS / Atom feeds
        for rel_path in FEED_FILES:
            if rate_limited:
                break
            url = urljoin(classifier.origin, rel_path)
            dashboard.update(
                phase="Phase 1: Discovery",
                current_url=url,
                counts=store.counts(),
                completed=done,
                total=total_steps,
                status_note=f"Checking feed {rel_path} ...",
            )
            status, ctype, size, body = await _fetch_text(client, url, delay_s=delay_s)
            if status == 429:
                rate_limited = True
                break
            if status == 200 and body and any(k in body[:600].lower() for k in ("<rss", "<feed", "<channel", "<entry")):
                c = classifier.classify(url)
                if c:
                    store.add(c, classifier)
                    store.record_meta(c.normalized_url, status=status, content_type=ctype, size=size, source="feed", categories=c.categories)
                _parse_feed_xml(body, url, classifier, store, seed_pages)
            done += 1

        # 3. OpenAPI / Swagger specs
        for rel_path in OPENAPI_FILES:
            if rate_limited:
                break
            url = urljoin(classifier.origin, rel_path)
            dashboard.update(
                phase="Phase 1: Discovery",
                current_url=url,
                counts=store.counts(),
                completed=done,
                total=total_steps,
                status_note=f"Checking API spec {rel_path} ...",
            )
            status, ctype, size, body = await _fetch_text(client, url, delay_s=delay_s)
            if status == 429:
                rate_limited = True
                break
            if status == 200 and body and ("openapi" in body[:500].lower() or "swagger" in body[:500].lower()):
                c = classifier.classify(url)
                if c:
                    store.add(c, classifier)
                    store.record_meta(c.normalized_url, status=status, content_type=ctype, size=size, source="openapi", categories=c.categories)
                _parse_openapi_json(body, url, classifier, store, seed_pages)
                if scan_secrets:
                    for finding in scan_text_for_secrets(body, url):
                        store.add_secret(finding)
            done += 1

        # 4. Sitemaps
        idx = 0
        while idx < len(sitemap_candidates) and not rate_limited:
            sm_url = sitemap_candidates[idx]
            idx += 1
            dashboard.update(
                phase="Phase 1: Discovery",
                current_url=sm_url,
                counts=store.counts(),
                completed=done,
                total=total_steps,
                status_note="Parsing sitemap tree ...",
            )
            await _parse_sitemap(
                client, sm_url, classifier, store, seen_sitemaps, seed_pages, delay_s=delay_s
            )
            done += 1

    # 5. Optional passive historical/CT discovery (--passive)
    if passive:
        await _run_passive_sources(
            classifier,
            store,
            dashboard,
            seed_pages,
            user_agent=user_agent,
            timeout=timeout,
            proxy=proxy,
        )

    dashboard.update(
        phase="Phase 1: Discovery",
        current_url=classifier.origin,
        counts=store.counts(),
        completed=total_steps,
        total=total_steps,
        status_note="Discovery complete.",
    )

    unique_seeds: List[str] = []
    seen: Set[str] = set()
    for url in seed_pages:
        if url not in seen:
            seen.add(url)
            unique_seeds.append(url)
    return unique_seeds
