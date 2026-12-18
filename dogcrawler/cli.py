"""CLI entry point and orchestrator for DogCrawler v2.0."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Dict, List, Set

from rich.console import Console

from . import __app_name__, __author__, __github__, __version__
from .banner import print_banner
from .classifier import URLClassifier
from .crawler import TreeCrawler
from .discovery import run_discovery
from .fuzzer import load_extensions, run_wordlist_fuzz
from .integrity import verify_integrity, verify_owner_binding
from .report import generate_reports
from .sequence import run_sequence_enum
from .storage import ResultStore
from .tor import (
    detect_tor_port,
    ensure_socksio,
    is_onion_url,
    normalize_httpx_proxy,
    tor_httpx_proxy,
)
from .ui import LiveDashboard, print_summary

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

SPEED_PRESETS = {
    "stealth": {"concurrency": 1, "fuzz_concurrency": 5, "delay": 600, "wait": 1200},
    "slow":    {"concurrency": 2, "fuzz_concurrency": 10, "delay": 250, "wait": 1000},
    "normal":  {"concurrency": 3, "fuzz_concurrency": 25, "delay": 0,   "wait": 900},
    "fast":    {"concurrency": 6, "fuzz_concurrency": 50, "delay": 0,   "wait": 500},
    "turbo":   {"concurrency": 10, "fuzz_concurrency": 90, "delay": 0,  "wait": 250},
}


def _parse_headers(raw_headers: List[str] | None) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for item in raw_headers or []:
        if ":" not in item:
            raise ValueError(f"Invalid header format '{item}'. Use 'Name: Value'.")
        name, val = item.split(":", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            raise ValueError(f"Empty header name in '{item}'.")
        headers[name] = val
    return headers


def _parse_cookies(raw_cookie: str | None) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    if not raw_cookie:
        return cookies
    for part in raw_cookie.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, val = part.split("=", 1)
        cookies[name.strip()] = val.strip()
    return cookies


def _parse_status_codes(raw: str | None) -> Set[int] | None:
    if not raw:
        return None
    codes: Set[int] = set()
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        if not p.isdigit():
            raise ValueError(f"Invalid HTTP status code: '{p}'")
        codes.add(int(p))
    return codes or None


def _load_target_list(list_path: str | Path) -> List[str]:
    """Load target URLs from a file (one per line, ignoring blanks & # comments)."""
    path = Path(list_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Target list file not found: {path}")
    targets: List[str] = []
    seen: Set[str] = set()
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            if raw not in seen:
                seen.add(raw)
                targets.append(raw)
    return targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dogcrawler",
        description=f"{__app_name__} v{__version__} by {__author__} — Tree-based runtime JS web crawler.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    target_grp = parser.add_argument_group("Target & Wordlist")
    target_grp.add_argument("target", nargs="?", help="Target website URL (e.g. https://example.com)")
    target_grp.add_argument("-u", "--url", dest="url", help="Target website URL")
    target_grp.add_argument(
        "-l", "--list", dest="target_list",
        help="Path to file containing multiple target URLs (one per line)",
    )
    target_grp.add_argument(
        "-w", "--wordlist", dest="wordlist",
        help="Wordlist file path for Phase 3 recursive hidden file/folder fuzzing",
    )
    target_grp.add_argument(
        "-e", "--extensions", dest="extensions",
        help="Comma-separated extensions OR path to extensions wordlist file (default: 24 built-in; 'none' to disable)",
    )
    target_grp.add_argument(
        "--fuzz-depth", type=int, default=2,
        help="Maximum recursion depth when wordlist finds new folders",
    )
    target_grp.add_argument(
        "--mc", dest="match_codes",
        help="Comma-separated HTTP status codes to match in fuzzing (e.g. 200,301,403)",
    )
    target_grp.add_argument(
        "--fc", dest="filter_codes",
        help="Comma-separated HTTP status codes to filter/ignore in fuzzing (e.g. 404,429)",
    )

    auth_grp = parser.add_argument_group("Authentication & Scope")
    auth_grp.add_argument(
        "-H", "--header", action="append", dest="headers",
        help="Custom HTTP header (repeatable), e.g. -H 'Authorization: Bearer TOKEN'",
    )
    auth_grp.add_argument(
        "--cookie", dest="cookie",
        help="Cookies string, e.g. --cookie 'session=abc; role=user'",
    )
    auth_grp.add_argument(
        "--follow-subdomains", action="store_true",
        help="Also crawl discovered subdomains of the main domain",
    )
    auth_grp.add_argument(
        "--exclude", dest="exclude",
        help="Regex of URLs to skip crawling (e.g. 'logout|signout|delete')",
    )
    auth_grp.add_argument(
        "--dedup-params", action="store_true",
        help="Deduplicate parameter.txt by path + parameter names (keeps unique patterns)",
    )

    seq_grp = parser.add_argument_group("Sequence Enumeration")
    seq_grp.add_argument(
        "--no-sequence", action="store_true",
        help="Disable automatic numeric/alphabetic sequence enumeration (e.g. id=1,2,3...)",
    )
    seq_grp.add_argument(
        "--seq-gap", type=int, default=5,
        help="Consecutive 404/misses allowed past the last known value before stopping",
    )
    seq_grp.add_argument(
        "--seq-max", type=int, default=100,
        help="Maximum generated probes per detected sequence pattern",
    )

    engine_grp = parser.add_argument_group("Speed, Engine & Features")
    engine_grp.add_argument(
        "--speed", choices=tuple(SPEED_PRESETS.keys()), default="normal",
        help="Crawling speed preset (overrides defaults; explicit -c/--delay/--wait take priority)",
    )
    engine_grp.add_argument("-c", "--concurrency", type=int, default=None, help="Concurrent Chromium tabs")
    engine_grp.add_argument("--fuzz-concurrency", type=int, default=None, help="Concurrent fuzz workers")
    engine_grp.add_argument("-d", "--depth", type=int, default=5, help="Max tree depth (-1 unlimited)")
    engine_grp.add_argument("-m", "--max-pages", type=int, default=200, help="Max pages to render (0 unlimited)")
    engine_grp.add_argument("--timeout", type=int, default=None, help="Per-page timeout in seconds (18 normal, 45 with --tor)")
    engine_grp.add_argument("--wait", type=int, default=None, help="Post-load wait for JS (ms)")
    engine_grp.add_argument("--delay", type=int, default=None, help="Base delay between requests (ms)")
    engine_grp.add_argument("--tor", action="store_true", help="Route all crawling (incl. .onion & DNS) through Tor SOCKS5")
    engine_grp.add_argument("--tor-port", type=int, default=None, help="Custom Tor SOCKS5 port (auto-detects 9050 or 9150)")
    engine_grp.add_argument("--proxy", help="HTTP/SOCKS proxy URL (e.g. http://127.0.0.1:8080)")
    engine_grp.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="Custom User-Agent header")
    engine_grp.add_argument("--no-headless", action="store_true", help="Show Chromium window")
    engine_grp.add_argument("--no-scroll", action="store_true", help="Disable SPA auto-scroll")
    engine_grp.add_argument("--no-click", action="store_true", help="Disable safe tab/accordion/details click discovery")
    engine_grp.add_argument("--no-second-pass", action="store_true", help="Skip 2nd-pass Chromium crawl on Phase 2.5/3 HTML hits")
    engine_grp.add_argument("--passive", action="store_true", help="Also query crt.sh (CT) & Wayback Machine CDX passively")
    engine_grp.add_argument("--no-sourcemaps", action="store_true", help="Disable .js.map source-map parsing")
    engine_grp.add_argument("--no-secrets", action="store_true", help="Disable JS/JSON secret scanning")
    engine_grp.add_argument("--no-report", action="store_true", help="Skip generating tree.html & report.json")
    engine_grp.add_argument("--resume", action="store_true", help="Resume an interrupted scan from checkpoint")
    engine_grp.add_argument("-v", "--version", action="version", version=f"{__app_name__} v{__version__} ({__author__})")
    return parser


async def _scan_single_target(
    raw_target: str,
    args: argparse.Namespace,
    console: Console,
    *,
    extra_headers: Dict[str, str],
    cookies: Dict[str, str],
    match_codes: Set[int] | None,
    filter_codes: Set[int] | None,
    extensions: List[str] | None,
    batch_index: int | None = None,
    batch_total: int | None = None,
) -> int:
    # Resolve Tor / proxy settings (auto-enable Tor when targeting .onion without --proxy)
    proxy: str | None = args.proxy
    use_tor = bool(args.tor or (is_onion_url(raw_target) and not proxy))
    tor_port: int | None = None
    if use_tor:
        tor_port = detect_tor_port(args.tor_port)
        if tor_port is None:
            tried = str(args.tor_port) if args.tor_port else "9050, 9150"
            console.print(
                f"[bold red]Error:[/] Tor SOCKS5 proxy is not listening on 127.0.0.1 ({tried}).\n"
                "Start Tor first with: [bold cyan]sudo systemctl start tor[/] (or run [bold cyan]tor[/]), "
                "or pass [bold cyan]--tor-port <PORT>[/]."
            )
            return 1
        proxy = tor_httpx_proxy(tor_port)

    if proxy:
        proxy = normalize_httpx_proxy(proxy)
        if proxy and proxy.lower().startswith("socks") and not ensure_socksio():
            console.print(
                "[bold red]Error:[/] SOCKS5 support requires 'socksio'. Install with: [bold cyan]pip install socksio[/]"
            )
            return 1

    preset = SPEED_PRESETS[args.speed]
    concurrency = args.concurrency if args.concurrency is not None else preset["concurrency"]
    fuzz_concurrency = (
        args.fuzz_concurrency if args.fuzz_concurrency is not None else preset["fuzz_concurrency"]
    )
    timeout_s = args.timeout if args.timeout is not None else (45 if use_tor else 18)
    default_wait = max(preset["wait"], 1500) if use_tor else preset["wait"]
    wait_ms = args.wait if args.wait is not None else default_wait
    delay_ms = args.delay if args.delay is not None else preset["delay"]

    classifier = URLClassifier(
        raw_target,
        follow_subdomains=args.follow_subdomains,
        exclude_pattern=args.exclude,
        preserve_hash_routes=True,
    )

    if batch_index is not None and batch_total is not None:
        console.print(
            f"\n[bold magenta]━━━ [{batch_index}/{batch_total}] Target: {classifier.target_url} ━━━[/]"
        )

    console.print(
        f"[dim]Speed profile:[/] [bold cyan]{args.speed}[/] "
        f"[dim](tabs={concurrency}, fuzz_workers={fuzz_concurrency}, delay={delay_ms}ms, wait={wait_ms}ms, timeout={timeout_s}s)[/]"
    )
    if use_tor and tor_port is not None:
        console.print(
            f"[dim]Tor routing:[/] [bold green]ON[/] [dim](socks5h://127.0.0.1:{tor_port} • DNS-leak protection ON)[/]"
        )

    scan_secrets = not args.no_secrets

    with ResultStore(
        classifier.target_url,
        dedup_params=args.dedup_params,
        resume=args.resume,
    ) as store:
        checkpoint = store.load_checkpoint() if args.resume else None
        dashboard = LiveDashboard(console, classifier.target_url)
        dashboard.start()
        interrupted = False
        crawler: TreeCrawler | None = None

        try:
            # Phase 1: robots.txt, sitemap.xml, metadata discovery (skip if resuming mid-crawl)
            if checkpoint:
                seed_urls = []
                dashboard.update(
                    phase="Resume",
                    current_url=classifier.target_url,
                    counts=store.counts(),
                    status_note="Checkpoint loaded — resuming tree crawl...",
                )
            else:
                seed_urls = await run_discovery(
                    classifier,
                    store,
                    dashboard,
                    user_agent=args.user_agent,
                    extra_headers=extra_headers,
                    cookies=cookies,
                    timeout=max(5.0, float(timeout_s)),
                    delay_ms=delay_ms,
                    scan_secrets=scan_secrets,
                    passive=args.passive,
                    proxy=proxy,
                )

            # Phase 2: Headless Chromium CDP runtime tree crawl
            crawler = TreeCrawler(
                classifier,
                store,
                dashboard,
                concurrency=concurrency,
                max_pages=args.max_pages,
                max_depth=args.depth,
                page_timeout_ms=timeout_s * 1000,
                wait_after_load_ms=wait_ms,
                delay_ms=delay_ms,
                scroll_enabled=not args.no_scroll,
                click_enabled=not args.no_click,
                parse_sourcemaps=not args.no_sourcemaps,
                scan_secrets=scan_secrets,
                extra_headers=extra_headers,
                cookies=cookies,
                user_agent=args.user_agent,
                proxy=proxy,
                headless=not args.no_headless,
            )
            if checkpoint:
                crawler.restore_checkpoint(checkpoint)
            await crawler.run(seed_urls)

            # Collect newly discovered crawlable HTML pages from Phase 2.5 & Phase 3
            second_pass_seeds: List[str] = []

            # Phase 2.5: Smart numeric/alphabetic sequence enumeration (e.g. id=1,2,3...)
            if not args.no_sequence:
                await run_sequence_enum(
                    classifier,
                    store,
                    dashboard,
                    gap_limit=max(1, args.seq_gap),
                    max_per_pattern=max(1, args.seq_max),
                    delay_ms=delay_ms,
                    timeout=min(30.0 if use_tor else 12.0, max(4.0, float(timeout_s))),
                    scan_secrets=scan_secrets,
                    extra_headers=extra_headers,
                    cookies=cookies,
                    user_agent=args.user_agent,
                    proxy=proxy,
                    new_pages=second_pass_seeds,
                )

            # Phase 3: Optional recursive wordlist fuzzing against discovered folders
            if args.wordlist:
                await run_wordlist_fuzz(
                    classifier,
                    store,
                    dashboard,
                    args.wordlist,
                    extensions=extensions,
                    match_codes=match_codes,
                    filter_codes=filter_codes,
                    max_fuzz_depth=args.fuzz_depth,
                    concurrency=fuzz_concurrency,
                    timeout=min(25.0 if use_tor else 10.0, max(4.0, float(timeout_s) / 2)),
                    delay_ms=delay_ms,
                    scan_secrets=scan_secrets,
                    extra_headers=extra_headers,
                    cookies=cookies,
                    user_agent=args.user_agent,
                    proxy=proxy,
                    new_pages=second_pass_seeds,
                )

            # Phase 3.5: 2nd-pass Chromium tree crawl on newly uncovered HTML pages from Phase 2.5/3
            if not args.no_second_pass and second_pass_seeds:
                already_visited = crawler.visited
                unique_new = []
                seen_new: Set[str] = set()
                for u in second_pass_seeds:
                    if u not in already_visited and u not in seen_new:
                        seen_new.add(u)
                        unique_new.append(u)
                if unique_new:
                    await crawler.run(unique_new, phase_label="Phase 3.5: 2nd-Pass Crawl")

            store.clear_checkpoint()
        except (KeyboardInterrupt, asyncio.CancelledError):
            interrupted = True
            if crawler is not None:
                crawler.save_checkpoint()
            dashboard.update(status_note="Interrupted — checkpoint saved! Run with --resume to continue.")
        finally:
            dashboard.stop()

        report_paths = None
        if not args.no_report:
            report_paths = generate_reports(store, classifier.target_url, dashboard.elapsed_str())

        if interrupted:
            console.print(
                "[bold yellow]Scan interrupted early. Partial results & checkpoint saved! Use `--resume` to continue.[/]"
            )

        print_summary(
            console,
            store.output_dir,
            store.counts(),
            dashboard.elapsed_str(),
            store.file_paths(),
            report_paths=report_paths,
        )

    return 130 if interrupted else 0


async def _run_pipeline(args: argparse.Namespace, console: Console) -> int:
    targets: List[str] = []
    try:
        if args.target_list:
            targets.extend(_load_target_list(args.target_list))
        single = args.url or args.target
        if single:
            # Also support accidentally passing a file path directly to -u/positional
            p = Path(single).expanduser()
            if p.is_file() and not single.startswith(("http://", "https://")):
                targets.extend(_load_target_list(p))
            elif single not in targets:
                targets.append(single)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        return 1

    # Deduplicate while preserving order
    unique_targets: List[str] = []
    seen_targets: Set[str] = set()
    for t in targets:
        if t not in seen_targets:
            seen_targets.add(t)
            unique_targets.append(t)

    if not unique_targets:
        console.print("[bold red]Error:[/] Please provide a target URL (`-u https://example.com`) or URL list (`-l targets.txt`).")
        return 1

    if args.wordlist and not Path(args.wordlist).expanduser().is_file():
        console.print(f"[bold red]Error:[/] Wordlist file not found: {args.wordlist}")
        return 1

    try:
        extra_headers = _parse_headers(args.headers)
        cookies = _parse_cookies(args.cookie)
        match_codes = _parse_status_codes(args.match_codes)
        filter_codes = _parse_status_codes(args.filter_codes)
        extensions: List[str] | None = load_extensions(args.extensions)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        return 1

    print_banner(console)

    is_batch = len(unique_targets) > 1
    if is_batch:
        console.print(f"[dim]Loaded[/] [bold green]{len(unique_targets)}[/] [dim]targets from list.[/]")

    exit_code = 0
    for idx, raw_target in enumerate(unique_targets, start=1):
        try:
            rc = await _scan_single_target(
                raw_target,
                args,
                console,
                extra_headers=extra_headers,
                cookies=cookies,
                match_codes=match_codes,
                filter_codes=filter_codes,
                extensions=extensions,
                batch_index=idx if is_batch else None,
                batch_total=len(unique_targets) if is_batch else None,
            )
            if rc == 130:
                return 130
            if rc != 0:
                exit_code = rc
        except (KeyboardInterrupt, asyncio.CancelledError):
            return 130
        except Exception as exc:
            console.print(f"[bold red]Target failed ({raw_target}):[/] {exc}")
            exit_code = 1

    if is_batch:
        console.print(f"\n[bold green]Batch complete![/] Processed {len(unique_targets)} target(s).")
    return exit_code


def main(argv: list[str] | None = None) -> int:
    verify_owner_binding(__app_name__, __author__, __github__)
    verify_integrity()
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()
    try:
        return asyncio.run(_run_pipeline(args, console))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
