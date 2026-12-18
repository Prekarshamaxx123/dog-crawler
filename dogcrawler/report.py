"""Interactive visual tree HTML report (tree.html) and JSON export (report.json)."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from . import __app_name__, __author__, __version__
from .storage import ResultStore


def _build_tree_structure(urls_meta: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group internal/subdomain URLs into a nested folder tree dict."""
    root: Dict[str, Any] = {"name": "/", "children": {}, "items": []}
    for entry in urls_meta:
        url = entry.get("url", "")
        cats = entry.get("categories", [])
        if "internal" not in cats and "subdomain" not in cats and "other" not in cats:
            continue
        parsed = urlparse(url)
        host = parsed.netloc or "root"
        parts = [p for p in (parsed.path or "/").split("/") if p]

        node = root["children"].setdefault(host, {"name": host, "children": {}, "items": []})
        if not parts:
            node["items"].append(entry)
            continue
        for seg in parts[:-1]:
            node = node["children"].setdefault(seg, {"name": seg, "children": {}, "items": []})
        node["items"].append(entry)
    return root


def _status_badge(status: int | None) -> str:
    if status is None:
        return '<span class="badge s-none">—</span>'
    if 200 <= status < 300:
        cls = "s-2xx"
    elif 300 <= status < 400:
        cls = "s-3xx"
    elif 400 <= status < 500:
        cls = "s-4xx"
    else:
        cls = "s-5xx"
    return f'<span class="badge {cls}">{status}</span>'


def _human_size(size: int | None) -> str:
    if size is None or size < 0:
        return ""
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def _render_tree_html(node: Dict[str, Any], depth: int = 0) -> str:
    chunks: List[str] = []
    for name in sorted(node["children"].keys()):
        child = node["children"][name]
        open_attr = " open" if depth < 2 else ""
        count = _count_items(child)
        chunks.append(
            f'<details class="tree-node"{open_attr}>'
            f'<summary><span class="folder">📁 {html.escape(name)}</span>'
            f'<span class="cnt">{count}</span></summary>'
            f'<div class="children">{_render_tree_html(child, depth + 1)}</div>'
            f'</details>'
        )

    for entry in sorted(node["items"], key=lambda e: e.get("url", "")):
        url = entry.get("url", "")
        cats = entry.get("categories", [])
        cat_str = " ".join(cats)
        cat_badges = "".join(
            f'<span class="cat c-{html.escape(c)}">{html.escape(c)}</span>' for c in cats
        )
        size_str = _human_size(entry.get("size"))
        ctype = entry.get("content_type", "").split(";")[0]
        http_method = entry.get("method", "")
        method_badge = (
            f'<span class="cat c-internal">{html.escape(http_method)}</span>'
            if http_method and http_method != "GET"
            else ""
        )
        post_keys = entry.get("post_keys") or []
        pk_text = f" body:[{','.join(post_keys)}]" if post_keys else ""
        chunks.append(
            f'<div class="leaf" data-cats="{html.escape(cat_str)}" data-url="{html.escape(url.lower())}">'
            f'{_status_badge(entry.get("status"))}'
            f'{method_badge}'
            f'<a href="{html.escape(url)}" target="_blank" rel="noopener noreferrer">{html.escape(url)}</a>'
            f'{cat_badges}'
            f'<span class="meta">{html.escape(ctype)} {html.escape(size_str)}{html.escape(pk_text)}</span>'
            f'</div>'
        )
    return "\n".join(chunks)


def _count_items(node: Dict[str, Any]) -> int:
    total = len(node["items"])
    for child in node["children"].values():
        total += _count_items(child)
    return total


def generate_reports(
    store: ResultStore,
    target_url: str,
    elapsed: str,
) -> tuple[Path, Path]:
    """Generate both report.json and interactive tree.html inside the output directory."""
    counts = store.counts()
    all_entries = sorted(store.meta_map.values(), key=lambda e: e.get("url", ""))
    secret_lines = [s.format_line() for s in store.secrets]
    if not secret_lines:
        sp = store.output_dir / "secrets.txt"
        if sp.exists():
            secret_lines = [ln for ln in sp.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]

    form_lines: List[str] = []
    fp = store.output_dir / "forms.txt"
    if fp.exists():
        form_lines = [ln for ln in fp.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]

    ws_lines = list(store.websockets)
    if not ws_lines:
        wp = store.output_dir / "websockets.txt"
        if wp.exists():
            ws_lines = [ln for ln in wp.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]

    # 1. JSON Report
    report_json_path = store.output_dir / "report.json"
    json_payload = {
        "tool": __app_name__,
        "version": __version__,
        "author": __author__,
        "target": target_url,
        "elapsed": elapsed,
        "counts": counts,
        "directories": sorted(store.directories),
        "forms": form_lines,
        "websockets": ws_lines,
        "secrets": secret_lines,
        "urls": all_entries,
    }
    report_json_path.write_text(json.dumps(json_payload, indent=2, ensure_ascii=False), encoding="utf-8")

    # 2. Interactive Tree HTML Report
    tree_root = _build_tree_structure(all_entries)
    tree_html = _render_tree_html(tree_root)
    external_items = [e for e in all_entries if "external" in e.get("categories", [])]
    external_html = "\n".join(
        f'<div class="leaf" data-cats="external" data-url="{html.escape(e["url"].lower())}">'
        f'{_status_badge(e.get("status"))}'
        f'<a href="{html.escape(e["url"])}" target="_blank" rel="noopener noreferrer">{html.escape(e["url"])}</a>'
        f'<span class="cat c-external">external</span></div>'
        for e in external_items
    ) or '<p class="empty">No external URLs captured.</p>'

    forms_html = "\n".join(
        f'<div class="leaf">{html.escape(line)}</div>' for line in form_lines
    ) or '<p class="empty">No HTML forms detected.</p>'

    ws_html = "\n".join(
        f'<div class="leaf">{html.escape(line)}</div>' for line in ws_lines
    ) or '<p class="empty">No WebSocket endpoints detected.</p>'

    secrets_html = "\n".join(
        f'<div class="secret-line">{html.escape(line)}</div>' for line in secret_lines
    ) or '<p class="empty">No secrets or sensitive tokens detected.</p>'

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{__app_name__} v{__version__} — {html.escape(target_url)}</title>
<style>
  :root {{
    --bg: #0b1120; --card: #111827; --border: #1f2937;
    --text: #e5e7eb; --muted: #9ca3af; --accent: #38bdf8;
    --green: #34d399; --yellow: #fbbf24; --red: #f87171; --purple: #c084fc;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--bg); color: var(--text); padding: 24px; }}
  header {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 22px; margin-bottom: 18px; }}
  h1 {{ margin: 0 0 6px; font-size: 20px; color: var(--accent); }}
  .sub {{ color: var(--muted); font-size: 13px; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }}
  .stat {{ background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 8px 14px; min-width: 110px; }}
  .stat .lbl {{ display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; }}
  .stat .val {{ font-size: 18px; font-weight: bold; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 16px; }}
  input[type=search] {{ flex: 1; min-width: 240px; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--text); font-family: inherit; }}
  button.pill {{ padding: 7px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--card); color: var(--text); cursor: pointer; font-family: inherit; font-size: 12px; }}
  button.pill.active {{ border-color: var(--accent); color: var(--accent); background: #0c2638; }}
  section {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 20px; margin-bottom: 16px; }}
  section h2 {{ margin: 0 0 12px; font-size: 15px; color: var(--accent); }}
  details.tree-node {{ margin: 4px 0 4px 12px; }}
  details.tree-node > summary {{ cursor: pointer; list-style: none; padding: 4px 6px; border-radius: 6px; user-select: none; }}
  details.tree-node > summary:hover {{ background: #1e293b; }}
  .folder {{ font-weight: 600; color: #93c5fd; }}
  .cnt {{ margin-left: 8px; font-size: 11px; color: var(--muted); background: #0f172a; padding: 1px 6px; border-radius: 999px; }}
  .children {{ border-left: 1px dashed #334155; margin-left: 10px; padding-left: 6px; }}
  .leaf {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; padding: 4px 8px; margin-left: 14px; border-radius: 6px; font-size: 12.5px; }}
  .leaf:hover {{ background: #1e293b; }}
  .leaf a {{ color: var(--text); text-decoration: none; word-break: break-all; }}
  .leaf a:hover {{ color: var(--accent); text-decoration: underline; }}
  .badge {{ font-size: 11px; padding: 1px 6px; border-radius: 4px; font-weight: bold; min-width: 34px; text-align: center; }}
  .s-2xx {{ background: #064e3b; color: var(--green); }}
  .s-3xx {{ background: #451a03; color: var(--yellow); }}
  .s-4xx {{ background: #450a0a; color: var(--red); }}
  .s-5xx {{ background: #3b0764; color: var(--purple); }}
  .s-none {{ background: #1f2937; color: var(--muted); }}
  .cat {{ font-size: 10px; padding: 1px 6px; border-radius: 999px; text-transform: uppercase; }}
  .c-internal {{ background: #0c4a6e; color: #7dd3fc; }}
  .c-external {{ background: #4a044e; color: #f0abfc; }}
  .c-other {{ background: #422006; color: #fcd34d; }}
  .c-parameter {{ background: #450a0a; color: #fca5a5; }}
  .c-subdomain {{ background: #064e3b; color: #6ee7b7; }}
  .meta {{ color: var(--muted); font-size: 11px; margin-left: auto; }}
  .secret-line {{ background: #1c1017; border: 1px solid #7f1d1d; color: #fca5a5; padding: 6px 10px; border-radius: 6px; margin-bottom: 6px; font-size: 12px; word-break: break-all; }}
  .empty {{ color: var(--muted); font-size: 12px; }}
  .hidden {{ display: none !important; }}
</style>
</head>
<body>
<header>
  <h1>{__app_name__} v{__version__} — Interactive Tree Report</h1>
  <div class="sub">Target: <b>{html.escape(target_url)}</b> &nbsp;•&nbsp; Elapsed: <b>{html.escape(elapsed)}</b> &nbsp;•&nbsp; GitHub: <b>{html.escape(__author__)}</b></div>
  <div class="stats">
    <div class="stat"><span class="lbl">Internal</span><span class="val" style="color:#38bdf8">{counts.get("internal", 0)}</span></div>
    <div class="stat"><span class="lbl">External</span><span class="val" style="color:#c084fc">{counts.get("external", 0)}</span></div>
    <div class="stat"><span class="lbl">Other</span><span class="val" style="color:#fbbf24">{counts.get("other", 0)}</span></div>
    <div class="stat"><span class="lbl">Parameter</span><span class="val" style="color:#f87171">{counts.get("parameter", 0)}</span></div>
    <div class="stat"><span class="lbl">Subdomain</span><span class="val" style="color:#34d399">{counts.get("subdomain", 0)}</span></div>
    <div class="stat"><span class="lbl">Folders</span><span class="val" style="color:#60a5fa">{counts.get("folders", 0)}</span></div>
    <div class="stat"><span class="lbl">Secrets</span><span class="val" style="color:#fb7185">{counts.get("secrets", 0)}</span></div>
  </div>
</header>

<div class="controls">
  <input type="search" id="searchBox" placeholder="Search URLs, paths, parameters..." />
  <button class="pill active" data-filter="all">All</button>
  <button class="pill" data-filter="internal">Internal</button>
  <button class="pill" data-filter="parameter">Parameter</button>
  <button class="pill" data-filter="other">Other</button>
  <button class="pill" data-filter="subdomain">Subdomain</button>
  <button class="pill" data-filter="external">External</button>
  <button class="pill" id="expandAll">Expand All</button>
  <button class="pill" id="collapseAll">Collapse All</button>
</div>

<section>
  <h2>🌳 Website Tree (Internal / Subdomain / Assets)</h2>
  {tree_html or '<p class="empty">No tree items recorded.</p>'}
</section>

<section>
  <h2>🔑 Secrets &amp; Sensitive Hints ({len(secret_lines)})</h2>
  {secrets_html}
</section>

<section>
  <h2>📝 Forms &amp; Input Fields ({len(form_lines)})</h2>
  {forms_html}
</section>

<section>
  <h2>🔌 WebSocket Endpoints ({len(ws_lines)})</h2>
  {ws_html}
</section>

<section>
  <h2>🌐 External URLs ({len(external_items)})</h2>
  {external_html}
</section>

<script>
const searchBox = document.getElementById('searchBox');
const pills = Array.from(document.querySelectorAll('button.pill[data-filter]'));
let activeFilter = 'all';
function applyFilter() {{
  const q = searchBox.value.trim().toLowerCase();
  document.querySelectorAll('.leaf').forEach(el => {{
    const cats = (el.dataset.cats || '').split(/\\s+/);
    const url = el.dataset.url || '';
    const matchCat = activeFilter === 'all' || cats.includes(activeFilter);
    const matchQ = !q || url.includes(q);
    el.classList.toggle('hidden', !(matchCat && matchQ));
  }});
}}
searchBox.addEventListener('input', applyFilter);
pills.forEach(btn => btn.addEventListener('click', () => {{
  pills.forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  activeFilter = btn.dataset.filter;
  applyFilter();
}}));
document.getElementById('expandAll').addEventListener('click', () => {{
  document.querySelectorAll('details.tree-node').forEach(d => d.open = true);
}});
document.getElementById('collapseAll').addEventListener('click', () => {{
  document.querySelectorAll('details.tree-node').forEach(d => d.open = false);
}});
</script>
</body>
</html>
"""
    tree_html_path = store.output_dir / "tree.html"
    tree_html_path.write_text(doc, encoding="utf-8")
    return tree_html_path, report_json_path
