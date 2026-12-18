"""Real-time deduplicated storage, forms/websockets logs, metadata, secrets, and checkpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Set, TextIO
from urllib.parse import urlparse

from . import __app_name__, __author__, __github__
from .classifier import Classification, URLClassifier, parameter_signature, sanitize_folder_name
from .integrity import verify_integrity, verify_owner_binding
from .secrets import SecretFinding

verify_owner_binding(__app_name__, __author__, __github__)

OUTPUT_FILES = (
    "internal",
    "external",
    "other",
    "parameter",
    "subdomain",
)

STATE_FILENAME = ".dogcrawler_state.json"
SECRETS_FILENAME = "secrets.txt"
FORMS_FILENAME = "forms.txt"
WEBSOCKETS_FILENAME = "websockets.txt"
META_FILENAME = "urls_meta.jsonl"


class ResultStore:
    """Async/thread-safe real-time writer for URL lists, forms, websockets, secrets, metadata, and checkpoints."""

    def __init__(
        self,
        target_url: str,
        base_dir: Path | None = None,
        *,
        dedup_params: bool = False,
        resume: bool = False,
    ) -> None:
        verify_integrity()
        self.folder_name = sanitize_folder_name(target_url)
        self.output_dir = (base_dir or Path.cwd()) / self.folder_name
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.dedup_params = dedup_params
        self.resume = resume

        self._seen: Dict[str, Set[str]] = {name: set() for name in OUTPUT_FILES}
        self._param_sigs: Set[str] = set()
        self._seen_secrets: Set[str] = set()
        self._seen_forms: Set[str] = set()
        self._seen_ws: Set[str] = set()
        self.secrets: List[SecretFinding] = []
        self.forms: List[Dict[str, Any]] = []
        self.websockets: List[str] = []
        self.meta_map: Dict[str, Dict[str, Any]] = {}
        self.directories: Set[str] = {"/"}
        self.all_known_urls: Set[str] = set()

        self._state_path = self.output_dir / STATE_FILENAME
        self._secrets_path = self.output_dir / SECRETS_FILENAME
        self._forms_path = self.output_dir / FORMS_FILENAME
        self._ws_path = self.output_dir / WEBSOCKETS_FILENAME
        self._meta_path = self.output_dir / META_FILENAME

        mode = "a" if resume and self._state_path.exists() else "w"
        if mode == "a":
            self._load_existing_files()

        self._handles: Dict[str, TextIO] = {}
        for name in OUTPUT_FILES:
            file_path = self.output_dir / f"{name}.txt"
            self._handles[name] = open(file_path, mode, encoding="utf-8", buffering=1)

        self._secrets_fh: TextIO = open(self._secrets_path, mode, encoding="utf-8", buffering=1)
        self._forms_fh: TextIO = open(self._forms_path, mode, encoding="utf-8", buffering=1)
        self._ws_fh: TextIO = open(self._ws_path, mode, encoding="utf-8", buffering=1)
        self._meta_fh: TextIO = open(self._meta_path, mode, encoding="utf-8", buffering=1)

    def _load_existing_files(self) -> None:
        for name in OUTPUT_FILES:
            fp = self.output_dir / f"{name}.txt"
            if fp.exists():
                for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                    url = line.strip()
                    if url:
                        self._seen[name].add(url)
                        self.all_known_urls.add(url)
                        if name == "parameter":
                            self._param_sigs.add(parameter_signature(url))

        if self._secrets_path.exists():
            for line in self._secrets_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line:
                    self._seen_secrets.add(line)

        if self._forms_path.exists():
            for line in self._forms_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line:
                    self._seen_forms.add(line)

        if self._ws_path.exists():
            for line in self._ws_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and line not in self._seen_ws:
                    self._seen_ws.add(line)
                    self.websockets.append(line)

        if self._meta_path.exists():
            for line in self._meta_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    u = entry.get("url")
                    if u:
                        self.meta_map[u] = entry
                except Exception:
                    continue

    def add(self, classification: Classification, classifier: URLClassifier) -> bool:
        """Record a classified URL across all matching output files."""
        url = classification.normalized_url
        added_any = False

        for category in classification.categories:
            if category not in self._seen:
                continue
            bucket = self._seen[category]
            if category == "parameter" and self.dedup_params:
                sig = parameter_signature(url)
                if sig in self._param_sigs:
                    continue
                self._param_sigs.add(sig)
            if url not in bucket:
                bucket.add(url)
                fh = self._handles[category]
                fh.write(f"{url}\n")
                fh.flush()
                added_any = True

        if url not in self.all_known_urls:
            self.all_known_urls.add(url)

        if classification.directory_path:
            parsed = urlparse(url)
            for parent in classifier.extract_all_parent_dirs(parsed.path or "/"):
                self.directories.add(parent)

        if url not in self.meta_map:
            self.meta_map[url] = {
                "url": url,
                "categories": list(classification.categories),
                "status": None,
                "content_type": "",
                "size": None,
                "source": "",
                "method": "",
                "post_keys": [],
            }
        else:
            existing_cats = set(self.meta_map[url].get("categories", []))
            existing_cats.update(classification.categories)
            self.meta_map[url]["categories"] = sorted(existing_cats)

        return added_any

    def record_meta(
        self,
        url: str,
        *,
        status: int | None = None,
        content_type: str = "",
        size: int | None = None,
        source: str = "",
        method: str = "",
        post_keys: List[str] | None = None,
        categories: tuple[str, ...] | list[str] | None = None,
    ) -> None:
        """Record or enrich HTTP metadata for a URL and stream it to urls_meta.jsonl."""
        entry = self.meta_map.get(url)
        changed = False
        if entry is None:
            entry = {
                "url": url,
                "categories": list(categories or []),
                "status": status,
                "content_type": content_type,
                "size": size,
                "source": source,
                "method": method.upper() if method else "",
                "post_keys": sorted(set(post_keys or [])),
            }
            self.meta_map[url] = entry
            changed = True
        else:
            if status is not None and entry.get("status") != status:
                entry["status"] = status
                changed = True
            if content_type and not entry.get("content_type"):
                entry["content_type"] = content_type
                changed = True
            if size is not None and entry.get("size") is None:
                entry["size"] = size
                changed = True
            if source and not entry.get("source"):
                entry["source"] = source
                changed = True
            if method:
                m_up = method.upper()
                if not entry.get("method"):
                    entry["method"] = m_up
                    changed = True
            if post_keys:
                merged_keys = set(entry.get("post_keys", []))
                before = len(merged_keys)
                merged_keys.update(post_keys)
                if len(merged_keys) != before:
                    entry["post_keys"] = sorted(merged_keys)
                    changed = True
            if categories:
                merged = set(entry.get("categories", []))
                before = len(merged)
                merged.update(categories)
                if len(merged) != before:
                    entry["categories"] = sorted(merged)
                    changed = True

        if changed:
            self._meta_fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._meta_fh.flush()

    def add_secret(self, finding: SecretFinding) -> bool:
        """Save a deduplicated secret finding to secrets.txt."""
        line = finding.format_line()
        if line in self._seen_secrets:
            return False
        self._seen_secrets.add(line)
        self.secrets.append(finding)
        self._secrets_fh.write(f"{line}\n")
        self._secrets_fh.flush()
        return True

    def add_form(self, action_url: str, method: str, inputs: List[str], page_url: str = "") -> bool:
        """Save a deduplicated HTML form signature (method + action + input field names)."""
        m_up = (method or "GET").strip().upper()
        clean_inputs = sorted({i.strip() for i in inputs if i and i.strip()})
        inputs_str = ", ".join(clean_inputs) if clean_inputs else "(no named inputs)"
        sig = f"[{m_up}] {action_url}  inputs: {inputs_str}"
        if sig in self._seen_forms:
            return False
        self._seen_forms.add(sig)
        self.forms.append({"method": m_up, "action": action_url, "inputs": clean_inputs, "page": page_url})
        line = f"{sig}  (page: {page_url})" if page_url else sig
        self._forms_fh.write(f"{line}\n")
        self._forms_fh.flush()
        return True

    def add_websocket(self, ws_url: str) -> bool:
        """Save a deduplicated WebSocket endpoint (ws:// or wss://) to websockets.txt."""
        cleaned = (ws_url or "").strip()
        if not cleaned.lower().startswith(("ws://", "wss://")):
            return False
        if cleaned in self._seen_ws:
            return False
        self._seen_ws.add(cleaned)
        self.websockets.append(cleaned)
        self._ws_fh.write(f"{cleaned}\n")
        self._ws_fh.flush()
        return True

    def save_checkpoint(self, data: Dict[str, Any]) -> None:
        payload = dict(data)
        payload["directories"] = sorted(self.directories)
        tmp = self._state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self._state_path)

    def load_checkpoint(self) -> Dict[str, Any] | None:
        if not self.resume or not self._state_path.exists():
            return None
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            for d in data.get("directories", []):
                self.directories.add(d)
            return data
        except Exception:
            return None

    def clear_checkpoint(self) -> None:
        try:
            if self._state_path.exists():
                self._state_path.unlink()
        except Exception:
            pass

    def counts(self) -> Dict[str, int]:
        """Return live counts per category plus folders, secrets, forms, and websockets."""
        data = {name: len(self._seen[name]) for name in OUTPUT_FILES}
        data["folders"] = len(self.directories)
        data["secrets"] = len(self._seen_secrets)
        data["forms"] = len(self._seen_forms)
        data["websockets"] = len(self._seen_ws)
        return data

    def file_paths(self) -> Dict[str, Path]:
        paths = {name: self.output_dir / f"{name}.txt" for name in OUTPUT_FILES}
        paths["secrets"] = self._secrets_path
        paths["forms"] = self._forms_path
        paths["websockets"] = self._ws_path
        paths["meta"] = self._meta_path
        paths["tree_html"] = self.output_dir / "tree.html"
        paths["report_json"] = self.output_dir / "report.json"
        return paths

    def close(self) -> None:
        for fh in list(self._handles.values()) + [
            self._secrets_fh,
            self._forms_fh,
            self._ws_fh,
            self._meta_fh,
        ]:
            try:
                fh.flush()
                fh.close()
            except Exception:
                pass
        self._handles.clear()

    def __enter__(self) -> "ResultStore":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
