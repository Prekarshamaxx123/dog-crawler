#!/usr/bin/env python3
"""Installer for DogCrawler v1.0.

Installs required Python packages + Chromium and registers the `dogcrawler`
command in the system/user PATH so it can be run from any directory.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
ENTRY_SCRIPT = PROJECT_DIR / "dogcrawler.py"


def _make_wrapper_content() -> tuple[str, str]:
    python_bin = sys.executable
    if os.name == "nt":
        return "dogcrawler.cmd", f'@echo off\r\n"{python_bin}" "{ENTRY_SCRIPT}" %*\r\n'
    return "dogcrawler", (
        "#!/usr/bin/env bash\n"
        f'exec "{python_bin}" "{ENTRY_SCRIPT}" "$@"\n'
    )


def _install_shell_command() -> Path:
    """Create the `dogcrawler` launcher in PATH (bash on Unix, .cmd on Windows)."""
    filename, wrapper_text = _make_wrapper_content()

    if os.name == "nt":
        user_bin = Path.home() / ".local" / "bin"
        user_bin.mkdir(parents=True, exist_ok=True)
        target_path = user_bin / filename
        target_path.write_text(wrapper_text, encoding="utf-8")
        return target_path

    # Prefer /usr/local/bin if writable or root
    system_bin = Path("/usr/local/bin")
    user_bin = Path.home() / ".local" / "bin"

    target_path: Path | None = None

    if system_bin.exists() and os.access(system_bin, os.W_OK):
        target_path = system_bin / filename
        target_path.write_text(wrapper_text, encoding="utf-8")
        target_path.chmod(target_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    elif shutil.which("sudo") and hasattr(os, "geteuid") and os.geteuid() != 0:
        # Try installing globally only if passwordless sudo is available
        can_sudo = subprocess.run(
            ["sudo", "-n", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode == 0
        if can_sudo:
            tmp_wrapper = PROJECT_DIR / ".dogcrawler_launcher.tmp"
            tmp_wrapper.write_text(wrapper_text, encoding="utf-8")
            try:
                res = subprocess.run(
                    ["sudo", "install", "-m", "0755", str(tmp_wrapper), str(system_bin / filename)],
                    check=False,
                )
                if res.returncode == 0:
                    target_path = system_bin / filename
            finally:
                if tmp_wrapper.exists():
                    tmp_wrapper.unlink()

    if target_path is None:
        user_bin.mkdir(parents=True, exist_ok=True)
        target_path = user_bin / filename
        target_path.write_text(wrapper_text, encoding="utf-8")
        target_path.chmod(target_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        _ensure_path_in_shell_rc(user_bin)

    return target_path


def _ensure_path_in_shell_rc(bin_dir: Path) -> None:
    """Ensure ~/.local/bin is added to PATH in .bashrc / .zshrc if not already present."""
    current_path = os.environ.get("PATH", "")
    if str(bin_dir) in current_path.split(os.pathsep):
        return

    export_line = f'\n# Added by DogCrawler installer\nexport PATH="$HOME/.local/bin:$PATH"\n'
    for rc_name in (".bashrc", ".zshrc"):
        rc_path = Path.home() / rc_name
        if rc_path.exists():
            content = rc_path.read_text(encoding="utf-8", errors="ignore")
            if ".local/bin" not in content:
                with open(rc_path, "a", encoding="utf-8") as fh:
                    fh.write(export_line)
                print(f"[+] Added {bin_dir} to PATH in {rc_path}")


def main() -> int:
    print("=" * 56)
    print("  DogCrawler v3.0 Installer  •  by Prekarshamaxx123")
    print("=" * 56)

    if not ENTRY_SCRIPT.is_file():
        print(f"[!] Error: {ENTRY_SCRIPT} not found.")
        return 1

    # 1. Install Python dependencies & check/install Chromium
    sys.path.insert(0, str(PROJECT_DIR))
    from dogcrawler.bootstrap import ensure_environment
    from dogcrawler.tor import ensure_socksio

    print("[*] Checking Python packages and Chromium...")
    ensure_environment()
    if ensure_socksio():
        print("[+] Tor/SOCKS5h support (socksio) is ready!")
    else:
        print("[!] Note: Could not pre-install optional 'socksio' (needed only for --tor).")
    print("[+] All dependencies are ready!")

    # 2. Ensure dogcrawler.py is executable
    ENTRY_SCRIPT.chmod(ENTRY_SCRIPT.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    # 3. Install `dogcrawler` command to shell PATH
    print("[*] Registering 'dogcrawler' command in shell PATH...")
    launcher = _install_shell_command()
    print(f"[+] Installed command: {launcher}")

    print("\n" + "=" * 56)
    print("  Installation complete!")
    print("  Run from anywhere:")
    print("    dogcrawler -u https://example.com")
    print("    dogcrawler -u https://example.com -w wordlist.txt")
    print("=" * 56)

    if str(launcher.parent) not in os.environ.get("PATH", "").split(os.pathsep):
        print(f"\n[*] Reload your shell or run:\n    export PATH=\"{launcher.parent}:$PATH\"")

    return 0


if __name__ == "__main__":
    sys.exit(main())
