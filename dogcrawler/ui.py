"""Real-time Rich Live UI and bottom progress bar for DogCrawler v2.0."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Dict

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from . import __app_name__, __author__, __github__, __version__
from .integrity import verify_owner_binding
from .storage import OUTPUT_FILES

verify_owner_binding(__app_name__, __author__, __github__)


class LiveDashboard:
    """Renders a sleek, real-time status header and bottom progress bar."""

    def __init__(self, console: Console, target_url: str) -> None:
        self.console = console
        self.target_url = target_url
        self.start_time = time.monotonic()

        self.phase: str = "Initializing"
        self.current_url: str = target_url
        self.counts: Dict[str, int] = {k: 0 for k in OUTPUT_FILES}
        self.counts["folders"] = 1
        self.counts["secrets"] = 0
        self.status_note: str = ""

        self.progress = Progress(
            SpinnerColumn(style="bold cyan"),
            TextColumn("[bold white]{task.fields[phase]}[/]"),
            BarColumn(bar_width=32, style="grey23", complete_style="cyan", finished_style="green"),
            TextColumn("[bold green]{task.percentage:>5.1f}%[/]"),
            TextColumn("[dim]({task.completed}/{task.total})[/]"),
            TimeElapsedColumn(),
            expand=True,
        )
        self._task_id: TaskID = self.progress.add_task(
            "crawl",
            total=1,
            completed=0,
            phase="Phase 1: Discovery",
        )
        self._live: Live | None = None

    def _build_stats_table(self) -> Table:
        table = Table(expand=True, box=None, padding=(0, 1))
        for _ in range(7):
            table.add_column(justify="center", ratio=1)

        table.add_row(
            Text.assemble(("INTERNAL\n", "dim cyan"), (f"{self.counts.get('internal', 0)}", "bold cyan")),
            Text.assemble(("EXTERNAL\n", "dim magenta"), (f"{self.counts.get('external', 0)}", "bold magenta")),
            Text.assemble(("OTHER\n", "dim yellow"), (f"{self.counts.get('other', 0)}", "bold yellow")),
            Text.assemble(("PARAMETER\n", "dim red"), (f"{self.counts.get('parameter', 0)}", "bold red")),
            Text.assemble(("SUBDOMAIN\n", "dim green"), (f"{self.counts.get('subdomain', 0)}", "bold green")),
            Text.assemble(("FOLDERS\n", "dim blue"), (f"{self.counts.get('folders', 0)}", "bold blue")),
            Text.assemble(("SECRETS\n", "dim bright_red"), (f"{self.counts.get('secrets', 0)}", "bold bright_red")),
        )
        return table

    def _render(self) -> Panel:
        short_url = self.current_url
        if len(short_url) > 88:
            short_url = short_url[:85] + "..."

        top_line = Text.assemble(
            ("Target: ", "dim"),
            (self.target_url, "bold white"),
            ("   •   ", "dim"),
            ("Active: ", "dim"),
            (short_url, "italic cyan"),
        )
        lines = [top_line, self._build_stats_table()]
        if self.status_note:
            lines.append(Text(self.status_note, style="dim yellow"))
        lines.append(self.progress)
        return Panel(
            Group(*lines),
            title=f"[bold cyan]{__app_name__} v{__version__} Live[/]",
            border_style="bright_blue",
            padding=(0, 1),
        )

    def start(self) -> None:
        self._live = Live(
            self._render(),
            console=self.console,
            refresh_per_second=8,
            transient=False,
        )
        self._live.start()

    def stop(self) -> None:
        if self._live is not None:
            self._live.update(self._render())
            self._live.stop()
            self._live = None

    def update(
        self,
        *,
        phase: str | None = None,
        current_url: str | None = None,
        counts: Dict[str, int] | None = None,
        completed: int | None = None,
        total: int | None = None,
        status_note: str | None = None,
    ) -> None:
        if phase is not None:
            self.phase = phase
        if current_url is not None:
            self.current_url = current_url
        if counts is not None:
            self.counts = counts
        if status_note is not None:
            self.status_note = status_note

        kwargs: dict = {"phase": self.phase}
        if total is not None:
            kwargs["total"] = max(total, 1)
        if completed is not None:
            kwargs["completed"] = completed
        self.progress.update(self._task_id, **kwargs)

        if self._live is not None:
            self._live.update(self._render())

    def elapsed_str(self) -> str:
        elapsed = int(time.monotonic() - self.start_time)
        hrs, rem = divmod(elapsed, 3600)
        mins, secs = divmod(rem, 60)
        return f"{hrs:02d}:{mins:02d}:{secs:02d}"


def print_summary(
    console: Console,
    output_dir: Path,
    counts: Dict[str, int],
    elapsed: str,
    file_paths: Dict[str, Path],
    report_paths: tuple[Path, Path] | None = None,
) -> None:
    """Display the final crawl summary panel."""
    table = Table(show_header=True, header_style="bold cyan", expand=True, box=None)
    table.add_column("Category", style="bold white", width=18)
    table.add_column("Count", justify="right", style="bold green", width=10)
    table.add_column("Output File", style="dim cyan")

    color_map = {
        "internal": "cyan",
        "external": "magenta",
        "other": "yellow",
        "parameter": "red",
        "subdomain": "green",
    }

    for name in OUTPUT_FILES:
        c = counts.get(name, 0)
        table.add_row(
            f"[{color_map[name]}]{name}.txt[/]",
            str(c),
            str(file_paths[name]),
        )

    table.add_row(
        "[bright_red]secrets.txt[/]",
        str(counts.get("secrets", 0)),
        str(file_paths["secrets"]),
    )
    table.add_row(
        "[bright_blue]forms.txt[/]",
        str(counts.get("forms", 0)),
        str(file_paths["forms"]),
    )
    table.add_row(
        "[bright_magenta]websockets.txt[/]",
        str(counts.get("websockets", 0)),
        str(file_paths["websockets"]),
    )
    table.add_row(
        "[dim]urls_meta.jsonl[/]",
        "—",
        str(file_paths["meta"]),
    )
    if report_paths:
        tree_html, report_json = report_paths
        table.add_row("[blue]tree.html[/]", "Report", str(tree_html))
        table.add_row("[blue]report.json[/]", "Export", str(report_json))

    total_urls = sum(counts.get(name, 0) for name in OUTPUT_FILES)
    header = Text.assemble(
        ("Scan Complete!  ", "bold green"),
        ("Elapsed: ", "dim"),
        (elapsed, "bold white"),
        ("  •  ", "dim"),
        ("Folders: ", "dim"),
        (str(counts.get("folders", 0)), "bold blue"),
        ("  •  ", "dim"),
        ("Forms: ", "dim"),
        (str(counts.get("forms", 0)), "bold bright_blue"),
        ("  •  ", "dim"),
        ("WS: ", "dim"),
        (str(counts.get("websockets", 0)), "bold bright_magenta"),
        ("  •  ", "dim"),
        ("Secrets: ", "dim"),
        (str(counts.get("secrets", 0)), "bold bright_red"),
        ("  •  ", "dim"),
        ("Total URLs: ", "dim"),
        (str(total_urls), "bold cyan"),
    )
    footer = Text.assemble(("Saved to: ", "dim"), (str(output_dir), "bold underline green"))

    console.print()
    console.print(
        Panel(
            Group(header, table, footer),
            title=f"[bold green]{__app_name__} v{__version__} Summary[/]",
            border_style="green",
            padding=(0, 1),
        )
    )
