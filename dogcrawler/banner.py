"""Banner and styling utilities for DogCrawler."""

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from . import __app_name__, __author__, __github__, __version__
from .integrity import verify_owner_binding

verify_owner_binding(__app_name__, __author__, __github__)

BANNER_ART = r"""
  ____              ____                    _
 |  _ \  ___   __ _/ ___|_ __ __ ___      _| | ___ _ __
 | | | |/ _ \ / _` | |   | '__/ _` \ \ /\ / / |/ _ \ '__|
 | |_| | (_) | (_| | |___| | | (_| |\ V  V /| |  __/ |
 |____/ \___/ \__, |\____|_|  \__,_| \_/\_/ |_|\___|_|
              |___/
"""


def print_banner(console: Console) -> None:
    """Display the professional DogCrawler ASCII banner."""
    banner_text = Text(BANNER_ART.strip("\n"), style="bold cyan")
    meta = Text.assemble(
        ("  ", ""),
        (f"{__app_name__}", "bold white"),
        ("  •  ", "dim"),
        (f"v{__version__}", "bold green"),
        ("  •  ", "dim"),
        ("Tree-Based Runtime JS Web Crawler", "italic bright_blue"),
        ("\n  ", ""),
        ("GitHub: ", "dim"),
        (f"{__author__}", "bold magenta"),
        ("  •  ", "dim"),
        (f"{__github__}", "underline cyan"),
    )
    console.print(banner_text)
    console.print(Panel(meta, border_style="cyan", padding=(0, 1)))
