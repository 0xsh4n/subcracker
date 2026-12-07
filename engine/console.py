"""Shared rich console, colour scheme and small presentation helpers.

Keeping this in one place means every phase renders with the same look and we
avoid constructing multiple ``Console`` objects that fight over the terminal.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

# One console for the whole process.
console = Console()

# Consistent colour vocabulary used across every phase.
COLORS = {
    "primary": "blue",
    "secondary": "cyan",
    "success": "green",
    "warning": "yellow",
    "error": "red",
    "info": "white",
    "muted": "grey62",
}

# Severity -> colour, shared by the console summary and the HTML report.
SEVERITY_COLORS = {
    "CRITICAL": "bright_red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "grey62",
}

logger = logging.getLogger("subcracker")


def configure_logging(verbose: int = 0, logfile: str = "subcracker.log") -> None:
    """Configure file + stream logging once, idempotently."""
    if logger.handlers:
        return
    logger.setLevel(logging.DEBUG if verbose > 1 else logging.INFO)
    fmt = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    try:
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setFormatter(fmt)
        fh.setLevel(logging.DEBUG)
        logger.addHandler(fh)
    except Exception:
        # A read-only working directory should not stop a scan.
        pass
    logger.propagate = False


def banner() -> None:
    """Print the SubCracker banner."""
    art = r"""
  _____       _      _____                _
 / ____|     | |    / ____|              | |
| (___  _   _| |__ | |     _ __ __ _  ___| | _____ _ __
 \___ \| | | | '_ \| |    | '__/ _` |/ __| |/ / _ \ '__|
 ____) | |_| | |_) | |____| | | (_| | (__|   <  __/ |
|_____/ \__,_|_.__/ \_____|_|  \__,_|\___|_|\_\___|_|
"""
    panel = Panel(
        Text(art, style=f"bold {COLORS['primary']}"),
        subtitle=f"[bold {COLORS['secondary']}]Offensive Recon Pipeline v3.0[/]",
    )
    console.print(panel)
    console.print(
        f"[{COLORS['muted']}]recon -> detect -> exploit  ·  "
        f"https://github.com/0xsh4n/subcracker[/]"
    )
    console.print()


def phase_header(name: str, subtitle: str = "") -> None:
    """Render a prominent divider at the start of each phase."""
    label = f"  PHASE :: {name.upper()}  "
    line = "═" * max(0, 60 - len(label))
    console.print()
    console.print(f"[bold {COLORS['primary']}]{label}{line}[/]")
    if subtitle:
        console.print(f"[{COLORS['muted']}]{subtitle}[/]")
    console.print()
