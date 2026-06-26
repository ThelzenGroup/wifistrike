"""
cli.py - Colored output, banner, and shared CLI helpers for wifistrike.
"""

import os
import sys
import shutil


class Colors:
    """ANSI color codes. Disables automatically if not a TTY or if --no-color."""
    _enabled = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    GRAY    = "\033[90m"

    @classmethod
    def disable(cls):
        cls._enabled = False
        for attr in ["RESET", "BOLD", "RED", "GREEN", "YELLOW",
                      "BLUE", "CYAN", "MAGENTA", "GRAY"]:
            setattr(cls, attr, "")

    @classmethod
    def enabled(cls):
        return cls._enabled


def colorize(text, color, bold=False):
    """Wrap text in ANSI color codes."""
    if not Colors.enabled():
        return text
    prefix = color
    if bold:
        prefix = Colors.BOLD + color
    return f"{prefix}{text}{Colors.RESET}"


def print_banner():
    """Print the wifistrike banner."""
    banner = r"""
 __        __   _      ___ _   _ _  ___  ___ _      _
 \ \      / /__| |__  / __| | | | |/ / |/ /___| |__  | |
  \ \ /\ / / _ \ '_ \| |  | | | | ' /| ' /| __| '_ \ | |
   \ V  V /  __/ |_) | |__| |_| | . \| . \| _|| | | ||_|
    \_/\_/ \___|_.__/ \___|\___/|_|\_\_|\_\___|_| |_(_) v0.1
"""
    if Colors.enabled():
        print(colorize(banner, Colors.CYAN, bold=True))
    else:
        print(banner)
    auth = "Authorized security testing only. Operator provides all scope."
    print(colorize(f"  {auth}", Colors.GRAY))
    print()


def print_info(msg):
    print(colorize("[*]", Colors.BLUE), msg)


def print_success(msg):
    print(colorize("[+]", Colors.GREEN), msg)


def print_warn(msg):
    print(colorize("[!]", Colors.YELLOW), msg)


def print_error(msg):
    print(colorize("[-]", Colors.RED), msg, file=sys.stderr)


def print_debug(msg, verbose=False):
    if verbose:
        print(colorize("[D]", Colors.GRAY), msg)


def print_table(headers, rows, col_widths=None):
    """Print a simple aligned table."""
    if not col_widths:
        col_widths = []
        for i, h in enumerate(headers):
            w = len(h)
            for row in rows:
                if i < len(row):
                    w = max(w, len(str(row[i])))
            col_widths.append(w + 2)

    # Header
    header_line = "".join(str(h).ljust(col_widths[i]) for i, h in enumerate(headers))
    print(colorize(header_line, Colors.BOLD))
    print("-" * sum(col_widths))

    # Rows
    for row in rows:
        line = "".join(str(c).ljust(col_widths[i]) for i, c in enumerate(row))
        print(line)


def output_json(data, file=None):
    """Print JSON output (used when --output json)."""
    import json
    text = json.dumps(data, indent=2, default=str)
    if file:
        with open(file, "w") as f:
            f.write(text)
    else:
        print(text)


def run_subprocess(cmd, verbose=False, **kwargs):
    """Run a subprocess with optional verbose logging of the command."""
    import subprocess
    if verbose:
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        print_debug(f"Running: {cmd_str}", verbose=True)
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def check_root():
    """Check if running as root. Returns True on Linux with euid 0."""
    if os.name == "nt":
        return False  # Windows — capture module isn't supported here anyway
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False
