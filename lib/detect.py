"""
detect.py - Check availability of WiFi auditing tools on the system.
"""

import os
import shutil
import sys

from lib.cli import colorize, Colors, print_info, print_success, print_warn, print_table


# Tools wifistrike can orchestrate, mapped to their package for install hints
REQUIRED_TOOLS = [
    "airmon-ng",
    "airodump-ng",
    "aireplay-ng",
    "aircrack-ng",
    "hcxdumptool",
    "hcxpcapngtool",
    "hashcat",
    "asleap",
]

OPTIONAL_TOOLS = [
    "go",
    "tcpdump",
    "tshark",
    "reaver",
    "bully",
    "pyrit",
]

# Common Kali paths for rockyou.txt
WORDLIST_PATHS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    os.path.expanduser("~/wordlists/rockyou.txt"),
    os.path.expanduser("~/rockyou.txt"),
]


def which(tool):
    """Find tool in PATH. Returns path string or None."""
    return shutil.which(tool)


def check_tools():
    """Check all tools. Returns dict {tool_name: path_or_none}."""
    results = {}
    for tool in REQUIRED_TOOLS + OPTIONAL_TOOLS:
        results[tool] = which(tool)
    return results


def find_rockyou():
    """Search common paths for rockyou.txt. Returns path or None."""
    for path in WORDLIST_PATHS:
        if os.path.isfile(path):
            return path
    return None


def print_tool_status(tools):
    """Print colored table of tool availability."""
    print_info("Tool availability:")
    print()

    rows = []
    for tool in REQUIRED_TOOLS:
        path = tools.get(tool)
        status = colorize("FOUND", Colors.GREEN) if path else colorize("MISSING", Colors.RED)
        rows.append((tool, status, path or "-"))

    for tool in OPTIONAL_TOOLS:
        path = tools.get(tool)
        status = colorize("FOUND", Colors.GREEN) if path else colorize("missing", Colors.YELLOW)
        rows.append((tool + " (optional)", status, path or "-"))

    print_table(["Tool", "Status", "Path"], rows, col_widths=[28, 12, 60])
    print()

    # Wordlist check
    rockyou = find_rockyou()
    if rockyou:
        print_success(f"rockyou.txt found: {rockyou}")
    else:
        print_warn("rockyou.txt not found in common paths. Use --wordlist to specify manually.")
