#!/usr/bin/env python3
"""
wifistrike.py - All-in-one WiFi auditing tool for Kali Linux.

Python + Go hybrid. Handles WPA/WPA2-PSK, PMKID, WEP, and Enterprise EAP.
Drives hashcat and aircrack-ng (auto-detect). Three modes:
  capture  - RF capture (needs monitor-mode adapter + root)
  extract  - Offline pcap processing (pure Go binary, no hardware)
  crack    - Orchestrate hashcat/aircrack/asleap

Usage:
    python3 wifistrike.py --help
    python3 wifistrike.py detect
    python3 wifistrike.py capture scan --interface wlan0
    python3 wifistrike.py extract eapol --file capture.cap
    python3 wifistrike.py crack auto --file capture.cap --wordlist rockyou.txt

Intended for authorized security testing only. Scope is provided by the
operator at invocation; the script does not contain hardcoded targets.
"""

import argparse
import os
import sys

# Ensure lib/ is importable when run as a script
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.cli import (
    print_banner, print_error, print_info, print_success,
    print_warn, colorize, Colors,
)
from lib.detect import check_tools, print_tool_status


# ---------------------------------------------------------------------------
# Subcommand dispatch — each maps to a handler in lib/
# ---------------------------------------------------------------------------

def cmd_detect(args):
    """Check which WiFi auditing tools are available on this system."""
    from lib.detect import check_tools, find_rockyou, REQUIRED_TOOLS, OPTIONAL_TOOLS
    tools = check_tools()

    if getattr(args, "output", "terminal") == "json":
        from lib.cli import output_json
        rockyou = find_rockyou()
        output_json({
            "tools": {name: path for name, path in tools.items()},
            "required_tools": REQUIRED_TOOLS,
            "optional_tools": OPTIONAL_TOOLS,
            "missing": [n for n, p in tools.items() if p is None],
            "rockyou": rockyou,
        })
        return 0

    print_info("Checking tool availability...")
    print_tool_status(tools)
    missing = [name for name, path in tools.items() if path is None]
    if missing:
        print_warn(f"Missing tools: {', '.join(missing)}")
        print_warn("Install via: apt install aircrack-ng hashcat hcxdumptool hcxtools asleap")
    else:
        print_success("All tools available.")
    return 0


def cmd_capture(args):
    from lib.capture import run_capture
    return run_capture(args)


def cmd_extract(args):
    from lib.extract import run_extract
    return run_extract(args)


def cmd_crack(args):
    from lib.crack import run_crack
    return run_crack(args)


def cmd_convert(args):
    from lib.convert import run_convert
    return run_convert(args)


def cmd_wordlist(args):
    from lib.wordlist import run_wordlist
    return run_wordlist(args)


def cmd_report(args):
    from lib.report import run_report
    return run_report(args)


# ---------------------------------------------------------------------------
# Argument parser construction
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="wifistrike",
        description="All-in-one WiFi auditing tool for Kali Linux.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  wifistrike detect\n"
            "  wifistrike capture scan --interface wlan0\n"
            "  wifistrike capture handshake --bssid AA:BB:CC:DD:EE:FF --channel 6 --interface wlan0\n"
            "  wifistrike extract eapol --file capture.cap\n"
            "  wifistrike crack auto --file capture.cap --wordlist rockyou.txt\n"
            "  wifistrike convert --file capture.cap --format hc22000\n"
            "  wifistrike wordlist merge --inputs a.txt b.txt --output merged.txt\n"
            "\n"
            "Authorized security testing only. Operator provides all scope."
        ),
    )
    parser.add_argument("--output", choices=["terminal", "json"], default="terminal",
                        help="Output format (default: terminal)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show subprocess commands being run")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")

    subparsers = parser.add_subparsers(dest="command", help="Subcommand")

    # --- detect ---
    sp_detect = subparsers.add_parser("detect", help="Check available tools")
    sp_detect.set_defaults(func=cmd_detect)

    # --- capture ---
    sp_capture = subparsers.add_parser("capture", help="RF capture (needs monitor-mode adapter + root)")
    sp_capture.set_defaults(func=cmd_capture)
    capture_sub = sp_capture.add_subparsers(dest="capture_action", help="Capture action")

    sp_cap_scan = capture_sub.add_parser("scan", help="Scan for nearby APs")
    sp_cap_scan.add_argument("--interface", "-i", required=True, help="Wireless interface (e.g. wlan0)")
    sp_cap_scan.add_argument("--duration", type=int, default=15, help="Scan duration in seconds (default: 15)")

    sp_cap_hs = capture_sub.add_parser("handshake", help="Capture WPA/WPA2 4-way handshake")
    sp_cap_hs.add_argument("--interface", "-i", required=True, help="Wireless interface")
    sp_cap_hs.add_argument("--bssid", "-b", required=True, help="Target BSSID")
    sp_cap_hs.add_argument("--channel", "-c", type=int, required=True, help="Target channel")
    sp_cap_hs.add_argument("--client", help="Specific client MAC to deauth (optional)")
    sp_cap_hs.add_argument("--deauth-count", type=int, default=5, help="Deauth packets to send (default: 5)")
    sp_cap_hs.add_argument("--timeout", type=int, default=120, help="Capture timeout in seconds (default: 120)")
    sp_cap_hs.add_argument("--output-dir", default="./captures", help="Output directory for .cap files")

    sp_cap_pmkid = capture_sub.add_parser("pmkid", help="Capture PMKID (clientless)")
    sp_cap_pmkid.add_argument("--interface", "-i", required=True, help="Wireless interface")
    sp_cap_pmkid.add_argument("--bssid", "-b", required=True, help="Target BSSID")
    sp_cap_pmkid.add_argument("--timeout", type=int, default=60, help="Capture timeout in seconds (default: 60)")
    sp_cap_pmkid.add_argument("--output-dir", default="./captures", help="Output directory")

    sp_cap_wep = capture_sub.add_parser("wep", help="Capture WEP IVs via ARP replay")
    sp_cap_wep.add_argument("--interface", "-i", required=True, help="Wireless interface")
    sp_cap_wep.add_argument("--bssid", "-b", required=True, help="Target BSSID")
    sp_cap_wep.add_argument("--channel", "-c", type=int, required=True, help="Target channel")
    sp_cap_wep.add_argument("--iv-threshold", type=int, default=50000, help="Stop at this many IVs (default: 50000)")
    sp_cap_wep.add_argument("--timeout", type=int, default=600, help="Capture timeout in seconds (default: 600)")
    sp_cap_wep.add_argument("--output-dir", default="./captures", help="Output directory")

    # --- extract ---
    sp_extract = subparsers.add_parser("extract", help="Offline pcap processing")
    sp_extract.set_defaults(func=cmd_extract)
    extract_sub = sp_extract.add_subparsers(dest="extract_action", help="Extract action")

    for action, desc in [("eapol", "Extract EAPOL 4-way handshake frames"),
                         ("pmkid", "Extract PMKID from EAPOL frame 1"),
                         ("wep", "Count WEP IVs in capture"),
                         ("eap", "Parse 802.1X EAP exchanges")]:
        sp = extract_sub.add_parser(action, help=desc)
        sp.add_argument("--file", "-f", required=True, help="Path to .pcap/.cap file")
        sp.add_argument("--parser-binary", help="Path to Go pcap-parser binary (auto-detect if omitted)")

    # --- crack ---
    sp_crack = subparsers.add_parser("crack", help="Orchestrate crack engine")
    sp_crack.set_defaults(func=cmd_crack)
    crack_sub = sp_crack.add_subparsers(dest="crack_action", help="Crack action")

    sp_cr_auto = crack_sub.add_parser("auto", help="Auto-detect engine and mode")
    sp_cr_auto.add_argument("--file", "-f", help="Capture file (.cap)")
    sp_cr_auto.add_argument("--hash", help="Hash file (.hc22000) instead of capture")
    sp_cr_auto.add_argument("--wordlist", "-w", required=True, help="Wordlist path")
    sp_cr_auto.add_argument("--rules", help="hashcat rules file (e.g. best64.rule)")
    sp_cr_auto.add_argument("--session", default="wifistrike", help="hashcat session name")
    sp_cr_auto.add_argument("--potfile", help="Custom potfile path")

    sp_cr_hashcat = crack_sub.add_parser("hashcat", help="Run hashcat directly")
    sp_cr_hashcat.add_argument("--hash", required=True, help="Hash file (.hc22000)")
    sp_cr_hashcat.add_argument("--wordlist", "-w", required=True, help="Wordlist path")
    sp_cr_hashcat.add_argument("--mode", "-m", type=int, default=22000, help="hashcat mode (default: 22000)")
    sp_cr_hashcat.add_argument("--rules", help="Rules file")
    sp_cr_hashcat.add_argument("--session", default="wifistrike", help="Session name")
    sp_cr_hashcat.add_argument("--potfile", help="Custom potfile path")
    sp_cr_hashcat.add_argument("--extra-args", help="Additional hashcat arguments")

    sp_cr_aircrack = crack_sub.add_parser("aircrack", help="Run aircrack-ng directly")
    sp_cr_aircrack.add_argument("--file", "-f", required=True, help="Capture file (.cap)")
    sp_cr_aircrack.add_argument("--wordlist", "-w", required=True, help="Wordlist path")
    sp_cr_aircrack.add_argument("--bssid", "-b", help="Target specific BSSID in capture")

    sp_cr_asleap = crack_sub.add_parser("asleap", help="Crack EAP MS-CHAPv2 via asleap")
    sp_cr_asleap.add_argument("--file", "-f", required=True, help="EAP capture file")
    sp_cr_asleap.add_argument("--wordlist", "-w", help="Wordlist for challenge/response")

    # --- convert ---
    sp_convert = subparsers.add_parser("convert", help="Convert capture to hash format")
    sp_convert.set_defaults(func=cmd_convert)
    sp_convert.add_argument("--file", "-f", required=True, help="Capture file (.cap)")
    sp_convert.add_argument("--format", choices=["hc22000", "hc16800", "aircrack", "asleap"],
                            required=True, help="Output format")
    sp_convert.add_argument("--output", "-o", help="Output file path (default: stdout)")
    sp_convert.add_argument("--parser-binary", help="Path to Go pcap-parser binary")

    # --- wordlist ---
    sp_wordlist = subparsers.add_parser("wordlist", help="Wordlist management")
    sp_wordlist.set_defaults(func=cmd_wordlist)
    wl_sub = sp_wordlist.add_subparsers(dest="wordlist_action", help="Wordlist action")

    sp_wl_generate = wl_sub.add_parser("generate", help="Generate targeted wordlist from SSID context")
    sp_wl_generate.add_argument("--ssid", required=True, help="Target SSID for context-based generation")
    sp_wl_generate.add_argument("--output-file", "-o", help="Output file (default: stdout)")
    sp_wl_generate.add_argument("--strategies", default="all",
                                help="Comma-separated: all,ssid,vendor,numeric,common (default: all)")
    sp_wl_generate.add_argument("--base-word", help="Custom base word to apply mutation rules to")
    sp_wl_generate.add_argument("--min-length", type=int, default=8, help="Min password length (default: 8)")
    sp_wl_generate.add_argument("--max-length", type=int, default=63, help="Max password length (default: 63)")

    sp_wl_merge = wl_sub.add_parser("merge", help="Merge and dedupe multiple wordlists")
    sp_wl_merge.add_argument("--inputs", "-i", required=True,
                             help="Comma-separated list of input wordlist files")
    sp_wl_merge.add_argument("--output-file", "-o", required=True, help="Output file")
    sp_wl_merge.add_argument("--sort", action="store_true", default=True, help="Sort output (default: on)")
    sp_wl_merge.add_argument("--no-sort", dest="sort", action="store_false", help="Do not sort output")
    sp_wl_merge.add_argument("--case-sensitive", action="store_true", default=True,
                             help="Case-sensitive dedup (default: on)")
    sp_wl_merge.add_argument("--ignore-case", dest="case_sensitive", action="store_false",
                             help="Case-insensitive dedup")

    sp_wl_stats = wl_sub.add_parser("stats", help="Show wordlist statistics")
    sp_wl_stats.add_argument("--file", "-f", required=True, help="Wordlist file")

    sp_wl_validate = wl_sub.add_parser("validate", help="Check wordlist exists and is readable")
    sp_wl_validate.add_argument("--file", "-f", required=True, help="Wordlist file")

    # --- report ---
    sp_report = subparsers.add_parser("report", help="Generate findings report")
    sp_report.set_defaults(func=cmd_report)
    sp_report.add_argument("--input", "-i", required=True, help="Results JSON file")
    sp_report.add_argument("--format", choices=["text", "json", "html", "csv"], default="text",
                           help="Report format (default: text)")
    sp_report.add_argument("--output-file", "-o", help="Output file path (default: stdout)")

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.no_color:
        Colors.disable()

    if not getattr(args, "command", None):
        print_banner()
        parser.print_help()
        return 1

    if args.command != "detect":
        print_banner()

    func = getattr(args, "func", None)
    if func is None:
        print_error("No subcommand specified. Use --help for usage.")
        return 1

    try:
        return func(args)
    except KeyboardInterrupt:
        print_warn("\nInterrupted by user.")
        return 130
    except Exception as e:
        print_error(f"Unhandled error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
