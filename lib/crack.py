"""
crack.py - Orchestrate hashcat, aircrack-ng, and asleap for offline cracking.

Subcommands:
  auto      - Auto-detect engine and mode based on input file
  hashcat   - Run hashcat directly with specified mode
  aircrack  - Run aircrack-ng directly on .cap file
  asleap    - Crack EAP MS-CHAPv2 via asleap
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from lib.cli import (
    print_info, print_success, print_warn, print_error,
    print_debug, run_subprocess, colorize, Colors,
)
from lib.detect import check_tools, find_rockyou


def run_crack(args):
    """Dispatch to crack subcommand."""
    action = getattr(args, "crack_action", None)
    if not action:
        print_error("No crack action specified. Use: wifistrike crack <auto|hashcat|aircrack|asleap> --help")
        return 1

    handlers = {
        "auto": _crack_auto,
        "hashcat": _crack_hashcat,
        "aircrack": _crack_aircrack,
        "asleap": _crack_asleap,
    }
    return handlers[action](args)


# ---------------------------------------------------------------------------
# auto
# ---------------------------------------------------------------------------

def _crack_auto(args):
    """Auto-detect engine and mode based on input."""
    tools = check_tools()
    has_hashcat = tools.get("hashcat") is not None
    has_aircrack = tools.get("aircrack-ng") is not None

    if not has_hashcat and not has_aircrack:
        print_error("No crack engine found. Install hashcat or aircrack-ng.")
        return 1

    wordlist = _resolve_wordlist(args)
    if not wordlist:
        return 1

    # Hash file input -> hashcat
    if getattr(args, "hash", None) and os.path.isfile(args.hash):
        if not has_hashcat:
            print_error("Hash file provided but hashcat not found. Install hashcat.")
            return 1
        # Detect mode from file content
        mode = _detect_hashcat_mode(args.hash)
        print_info(f"Hash file detected — hashcat mode {mode}.")
        args.mode = mode
        return _crack_hashcat(args)

    # Capture file input -> convert then crack
    if getattr(args, "file", None) and os.path.isfile(args.file):
        return _crack_capture_auto(args, tools, wordlist)

    print_error("Provide either --file (capture) or --hash (hash file).")
    return 1


def _crack_capture_auto(args, tools, wordlist):
    """Auto-route a .cap file to the right crack path."""
    # Use the Go parser to inspect the capture
    parser_bin = _find_parser_binary(getattr(args, "parser_binary", None))
    if not parser_bin:
        print_error("pcap-parser binary not found. Build: cd go/pcap-parser && go build -o pcap-parser .")
        return 1

    data = _run_parser(parser_bin, args.file, verbose=getattr(args, "verbose", False))
    if data is None:
        return 1

    eapol = data.get("eapol_frames", [])
    pmkids = [f for f in eapol if f.get("has_pmkid")]
    wep_ivs = data.get("wep_ivs", 0)
    eap = data.get("eap_exchanges", [])
    ms_chapv2 = [ex for ex in eap if ex.get("has_ms_chapv2")]

    # Priority: PMKID/handshake (hashcat) > WEP (aircrack) > MS-CHAPv2 (asleap)
    if pmkids or eapol:
        if not tools.get("hashcat"):
            print_warn("hashcat not found — falling back to aircrack-ng for handshake.")
            if tools.get("aircrack-ng"):
                return _crack_aircrack(args)
            print_error("Neither hashcat nor aircrack-ng available.")
            return 1
        print_info(f"Capture has {len(pmkids)} PMKID + {len(eapol)} EAPOL frame(s) — converting to hc22000.")
        hc_file = _convert_to_hc22000(args, parser_bin)
        if not hc_file:
            return 1
        args.hash = hc_file
        args.mode = 22000
        return _crack_hashcat(args)

    if wep_ivs > 0:
        if not tools.get("aircrack-ng"):
            print_error("WEP capture but aircrack-ng not found.")
            return 1
        print_info(f"Capture has {wep_ivs} WEP IVs — using aircrack-ng.")
        return _crack_aircrack(args)

    if ms_chapv2:
        if not tools.get("asleap"):
            print_error("MS-CHAPv2 exchange found but asleap not found.")
            return 1
        print_info(f"Capture has {len(ms_chapv2)} MS-CHAPv2 exchange(s) — using asleap.")
        return _crack_asleap(args)

    print_error("No crackable material in capture (no EAPOL/PMKID/WEP/MS-CHAPv2).")
    return 1


def _convert_to_hc22000(args, parser_bin):
    """Run the convert module to produce a hc22000 hash file in a temp path."""
    from lib.convert import _run_parser as conv_run, _extract_pmkids, _pair_handshakes, _mac_clean, _essid_hex

    data = conv_run(parser_bin, args.file, verbose=getattr(args, "verbose", False))
    if data is None:
        return None

    aps = data.get("aps", [])
    eapol_frames = data.get("eapol_frames", [])
    lines = []

    for p in _extract_pmkids(eapol_frames, aps):
        lines.append(f"WPA*01*{p['pmkid']}*{_mac_clean(p['bssid'])}*{_mac_clean(p['sta'])}*{p['essid_hex']}*")

    for h in _pair_handshakes(eapol_frames):
        essid = _essid_hex(aps, h["bssid"])
        lines.append(
            f"WPA*02*{_mac_clean(h['bssid'])}*{_mac_clean(h['sta'])}*{essid}*"
            f"{h['anonce']}*{h['snonce']}*{h['mic']}*{h['eapol']}*{h['message_pair']}*"
        )

    if not lines:
        print_error("Conversion produced no hash lines.")
        return None

    hc_path = tempfile.NamedTemporaryFile(
        prefix="wifistrike_", suffix=".hc22000", delete=False).name
    with open(hc_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print_success(f"Converted to {hc_path} ({len(lines)} hash line(s)).")
    return hc_path


def _detect_hashcat_mode(hash_path):
    """Sniff hashcat mode from file content."""
    with open(hash_path, "r", errors="replace") as f:
        first = f.readline().strip()
    if first.startswith("WPA*01*") or first.startswith("WPA*02*"):
        return 22000
    if "*" in first and len(first.split("*")) >= 4 and not first.startswith("WPA*"):
        return 16800
    return 22000  # default


# ---------------------------------------------------------------------------
# hashcat
# ---------------------------------------------------------------------------

def _crack_hashcat(args):
    """Run hashcat directly."""
    tools = check_tools()
    hashcat_bin = tools.get("hashcat")
    if not hashcat_bin:
        print_error("hashcat not found. Install: apt install hashcat")
        return 1

    if not os.path.isfile(args.hash):
        print_error(f"Hash file not found: {args.hash}")
        return 1

    wordlist = _resolve_wordlist(args)
    if not wordlist:
        return 1

    cracked_file = getattr(args, "cracked_file", None) or f"{args.hash}.cracked"
    potfile = getattr(args, "potfile", None)

    cmd = [
        hashcat_bin,
        "-m", str(args.mode),
        args.hash,
        wordlist,
        "--session", getattr(args, "session", "wifistrike"),
        "--status",
        "--status-timer=5",
        "-o", cracked_file,
        "--force",  # bypass the OpenCL workload warning banner
    ]

    if getattr(args, "rules", None):
        cmd.extend(["-r", args.rules])
    if potfile:
        cmd.extend(["--potfile-path", potfile])
    if getattr(args, "extra_args", None):
        cmd.extend(args.extra_args.split())

    print_info(f"Launching hashcat mode {args.mode}...")
    print_debug(f"Command: {' '.join(cmd)}", verbose=getattr(args, "verbose", False))
    print()

    # Stream hashcat output live. hashcat writes progress to stdout.
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except FileNotFoundError:
        print_error(f"Failed to launch hashcat: {hashcat_bin}")
        return 1

    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
    proc.wait()

    print()
    if proc.returncode not in (0, 1):
        # hashcat returns 1 when exhausted without crack — still acceptable
        print_error(f"hashcat exited with code {proc.returncode}.")
        return proc.returncode

    # Check the cracked output file
    return _report_hashcat_results(cracked_file, args)


def _report_hashcat_results(cracked_file, args):
    """Parse hashcat's -o output file and present recovered keys."""
    if not os.path.isfile(cracked_file) or os.path.getsize(cracked_file) == 0:
        print_warn("No passwords recovered in this run.")
        print_info("Try: larger wordlist, rules (-r best64.rule), or longer session.")
        return 2

    print_success("Recovered credentials:")
    with open(cracked_file, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # hc22000 format: <hash>:<password>
            if ":" in line:
                hash_part, password = line.rsplit(":", 1)
                print(f"  {colorize(password, Colors.GREEN, bold=True)}")
                print_info(f"  Hash: {hash_part[:80]}...")
            else:
                print(f"  {line}")

    if getattr(args, "output", "text") == "json":
        results = []
        if os.path.isfile(cracked_file):
            with open(cracked_file) as f:
                results = [l.strip() for l in f if l.strip()]
        output_json({"engine": "hashcat", "cracked_file": cracked_file, "results": results})

    return 0


# ---------------------------------------------------------------------------
# aircrack-ng
# ---------------------------------------------------------------------------

def _crack_aircrack(args):
    """Run aircrack-ng directly on .cap file."""
    tools = check_tools()
    aircrack_bin = tools.get("aircrack-ng")
    if not aircrack_bin:
        print_error("aircrack-ng not found. Install: apt install aircrack-ng")
        return 1

    if not os.path.isfile(args.file):
        print_error(f"Capture file not found: {args.file}")
        return 1

    wordlist = _resolve_wordlist(args)
    if not wordlist:
        return 1

    cmd = [aircrack_bin, "-w", wordlist]
    if getattr(args, "bssid", None):
        cmd.extend(["-b", args.bssid])
    if getattr(args, "essid", None):
        cmd.extend(["-e", args.essid])
    cmd.append(args.file)

    print_info("Launching aircrack-ng...")
    print_debug(f"Command: {' '.join(cmd)}", verbose=getattr(args, "verbose", False))
    print()

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=getattr(args, "timeout", 0) or None)
    except subprocess.TimeoutExpired:
        print_error("aircrack-ng timed out.")
        return 1
    except FileNotFoundError:
        print_error(f"Failed to launch aircrack-ng: {aircrack_bin}")
        return 1

    # aircrack-ng writes progress to stderr, results to stdout
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    if proc.stdout:
        print(proc.stdout)

    # Parse for "KEY FOUND!" line
    key_match = re.search(r"KEY FOUND!\s*\[\s*(.+?)\s*\]", proc.stdout + proc.stderr)
    if key_match:
        key = key_match.group(1)
        print()
        print_success(f"KEY FOUND: {colorize(key, Colors.GREEN, bold=True)}")
        if getattr(args, "output", "text") == "json":
            output_json({"engine": "aircrack-ng", "key": key, "file": args.file})
        return 0

    print_warn("No key recovered.")
    if getattr(args, "output", "text") == "json":
        output_json({"engine": "aircrack-ng", "key": None, "file": args.file})
    return 2


# ---------------------------------------------------------------------------
# asleap
# ---------------------------------------------------------------------------

def _crack_asleap(args):
    """Crack EAP MS-CHAPv2 via asleap."""
    tools = check_tools()
    asleap_bin = tools.get("asleap")
    if not asleap_bin:
        print_error("asleap not found. Install: apt install asleap")
        return 1

    if not os.path.isfile(args.file):
        print_error(f"EAP capture file not found: {args.file}")
        return 1

    wordlist = _resolve_wordlist(args)
    if not wordlist:
        return 1

    # asleap can read the pcap directly with -r, or take -C/-R hex challenge/response
    cmd = [asleap_bin, "-r", args.file, "-W", wordlist]

    print_info("Launching asleap for MS-CHAPv2 crack...")
    print_debug(f"Command: {' '.join(cmd)}", verbose=getattr(args, "verbose", False))
    print()

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=getattr(args, "timeout", 0) or None)
    except subprocess.TimeoutExpired:
        print_error("asleap timed out.")
        return 1
    except FileNotFoundError:
        print_error(f"Failed to launch asleap: {asleap_bin}")
        return 1

    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)

    # asleap prints "Recovered password: <X>" or "password:" on success
    pwd_match = re.search(r"(?:Recovered password|password)\s*:?\s*(\S+)", proc.stdout + proc.stderr, re.I)
    if pwd_match:
        pwd = pwd_match.group(1)
        print()
        print_success(f"Recovered password: {colorize(pwd, Colors.GREEN, bold=True)}")
        if getattr(args, "output", "text") == "json":
            output_json({"engine": "asleap", "password": pwd, "file": args.file})
        return 0

    print_warn("No password recovered.")
    if getattr(args, "output", "text") == "json":
        output_json({"engine": "asleap", "password": None, "file": args.file})
    return 2


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _resolve_wordlist(args):
    """Resolve the wordlist path, falling back to rockyou if available."""
    wordlist = getattr(args, "wordlist", None)
    if wordlist and os.path.isfile(wordlist):
        return wordlist
    if wordlist:
        print_warn(f"Wordlist not found: {wordlist}, searching for rockyou...")
    rockyou = find_rockyou()
    if rockyou:
        print_info(f"Using default wordlist: {rockyou}")
        args.wordlist = rockyou
        return rockyou
    print_error("No wordlist specified and rockyou.txt not found.")
    print_info("Specify --wordlist <path> or install rockyou: apt install wordlists")
    return None


def _find_parser_binary(explicit_path=None):
    """Find the Go pcap-parser binary."""
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "go", "pcap-parser", "pcap-parser"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "go", "pcap-parser", "pcap-parser.exe"),
        "/usr/local/bin/pcap-parser",
        "pcap-parser",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _run_parser(binary, file_path, verbose=False):
    """Run the Go pcap-parser and return JSON dict."""
    cmd = [binary, file_path]
    print_debug(f"Running: {' '.join(cmd)}", verbose=verbose)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            print_error(f"pcap-parser failed: {proc.stderr.strip()}")
            return None
        return json.loads(proc.stdout)
    except Exception as e:
        print_error(f"pcap-parser error: {e}")
        return None


def output_json(data):
    """Print JSON output (local import to avoid circular)."""
    from lib.cli import output_json as _oj
    _oj(data)
