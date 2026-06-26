"""
extract.py - Offline pcap processing via the Go pcap-parser binary.

Subcommands:
  eapol  - Extract EAPOL 4-way handshake frames
  pmkid  - Extract PMKID from EAPOL frame 1
  wep    - Count WEP IVs in capture
  eap    - Parse 802.1X EAP exchanges (MS-CHAPv2, EAP-TLS, PEAP, etc.)

Calls the Go pcap-parser binary via subprocess, receives JSON, presents
results in colored terminal or JSON format.
"""

import json
import os
import subprocess
import sys

from lib.cli import (
    print_info, print_success, print_warn, print_error,
    print_debug, print_table, output_json, colorize, Colors,
)


def run_extract(args):
    """Dispatch to extract subcommand."""
    action = getattr(args, "extract_action", None)
    if not action:
        print_error("No extract action specified. Use: wifistrike extract <eapol|pmkid|wep|eap> --help")
        return 1

    file_path = getattr(args, "file", None)
    if not file_path or not os.path.isfile(file_path):
        print_error(f"File not found: {file_path}")
        return 1

    parser_bin = _find_parser_binary(getattr(args, "parser_binary", None))
    if not parser_bin:
        print_error("Go pcap-parser binary not found. Build it: cd go/pcap-parser && go build -o pcap-parser .")
        return 1

    # Run the Go parser to get structured data
    result = _run_parser(parser_bin, file_path, verbose=getattr(args, "verbose", False))
    if result is None:
        return 1

    handlers = {
        "eapol": _extract_eapol,
        "pmkid": _extract_pmkid,
        "wep": _extract_wep,
        "eap": _extract_eap,
    }
    return handlers[action](result, args)


def _find_parser_binary(explicit_path=None):
    """Find the Go pcap-parser binary."""
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path

    # Check common locations relative to the script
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
    """Run the Go pcap-parser binary and return parsed JSON dict."""
    cmd = [binary, file_path]
    print_debug(f"Running: {' '.join(cmd)}", verbose=verbose)

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        print_error("pcap-parser timed out (120s)")
        return None
    except FileNotFoundError:
        print_error(f"pcap-parser binary not executable: {binary}")
        return None

    if proc.returncode != 0:
        print_error(f"pcap-parser failed (exit {proc.returncode})")
        if proc.stderr:
            print_error(proc.stderr.strip())
        return None

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        print_error(f"Failed to parse pcap-parser JSON output: {e}")
        return None


def _extract_eapol(data, args):
    """Extract and present EAPOL 4-way handshake frames."""
    print_info(f"File: {data.get('file', 'unknown')}")
    print_info(f"Total packets: {data.get('packets_total', 0)}")
    print()

    # Show APs found in capture
    aps = data.get("aps", [])
    if aps:
        print_info(f"Access points in capture: {len(aps)}")
        ap_rows = []
        for ap in aps:
            ap_rows.append((
                ap.get("bssid", "?"),
                ap.get("ssid", "<hidden>") or "<hidden>",
                ap.get("channel", "?"),
                ap.get("encryption", "?"),
            ))
        print_table(["BSSID", "SSID", "Ch", "Encryption"], ap_rows)
        print()

    eapol_frames = data.get("eapol_frames", [])
    if not eapol_frames:
        print_warn("No EAPOL frames found in capture.")
        return 0

    print_success(f"Found {len(eapol_frames)} EAPOL frame(s):")
    print()

    rows = []
    for f in eapol_frames:
        rows.append((
            f.get("frame_number", "?"),
            f.get("msg_type", "?"),
            f.get("direction", "?"),
            f.get("bssid", "?")[:17],
            f.get("sta", "?")[:17],
            "yes" if f.get("has_pmkid") else "no",
            f.get("mic_hex", "")[:16] + "..." if f.get("mic_hex") else "-",
        ))

    print_table(["Frame#", "Msg", "Direction", "BSSID", "STA", "PMKID", "MIC (truncated)"], rows)

    complete = data.get("handshake_complete", False)
    msgs = data.get("handshake_messages", [])
    print()
    if complete:
        print_success(f"Crackable handshake: {' + '.join(msgs)}")
        if "PMKID" in msgs:
            print_info("PMKID present — clientless crack possible (hashcat -m 22000).")
        else:
            print_info("Full or partial handshake — use: wifistrike convert hc22000 --file <capture>")
    else:
        print_warn(f"Partial handshake: {' + '.join(msgs) if msgs else 'none'}")
        print_warn("Need at least M1 + M2 or PMKID for crackable handshake.")

    if args.output == "json":
        output_json(data)

    return 0


def _extract_pmkid(data, args):
    """Extract and present PMKID."""
    print_info(f"File: {data.get('file', 'unknown')}")
    print()

    aps = data.get("aps", [])
    eapol_frames = data.get("eapol_frames", [])
    pmkid_frames = [f for f in eapol_frames if f.get("has_pmkid")]

    if not pmkid_frames:
        print_warn("No PMKID found in capture.")
        print_info("PMKID is in EAPOL M1 Key Data field. Not all APs send it.")
        print_info("Try capture with hcxdumptool for clientless PMKID extraction.")
        return 0

    print_success(f"Found PMKID in {len(pmkid_frames)} frame(s):")
    print()

    rows = []
    for f in pmkid_frames:
        ssid = next((a.get("ssid", "<hidden>") for a in aps
                     if a.get("bssid", "").lower() == f.get("bssid", "").lower()),
                    "<unknown>")
        rows.append((
            f.get("frame_number", "?"),
            f.get("bssid", "?"),
            f.get("sta", "?"),
            ssid or "<hidden>",
            f.get("pmkid_hex", "?"),
        ))

    print_table(["Frame#", "BSSID", "STA", "SSID", "PMKID"], rows)
    print()
    print_info("Crack with: wifistrike convert hc22000 --file <capture> --output-file pmkid.hc22000")
    print_info("Then:        hashcat -m 22000 pmkid.hc22000 <wordlist>")

    if args.output == "json":
        output_json({"pmkid_frames": pmkid_frames, "aps": aps})

    return 0


def _extract_wep(data, args):
    """Count and present WEP IVs."""
    print_info(f"File: {data.get('file', 'unknown')}")
    print()

    iv_count = data.get("wep_ivs", 0)
    if iv_count == 0:
        print_warn("No WEP IVs found in capture.")
        return 0

    threshold = 40000  # typical minimum for aircrack-ng to crack
    print_info(f"WEP IVs captured: {iv_count}")
    if iv_count >= threshold:
        print_success(f"Sufficient IVs for cracking (>= {threshold})")
        print_info(f"Crack with: aircrack-ng -w <wordlist> {data.get('file', '<capture>')}")
    else:
        print_warn(f"Low IV count. Need ~{threshold} for reliable crack. Have {iv_count}.")
        print_warn("Continue capturing with: wifistrike capture wep --bssid ... --channel ...")

    if args.output == "json":
        output_json({"wep_ivs": iv_count})

    return 0


def _extract_eap(data, args):
    """Parse and present 802.1X EAP exchanges."""
    print_info(f"File: {data.get('file', 'unknown')}")
    print()

    eap_exchanges = data.get("eap_exchanges", [])
    if not eap_exchanges:
        print_warn("No EAP exchanges found in capture.")
        return 0

    print_success(f"Found {len(eap_exchanges)} EAP exchange(s):")
    print()

    rows = []
    for ex in eap_exchanges:
        rows.append((
            ex.get("identity", "?") or "?",
            ex.get("eap_type", "?"),
            "yes" if ex.get("has_ms_chapv2") else "no",
            "yes" if ex.get("has_cert") else "no",
            ex.get("challenge_hex", "")[:16] + "..." if ex.get("challenge_hex") else "-",
        ))

    print_table(["Identity", "EAP Type", "MS-CHAPv2", "Cert", "Challenge (truncated)"], rows)

    # Check for crackable MS-CHAPv2
    ms_chapv2 = [ex for ex in eap_exchanges
                 if ex.get("has_ms_chapv2") and ex.get("challenge_hex") and ex.get("response_hex")]
    if ms_chapv2:
        print()
        print_success(f"Found {len(ms_chapv2)} crackable MS-CHAPv2 exchange(s).")
        print_info("Convert with: wifistrike convert asleap --file <capture> --output-file chap.asleap")
        print_info("Crack with:   asleap -C <challenge> -R <response> -W <wordlist>")

    if args.output == "json":
        output_json({"eap_exchanges": eap_exchanges})

    return 0
