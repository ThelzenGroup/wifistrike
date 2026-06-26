"""
convert.py - Convert capture files to hash formats for cracking.

Formats:
  hc22000  - hashcat mode 22000 (WPA-PMK + PMKID combined)
  hc16800  - hashcat mode 16800 (PMKID only, legacy)
  aircrack - aircrack-ng native format (no conversion needed, .cap is used directly)
  asleap   - asleap challenge/response format for MS-CHAPv2
"""

import json
import os
import subprocess
import sys

from lib.cli import (
    print_info, print_success, print_warn, print_error,
    print_debug, output_json, colorize, Colors,
)


def run_convert(args):
    """Convert capture file to specified hash format."""
    if not os.path.isfile(args.file):
        print_error(f"File not found: {args.file}")
        return 1

    format_map = {
        "hc22000": _convert_hc22000,
        "hc16800": _convert_hc16800,
        "aircrack": _convert_aircrack,
        "asleap": _convert_asleap,
    }

    handler = format_map.get(args.format)
    if not handler:
        print_error(f"Unknown format: {args.format}")
        return 1

    return handler(args)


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


def _find_parser_binary(explicit_path=None):
    """Find the Go pcap-parser binary."""
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "go", "pcap-parser", "pcap-parser"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "go", "pcap-parser", "pcap-parser.exe"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


# ---------------------------------------------------------------------------
# MAC / ESSID helpers
# ---------------------------------------------------------------------------

def _mac_clean(mac):
    """Strip colons and lowercase: aa:bb:cc:dd:ee:ff -> aabbccddeeff."""
    if not mac:
        return ""
    return mac.replace(":", "").replace("-", "").lower()


def _essid_hex(aps, bssid):
    """Look up ESSID hex for a BSSID from the AP list."""
    for ap in aps:
        if ap.get("bssid", "").lower() == (bssid or "").lower():
            return ap.get("ssid_hex", "") or ap.get("ssid", "").encode().hex()
    return ""


# ---------------------------------------------------------------------------
# EAPOL frame pairing
# ---------------------------------------------------------------------------

def _pair_handshakes(eapol_frames):
    """
    Pair EAPOL frames into crackable handshake combinations.

    Returns list of dicts with keys:
      bssid, sta, essid_hex, anonce, snonce, mic, eapol, message_pair
    """
    # Group by (bssid, sta)
    pairs = {}
    for f in eapol_frames:
        key = (f.get("bssid", ""), f.get("sta", ""))
        pairs.setdefault(key, []).append(f)

    results = []
    for (bssid, sta), frames in pairs.items():
        m1 = next((f for f in frames if f["msg_type"] == "M1"), None)
        m2 = next((f for f in frames if f["msg_type"] == "M2"), None)
        m3 = next((f for f in frames if f["msg_type"] == "M3"), None)
        m4 = next((f for f in frames if f["msg_type"] == "M4"), None)

        # M1+M2: ANonce from M1, SNonce+MIC+EAPOL from M2
        if m1 and m2 and m1.get("anonce") and m2.get("snonce") and m2.get("mic_hex"):
            results.append({
                "bssid": bssid,
                "sta": sta,
                "anonce": m1["anonce"],
                "snonce": m2["snonce"],
                "mic": m2["mic_hex"],
                "eapol": m2["eapol_hex"],
                "message_pair": "00",
            })

        # M2+M3: ANonce from M3, SNonce from M2, MIC+EAPOL from M3
        if m2 and m3 and m3.get("anonce") and m2.get("snonce") and m3.get("mic_hex"):
            results.append({
                "bssid": bssid,
                "sta": sta,
                "anonce": m3["anonce"],
                "snonce": m2["snonce"],
                "mic": m3["mic_hex"],
                "eapol": m3["eapol_hex"],
                "message_pair": "01",
            })

        # M3+M4: ANonce from M3, SNonce+MIC+EAPOL from M4
        if m3 and m4 and m3.get("anonce") and m4.get("snonce") and m4.get("mic_hex"):
            results.append({
                "bssid": bssid,
                "sta": sta,
                "anonce": m3["anonce"],
                "snonce": m4["snonce"],
                "mic": m4["mic_hex"],
                "eapol": m4["eapol_hex"],
                "message_pair": "02",
            })

        # M1+M4: ANonce from M1, SNonce+MIC+EAPOL from M4
        if m1 and m4 and m1.get("anonce") and m4.get("snonce") and m4.get("mic_hex"):
            results.append({
                "bssid": bssid,
                "sta": sta,
                "anonce": m1["anonce"],
                "snonce": m4["snonce"],
                "mic": m4["mic_hex"],
                "eapol": m4["eapol_hex"],
                "message_pair": "03",
            })

    return results


def _extract_pmkids(eapol_frames, aps):
    """Extract PMKID entries from EAPOL M1 frames."""
    results = []
    for f in eapol_frames:
        if f.get("has_pmkid") and f.get("pmkid_hex"):
            results.append({
                "bssid": f.get("bssid", ""),
                "sta": f.get("sta", ""),
                "pmkid": f["pmkid_hex"],
                "essid_hex": _essid_hex(aps, f.get("bssid", "")),
            })
    return results


# ---------------------------------------------------------------------------
# Format converters
# ---------------------------------------------------------------------------

def _convert_hc22000(args):
    """Convert capture to hashcat mode 22000 format.

    Format:
      PMKID:  WPA*01*<PMKID>*<MAC_AP>*<MAC_STA>*<ESSID_hex>*
      Handshake: WPA*02*<MAC_AP>*<MAC_STA>*<ESSID_hex>*<ANonce>*<SNonce>*<MIC>*<EAPOL_hex>*<msg_pair>*
    """
    parser_bin = _find_parser_binary(getattr(args, "parser_binary", None))
    if not parser_bin:
        print_error("pcap-parser binary not found. Build: cd go/pcap-parser && go build -o pcap-parser .")
        return 1

    data = _run_parser(parser_bin, args.file, verbose=getattr(args, "verbose", False))
    if data is None:
        return 1

    aps = data.get("aps", [])
    eapol_frames = data.get("eapol_frames", [])
    lines = []

    # PMKID entries
    for p in _extract_pmkids(eapol_frames, aps):
        mac_ap = _mac_clean(p["bssid"])
        mac_sta = _mac_clean(p["sta"])
        line = f"WPA*01*{p['pmkid']}*{mac_ap}*{mac_sta}*{p['essid_hex']}*"
        lines.append(line)

    # Handshake entries
    for h in _pair_handshakes(eapol_frames):
        essid = _essid_hex(aps, h["bssid"])
        mac_ap = _mac_clean(h["bssid"])
        mac_sta = _mac_clean(h["sta"])
        line = (f"WPA*02*{mac_ap}*{mac_sta}*{essid}*"
                f"{h['anonce']}*{h['snonce']}*{h['mic']}*{h['eapol']}*{h['message_pair']}*")
        lines.append(line)

    if not lines:
        print_error("No PMKID or complete handshake found — cannot convert to hc22000.")
        print_info(f"Found {len(eapol_frames)} EAPOL frame(s), {len(aps)} AP(s).")
        print_info("hc22000 requires: PMKID in M1, or paired M1+M2 / M3+M4 / M2+M3 / M1+M4.")
        return 1

    output = "\n".join(lines) + "\n"
    return _write_output(args, output, lines, "hc22000")


def _convert_hc16800(args):
    """Convert capture to hashcat mode 16800 (PMKID only, legacy).

    Format: <PMKID>*<MAC_AP>*<MAC_STA>*<ESSID_hex>
    """
    parser_bin = _find_parser_binary(getattr(args, "parser_binary", None))
    if not parser_bin:
        print_error("pcap-parser binary not found.")
        return 1

    data = _run_parser(parser_bin, args.file, verbose=getattr(args, "verbose", False))
    if data is None:
        return 1

    aps = data.get("aps", [])
    pmkids = _extract_pmkids(data.get("eapol_frames", []), aps)
    if not pmkids:
        print_error("No PMKID found in capture. hc16800 requires PMKID.")
        print_info("Use hc22000 format instead (supports both PMKID and handshake).")
        return 1

    lines = []
    for p in pmkids:
        mac_ap = _mac_clean(p["bssid"])
        mac_sta = _mac_clean(p["sta"])
        line = f"{p['pmkid']}*{mac_ap}*{mac_sta}*{p['essid_hex']}"
        lines.append(line)

    output = "\n".join(lines) + "\n"
    return _write_output(args, output, lines, "hc16800")


def _convert_aircrack(args):
    """aircrack-ng reads .cap files directly — no conversion needed."""
    print_success("aircrack-ng uses .cap files directly. No conversion needed.")
    print_info(f"Use: aircrack-ng -w <wordlist> {args.file}")
    print_info(f"Or:  wifistrike crack aircrack --file {args.file} --wordlist <wordlist>")
    return 0


def _convert_asleap(args):
    """Convert EAP capture to asleap format for MS-CHAPv2 cracking.

    asleap expects: challenge (8 bytes hex) + response (24 bytes hex)
    Output format: <challenge>:<response> (one per line)
    """
    parser_bin = _find_parser_binary(getattr(args, "parser_binary", None))
    if not parser_bin:
        print_error("pcap-parser binary not found.")
        return 1

    data = _run_parser(parser_bin, args.file, verbose=getattr(args, "verbose", False))
    if data is None:
        return 1

    eap_exchanges = data.get("eap_exchanges", [])
    ms_chapv2 = [ex for ex in eap_exchanges if ex.get("has_ms_chapv2")]
    if not ms_chapv2:
        print_error("No MS-CHAPv2 exchanges found in capture.")
        return 1

    lines = []
    for ex in ms_chapv2:
        challenge = ex.get("challenge_hex", "")
        response = ex.get("response_hex", "")
        identity = ex.get("identity", "")
        if challenge and response:
            # asleap format: challenge:response (with optional identity)
            if identity:
                lines.append(f"{identity}:{challenge}:{response}")
            else:
                lines.append(f"{challenge}:{response}")

    if not lines:
        print_error("MS-CHAPv2 exchanges found but missing challenge/response data.")
        return 1

    output = "\n".join(lines) + "\n"
    return _write_output(args, output, lines, "asleap")


# ---------------------------------------------------------------------------
# Output writer
# ---------------------------------------------------------------------------

def _write_output(args, content, lines, fmt_name):
    """Write converted output to file or stdout."""
    outfile = getattr(args, "output_file", None)
    if outfile and outfile != "-":
        with open(outfile, "w") as f:
            f.write(content)
        print_success(f"Wrote {len(lines)} hash(es) to {outfile} ({fmt_name})")
    else:
        sys.stdout.write(content)

    if getattr(args, "output", "text") == "json":
        output_json({"format": fmt_name, "hash_count": len(lines), "hashes": lines})

    return 0
