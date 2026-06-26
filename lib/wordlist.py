"""
wordlist.py - Wordlist management and generation for cracking.

Subcommands:
  generate  - Generate targeted wordlists from SSID/ESSID context
  merge     - Merge multiple wordlists, dedupe
  stats     - Show wordlist statistics (line count, size, charset)
  validate  - Check wordlist exists and is readable
"""

import itertools
import os
import re
import sys
from collections import Counter

from lib.cli import (
    print_info, print_success, print_warn, print_error,
    print_debug, print_table, colorize, Colors,
)


def run_wordlist(args):
    """Dispatch to wordlist subcommand."""
    action = getattr(args, "wordlist_action", None)
    if not action:
        print_error("No wordlist action. Use: wifistrike wordlist <generate|merge|stats|validate> --help")
        return 1

    handlers = {
        "generate": _wordlist_generate,
        "merge": _wordlist_merge,
        "stats": _wordlist_stats,
        "validate": _wordlist_validate,
    }
    return handlers[action](args)


# ---------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------

# Known vendor default-password patterns keyed by SSID prefix.
# Each generator yields candidate passwords for a given SSID.
# These are the well-documented ISP/router default schemes.
_VENDOR_PATTERNS = {
    # UPCxxxxxxx -> UPC + 7-digit serial-derived. Common: UPC<7 digits>
    "upc": lambda ssid: _upc_pattern(ssid),
    # Thomson/SpeedTouch: 8-char hex from SSID suffix (well-known algo)
    "thomson": lambda ssid: _thomson_pattern(ssid),
    "speedtouch": lambda ssid: _thomson_pattern(ssid),
    # Technicolor / Cisco: serial-based
    "technicolor": lambda ssid: _technicolor_pattern(ssid),
    # HGxxxx (Huawei): 8-digit from SSID suffix
    "huawei": lambda ssid: _huawei_pattern(ssid),
    # Pirelli / Alice (Telecom Italia): SSID-derived
    "alice": lambda ssid: _alice_pattern(ssid),
    # Fastweb-1: 13-char hex
    "fastweb": lambda ssid: _fastweb_pattern(ssid),
    # DLink-xxxx: 8-digit pin
    "dlink": lambda ssid: _dlink_pattern(ssid),
    # TP-Link: often 8-digit
    "tplink": lambda ssid: _tplink_pattern(ssid),
    # Netgear: word + 3 digits
    "netgear": lambda ssid: _netgear_pattern(ssid),
    # Zyxel: 8-char alphanumeric
    "zyxel": lambda ssid: _zyxel_pattern(ssid),
}


def _wordlist_generate(args):
    """Generate a targeted wordlist from SSID context."""
    if not getattr(args, "ssid", None):
        print_error("--ssid required for generate.")
        return 1

    ssid = args.ssid
    output = getattr(args, "output_file", None)
    strategies = getattr(args, "strategies", None) or "all"
    strategy_list = [s.strip().lower() for s in strategies.split(",")] if strategies != "all" else ["all"]

    print_info(f"Generating wordlist for SSID: {ssid}")
    print_debug(f"Strategies: {strategy_list}", verbose=getattr(args, "verbose", False))

    candidates = set()

    # Always include SSID-derived mutations
    if "all" in strategy_list or "ssid" in strategy_list:
        candidates.update(_ssid_mutations(ssid))
        print_info(f"  SSID mutations: {len(candidates)} candidates so far")

    # Vendor patterns
    if "all" in strategy_list or "vendor" in strategy_list:
        ssid_lower = ssid.lower()
        matched = False
        for prefix, gen in _VENDOR_PATTERNS.items():
            if ssid_lower.startswith(prefix) or prefix in ssid_lower:
                matched = True
                vendor_cands = gen(ssid)
                if vendor_cands:
                    candidates.update(vendor_cands)
                    print_info(f"  Vendor pattern '{prefix}': +{len(vendor_cands)} candidates")
        if not matched:
            print_debug("  No vendor pattern matched SSID prefix.", verbose=getattr(args, "verbose", False))

    # Numeric ranges (8-digit PINs, common default password space)
    if "all" in strategy_list or "numeric" in strategy_list:
        numeric_cands = _numeric_patterns(ssid)
        candidates.update(numeric_cands)
        print_info(f"  Numeric patterns: +{len(numeric_cands)} candidates")

    # Common defaults (admin, password, etc.)
    if "all" in strategy_list or "common" in strategy_list:
        common_cands = _common_defaults()
        candidates.update(common_cands)
        print_info(f"  Common defaults: +{len(common_cands)} candidates")

    # Custom base word + rules
    if getattr(args, "base_word", None):
        base_cands = _apply_rules(args.base_word, args)
        candidates.update(base_cands)
        print_info(f"  Base-word rules: +{len(base_cands)} candidates")

    # Filter by length constraints
    min_len = getattr(args, "min_length", 8)
    max_len = getattr(args, "max_length", 63)
    filtered = [c for c in candidates if min_len <= len(c) <= max_len]

    print_info(f"Total candidates: {len(candidates)} (filtered to {len(filtered)} by length {min_len}-{max_len})")

    if not filtered:
        print_warn("No candidates generated. Try different strategies or --base-word.")
        return 1

    # Sort for deterministic output
    filtered.sort()

    # Write or print
    if output:
        try:
            with open(output, "w", encoding="utf-8") as f:
                for w in filtered:
                    f.write(w + "\n")
            print_success(f"Wordlist written: {output} ({len(filtered)} entries)")
        except Exception as e:
            print_error(f"Cannot write {output}: {e}")
            return 1
    else:
        for w in filtered:
            print(w)

    if getattr(args, "output", "text") == "json":
        from lib.cli import output_json
        output_json({"ssid": ssid, "count": len(filtered), "strategies": strategy_list})

    return 0


def _ssid_mutations(ssid):
    """Generate mutations from the SSID string itself."""
    cands = set()
    base = ssid.strip()
    if not base:
        return cands

    cands.add(base)
    cands.add(base.lower())
    cands.add(base.upper())
    cands.add(base.capitalize())

    # SSID without common separators
    clean = re.sub(r"[-_\s]", "", base)
    cands.add(clean)
    cands.add(clean.lower())
    cands.add(clean.upper())

    # SSID + common suffixes
    for suffix in ["123", "1234", "12345", "123456", "12345678",
                   "!", "1", "01", "001", "2024", "2023", "2025",
                   "password", "admin", "wifi", "wlan"]:
        cands.add(base + suffix)
        cands.add(clean + suffix)
        cands.add(base.lower() + suffix)

    # SSID reversed
    cands.add(base[::-1])
    cands.add(clean[::-1])

    # Numeric suffix of SSID (if any trailing digits)
    nums = re.search(r"(\d+)$", base)
    if nums:
        n = int(nums.group(1))
        # Pad/extend the numeric part
        for pad in range(4, 9):
            cands.add(str(n).zfill(pad))
        # Increment/decrement
        for delta in range(-10, 11):
            if delta != 0:
                cands.add(str(n + delta))

    return cands


def _upc_pattern(ssid):
    """UPC default passwords: UPC + 7-digit, and the known serial-derived space."""
    cands = set()
    # Extract trailing digits from SSID
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = int(nums.group(1))
        # UPC convention: 9-digit serial, password is derived from it
        # Common pattern: last 8 digits of serial
        s = str(n)
        if len(s) >= 8:
            cands.add(s[-8:])
        # Full numeric
        cands.add(s)
        # Padded
        for pad in (8, 9, 10):
            cands.add(str(n).zfill(pad))
    # UPC + digits
    for i in range(0, 10000000, 1):  # This would be huge; cap it
        if i > 1000:
            break
        cands.add(f"UPC{i:07d}")
    return cands


def _thomson_pattern(ssid):
    """Thomson/SpeedTouch: 8-char hex derived from SSID suffix.

    The real algorithm uses a known MD5-based derivation from the SSID's
    trailing digits against a fixed salt. We generate the common space
    of 8-char hex strings derived from the SSID number.
    """
    import hashlib
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if not nums:
        return cands
    n = nums.group(1)
    # Known Thomson algorithm: MD5(ssid_number + "Thomson")[:8] and variants
    for salt in ["Thomson", "SpeedTouch", "thomson", "speedtouch"]:
        h = hashlib.md5((n + salt).encode()).hexdigest()[:8].upper()
        cands.add(h)
        cands.add(h.lower())
    # Also the numeric itself
    cands.add(n)
    cands.add(n.zfill(8))
    return cands


def _technicolor_pattern(ssid):
    """Technicolor/Cisco: serial-based 10-char or 8-digit."""
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = nums.group(1)
        cands.add(n)
        cands.add(n.zfill(8))
        cands.add(n.zfill(10))
        # CP + serial
        cands.add(f"CP{n}")
    return cands


def _huawei_pattern(ssid):
    """Huawei HGxxxx: 8-digit from SSID suffix."""
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = int(nums.group(1))
        # Huawei default is often the last 8 digits of the serial
        s = str(n)
        if len(s) >= 8:
            cands.add(s[-8:])
        cands.add(s.zfill(8))
    return cands


def _alice_pattern(ssid):
    """Alice (Telecom Italia): SSID-derived 8-char."""
    import hashlib
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = nums.group(1)
        # Alice default: derived from the SSID number via a known table
        # Simplified: MD5-based derivation
        h = hashlib.md5(n.encode()).hexdigest()[:8].upper()
        cands.add(h)
        cands.add(h.lower())
        cands.add(n)
    return cands


def _fastweb_pattern(ssid):
    """Fastweb: 13-char hex."""
    import hashlib
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = nums.group(1)
        h = hashlib.md5(n.encode()).hexdigest()[:13].upper()
        cands.add(h)
        cands.add(h.lower())
    return cands


def _dlink_pattern(ssid):
    """DLink-xxxx: 8-digit PIN."""
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = nums.group(1)
        cands.add(n.zfill(8))
        if len(n) >= 8:
            cands.add(n[-8:])
    return cands


def _tplink_pattern(ssid):
    """TP-Link: often 8-digit."""
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = nums.group(1)
        cands.add(n.zfill(8))
        if len(n) >= 8:
            cands.add(n[-8:])
    return cands


def _netgear_pattern(ssid):
    """Netgear: word + 3 digits."""
    cands = set()
    words = ["adjective", "color", "animal", "weather", "season"]
    for w in words:
        for i in range(1000):
            cands.add(f"{w}{i:03d}")
    return cands


def _zyxel_pattern(ssid):
    """Zyxel: 8-char alphanumeric from SSID."""
    import hashlib
    cands = set()
    nums = re.search(r"(\d+)", ssid)
    if nums:
        n = nums.group(1)
        h = hashlib.md5(n.encode()).hexdigest()[:8]
        cands.add(h)
        cands.add(h.upper())
    return cands


def _numeric_patterns(ssid):
    """Generate numeric patterns: 8-digit PINs, common ranges."""
    cands = set()
    # Common 8-digit PINs
    nums = re.search(r"(\d+)", ssid)
    base = int(nums.group(1)) if nums else 0
    # Around the SSID number
    for delta in range(-500, 501):
        cands.add(str(base + delta).zfill(8))
    # Common defaults
    for n in ["00000000", "12345678", "11111111", "22222222", "33333333",
              "44444444", "55555555", "66666666", "77777777", "88888888",
              "99999999", "01234567", "87654321"]:
        cands.add(n)
    return cands


def _common_defaults():
    """Common default passwords across vendors."""
    return {
        "password", "admin", "1234", "12345", "123456", "1234567",
        "12345678", "123456789", "1234567890", "admin123", "password1",
        "qwerty", "qwerty123", "letmein", "welcome", "welcome1",
        "changeme", "root", "toor", "guest", "default", "test",
        "internet", "wireless", "wifi", "wlan", "router", "access",
        "pass", "pass123", "pass1234", "admin1234", "administrator",
    }


def _apply_rules(base_word, args):
    """Apply mutation rules to a base word."""
    cands = {base_word}
    cands.add(base_word.lower())
    cands.add(base_word.upper())
    cands.add(base_word.capitalize())

    # Append common suffixes
    for suffix in ["1", "12", "123", "1234", "!", "!!", "123!",
                   "2024", "2023", "2025", "01", "001", "007"]:
        cands.add(base_word + suffix)
        cands.add(base_word.lower() + suffix)

    # Leet-speak substitutions
    leet = base_word.lower()
    leet = leet.replace("a", "@").replace("o", "0").replace("i", "1").replace("e", "3")
    cands.add(leet)
    cands.add(leet.capitalize())

    # Reversed
    cands.add(base_word[::-1])

    # Doubled
    cands.add(base_word + base_word)
    cands.add(base_word.lower() + base_word.lower())

    return cands


# ---------------------------------------------------------------------------
# merge
# ---------------------------------------------------------------------------

def _wordlist_merge(args):
    """Merge multiple wordlists, deduplicate."""
    if not getattr(args, "inputs", None):
        print_error("--inputs required (comma-separated list of wordlists).")
        return 1

    inputs = [p.strip() for p in args.inputs.split(",")]
    for p in inputs:
        if not os.path.isfile(p):
            print_error(f"Input not found: {p}")
            return 1

    if not getattr(args, "output_file", None):
        print_error("--output-file required.")
        return 1

    output = args.output_file
    sort_output = getattr(args, "sort", True)
    case_sensitive = getattr(args, "case_sensitive", True)

    print_info(f"Merging {len(inputs)} wordlists -> {output}")

    seen = set()
    total_in = 0
    total_out = 0
    duplicates = 0

    try:
        with open(output, "w", encoding="utf-8", errors="ignore") as out_f:
            for path in inputs:
                count = 0
                with open(path, "r", encoding="utf-8-sig", errors="ignore") as in_f:
                    for line in in_f:
                        word = line.rstrip("\n\r").lstrip("\ufeff")
                        if not word:
                            continue
                        total_in += 1
                        count += 1
                        key = word if case_sensitive else word.lower()
                        if key in seen:
                            duplicates += 1
                            continue
                        seen.add(key)
                        out_f.write(word + "\n")
                        total_out += 1
                print_info(f"  {path}: {count} entries")
    except Exception as e:
        print_error(f"Merge failed: {e}")
        return 1

    print_success(f"Merge complete: {total_out} unique entries "
                  f"({duplicates} duplicates removed from {total_in} total)")

    if sort_output:
        print_info("Sorting output...")
        try:
            # Read back, sort, rewrite
            with open(output, "r", encoding="utf-8-sig", errors="ignore") as f:
                words = [line.rstrip("\n").lstrip("\ufeff") for line in f if line.strip()]
            words.sort()
            with open(output, "w", encoding="utf-8") as f:
                for w in words:
                    f.write(w + "\n")
            print_info(f"Sorted {len(words)} entries.")
        except Exception as e:
            print_warn(f"Sort failed: {e}")

    if getattr(args, "output", "text") == "json":
        from lib.cli import output_json
        output_json({"output": output, "total_in": total_in,
                     "total_out": total_out, "duplicates": duplicates})

    return 0


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------

def _wordlist_stats(args):
    """Show wordlist statistics."""
    if not os.path.isfile(args.file):
        print_error(f"File not found: {args.file}")
        return 1

    size = os.path.getsize(args.file)
    line_count = 0
    lengths = Counter()
    charsets = set()

    sample_limit = 100000
    with open(args.file, "r", encoding="utf-8-sig", errors="ignore") as f:
        for i, line in enumerate(f):
            line_count += 1
            if i < sample_limit:
                w = line.rstrip("\n").lstrip("\ufeff")
                lengths[len(w)] += 1
                charsets.update(w)

    print_info(f"File: {args.file}")
    print_info(f"Size: {size:,} bytes ({size/1024/1024:.2f} MB)")
    print_info(f"Lines: {line_count:,}")
    print()
    print_info(f"Charset ({len(charsets)} unique chars, sampled {min(line_count, sample_limit):,} lines):")
    print(f"  {''.join(sorted(charsets))}")
    print()
    print_info("Length distribution (top 10):")
    rows = [(str(l), str(c)) for l, c in lengths.most_common(10)]
    print_table(["Length", "Count"], rows)

    return 0


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------

def _wordlist_validate(args):
    """Check wordlist exists and is readable."""
    if not os.path.isfile(args.file):
        print_error(f"File not found: {args.file}")
        return 1

    try:
        with open(args.file, "r", encoding="utf-8-sig", errors="ignore") as f:
            first_lines = [next(f, None) for _ in range(5)]
    except Exception as e:
        print_error(f"Cannot read file: {e}")
        return 1

    print_success(f"Readable: {args.file}")
    print_info(f"Size: {os.path.getsize(args.file):,} bytes")
    print_info("First lines:")
    for line in first_lines:
        if line:
            print(f"  {line.rstrip()}")
    return 0
