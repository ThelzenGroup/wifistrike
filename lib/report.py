"""
report.py - Generate reports from wifistrike operations.

Formats:
  text   - Plain text summary with sections
  json   - Structured JSON
  html   - Styled HTML report
  csv    - CSV for ingestion into other tools
"""

import html
import json
import os
import sys
from datetime import datetime

from lib.cli import (
    print_info, print_success, print_warn, print_error,
    colorize, Colors,
)


def run_report(args):
    """Generate a report from a results file or session."""
    if not os.path.isfile(args.input):
        print_error(f"Input file not found: {args.input}")
        return 1

    try:
        with open(args.input, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        print_error(f"Invalid JSON in {args.input}: {e}")
        return 1
    except Exception as e:
        print_error(f"Cannot read {args.input}: {e}")
        return 1

    format_map = {
        "text": _report_text,
        "json": _report_json,
        "html": _report_html,
        "csv": _report_csv,
    }
    handler = format_map.get(args.format)
    if not handler:
        print_error(f"Unknown format: {args.format}")
        return 1

    output = handler(data, args)
    if output is None:
        return 1

    if getattr(args, "output_file", None):
        try:
            with open(args.output_file, "w", encoding="utf-8") as f:
                f.write(output)
            print_success(f"Report written: {args.output_file}")
        except Exception as e:
            print_error(f"Cannot write {args.output_file}: {e}")
            return 1
    else:
        print(output)

    return 0


# ---------------------------------------------------------------------------
# text
# ---------------------------------------------------------------------------

def _report_text(data, args):
    """Plain text report with proper sections."""
    lines = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    title = data.get("title", "wifistrike report")

    lines.append("=" * 70)
    lines.append(f"  {title}")
    lines.append(f"  Generated: {ts}")
    lines.append("=" * 70)
    lines.append("")

    # Summary section
    lines.append("SUMMARY")
    lines.append("-" * 40)
    summary_keys = [
        ("file", "Source file"),
        ("packets_total", "Total packets"),
        ("aps", "Access points"),
        ("eapol_frames", "EAPOL frames"),
        ("handshake_complete", "Handshake"),
        ("wep_ivs", "WEP IVs"),
        ("eap_exchanges", "EAP exchanges"),
        ("engine", "Crack engine"),
        ("captured", "Capture status"),
        ("key", "Recovered key"),
        ("password", "Recovered password"),
        ("ivs", "IV count"),
        ("count", "Wordlist entries"),
    ]
    for key, label in summary_keys:
        if key in data:
            val = data[key]
            if isinstance(val, list):
                val = f"{len(val)} item(s)"
            elif isinstance(val, bool):
                val = "yes" if val else "no"
            lines.append(f"  {label:25}: {val}")
    lines.append("")

    # Access points section
    aps = data.get("aps", [])
    if aps:
        lines.append("ACCESS POINTS")
        lines.append("-" * 40)
        lines.append(f"  {'BSSID':19} {'PWR':>4} {'CH':>3} {'ENC':6} {'ESSID'}")
        for ap in aps[:20]:
            bssid = ap.get("bssid", "?")
            pwr = ap.get("pwr", "?")
            ch = ap.get("channel", "?")
            enc = ap.get("encryption", "?")
            essid = ap.get("essid", "<hidden>") or "<hidden>"
            lines.append(f"  {bssid:19} {str(pwr):>4} {str(ch):>3} {enc:6} {essid}")
        if len(aps) > 20:
            lines.append(f"  ... and {len(aps) - 20} more")
        lines.append("")

    # EAPOL / handshake details
    eapol = data.get("eapol_frames", [])
    if eapol:
        lines.append("EAPOL FRAMES")
        lines.append("-" * 40)
        for i, f in enumerate(eapol[:10]):
            bssid = f.get("bssid", "?")
            sta = f.get("sta", "?")
            mp = f.get("message_pair", "?")
            has_pmkid = f.get("has_pmkid", False)
            tag = " [PMKID]" if has_pmkid else ""
            lines.append(f"  Frame {i}: {bssid} -> {sta} (pair={mp}){tag}")
        if len(eapol) > 10:
            lines.append(f"  ... and {len(eapol) - 10} more")
        lines.append("")

    # EAP exchanges
    eap = data.get("eap_exchanges", [])
    if eap:
        lines.append("EAP EXCHANGES")
        lines.append("-" * 40)
        for i, ex in enumerate(eap[:10]):
            identity = ex.get("identity", "?")
            has_chapv2 = ex.get("has_ms_chapv2", False)
            has_cert = ex.get("has_certificate", False)
            methods = []
            if has_chapv2:
                methods.append("MS-CHAPv2")
            if has_cert:
                methods.append("Certificate")
            lines.append(f"  Exchange {i}: identity={identity} methods={','.join(methods)}")
        if len(eap) > 10:
            lines.append(f"  ... and {len(eap) - 10} more")
        lines.append("")

    # Crack results
    if "results" in data:
        lines.append("CRACK RESULTS")
        lines.append("-" * 40)
        for r in data["results"]:
            lines.append(f"  {r}")
        lines.append("")

    # Raw data dump (if requested)
    if getattr(args, "verbose", False):
        lines.append("RAW DATA")
        lines.append("-" * 40)
        lines.append(json.dumps(data, indent=2, default=str))
        lines.append("")

    lines.append("=" * 70)
    lines.append(f"  End of report — {ts}")
    lines.append("=" * 70)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# json
# ---------------------------------------------------------------------------

def _report_json(data, args):
    """JSON report (pretty-printed)."""
    out = dict(data)
    out["_generated"] = datetime.now().isoformat()
    out["_tool"] = "wifistrike"
    return json.dumps(out, indent=2, default=str)


# ---------------------------------------------------------------------------
# html
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 2rem; background: #f8f9fa; color: #212529; }}
  h1 {{ color: #1a1a2e; border-bottom: 3px solid #0f3460; padding-bottom: .5rem; }}
  h2 {{ color: #0f3460; margin-top: 2rem; border-bottom: 1px solid #dee2e6; padding-bottom: .3rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; background: #fff; }}
  th, td {{ border: 1px solid #dee2e6; padding: .5rem .75rem; text-align: left; }}
  th {{ background: #0f3460; color: #fff; font-weight: 600; }}
  tr:nth-child(even) {{ background: #f8f9fa; }}
  .summary {{ background: #fff; border-radius: .5rem; padding: 1rem; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
  .badge {{ display: inline-block; padding: .2rem .6rem; border-radius: .25rem; font-size: .85rem; font-weight: 600; }}
  .badge-ok {{ background: #d4edda; color: #155724; }}
  .badge-warn {{ background: #fff3cd; color: #856404; }}
  .badge-fail {{ background: #f8d7da; color: #721c24; }}
  .meta {{ color: #6c757d; font-size: .9rem; margin-bottom: 1rem; }}
  pre {{ background: #f1f3f5; padding: .75rem; border-radius: .25rem; overflow-x: auto; font-size: .85rem; }}
  code {{ background: #e9ecef; padding: .1rem .3rem; border-radius: .2rem; }}
</style>
</head>
<body>
<h1>{title}</h1>
<p class="meta">Generated by <strong>wifistrike</strong> on {timestamp}</p>

<div class="summary">
<h2>Summary</h2>
{summary_table}
</div>

{sections}

{raw_section}
</body>
</html>"""


def _report_html(data, args):
    """Styled HTML report."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    title = html.escape(data.get("title", "wifistrike report"))

    # Summary table
    summary_rows = []
    summary_keys = [
        ("file", "Source file"),
        ("packets_total", "Total packets"),
        ("aps", "Access points"),
        ("eapol_frames", "EAPOL frames"),
        ("handshake_complete", "Handshake"),
        ("wep_ivs", "WEP IVs"),
        ("eap_exchanges", "EAP exchanges"),
        ("engine", "Crack engine"),
        ("captured", "Capture status"),
        ("key", "Recovered key"),
        ("password", "Recovered password"),
        ("ivs", "IV count"),
        ("count", "Wordlist entries"),
    ]
    for key, label in summary_keys:
        if key in data:
            val = data[key]
            if isinstance(val, list):
                val = f"{len(val)} item(s)"
            elif isinstance(val, bool):
                badge = "badge-ok" if val else "badge-fail"
                val = f'<span class="badge {badge}">{"yes" if val else "no"}</span>'
            else:
                val = html.escape(str(val))
            summary_rows.append(f"<tr><td><strong>{html.escape(label)}</strong></td><td>{val}</td></tr>")
    summary_table = (
        '<table><tr><th>Field</th><th>Value</th></tr>'
        + "\n".join(summary_rows) + "</table>"
    ) if summary_rows else "<p>No summary data.</p>"

    # Sections
    sections = []

    # AP table
    aps = data.get("aps", [])
    if aps:
        rows = []
        for ap in aps[:50]:
            bssid = html.escape(ap.get("bssid", "?"))
            pwr = ap.get("pwr", "?")
            ch = ap.get("channel", "?")
            enc = html.escape(ap.get("encryption", "?"))
            essid = html.escape(ap.get("essid", "<hidden>") or "<hidden>")
            rows.append(f"<tr><td>{bssid}</td><td>{pwr}</td><td>{ch}</td><td>{enc}</td><td>{essid}</td></tr>")
        sections.append(
            '<h2>Access Points</h2><table><tr><th>BSSID</th><th>PWR</th><th>CH</th>'
            '<th>Encryption</th><th>ESSID</th></tr>' + "\n".join(rows) + "</table>"
        )

    # EAPOL frames
    eapol = data.get("eapol_frames", [])
    if eapol:
        rows = []
        for i, f in enumerate(eapol[:50]):
            bssid = html.escape(f.get("bssid", "?"))
            sta = html.escape(f.get("sta", "?"))
            mp = f.get("message_pair", "?")
            pmkid = '<span class="badge badge-ok">PMKID</span>' if f.get("has_pmkid") else ""
            rows.append(f"<tr><td>{i}</td><td>{bssid}</td><td>{sta}</td><td>{mp}</td><td>{pmkid}</td></tr>")
        sections.append(
            '<h2>EAPOL Frames</h2><table><tr><th>#</th><th>BSSID</th><th>Station</th>'
            '<th>Message Pair</th><th>PMKID</th></tr>' + "\n".join(rows) + "</table>"
        )

    # EAP exchanges
    eap = data.get("eap_exchanges", [])
    if eap:
        rows = []
        for i, ex in enumerate(eap[:50]):
            identity = html.escape(ex.get("identity", "?"))
            methods = []
            if ex.get("has_ms_chapv2"):
                methods.append("MS-CHAPv2")
            if ex.get("has_certificate"):
                methods.append("Certificate")
            rows.append(f"<tr><td>{i}</td><td>{identity}</td><td>{', '.join(methods)}</td></tr>")
        sections.append(
            '<h2>EAP Exchanges</h2><table><tr><th>#</th><th>Identity</th>'
            '<th>Methods</th></tr>' + "\n".join(rows) + "</table>"
        )

    # Crack results
    if "results" in data:
        results = data["results"]
        if isinstance(results, list):
            items = "".join(f"<li><code>{html.escape(str(r))}</code></li>" for r in results)
            sections.append(f'<h2>Crack Results</h2><ul>{items}</ul>')

    # Raw section (verbose)
    raw_section = ""
    if getattr(args, "verbose", False):
        raw = html.escape(json.dumps(data, indent=2, default=str))
        raw_section = f'<h2>Raw Data</h2><pre>{raw}</pre>'

    return _HTML_TEMPLATE.format(
        title=title,
        timestamp=ts,
        summary_table=summary_table,
        sections="\n\n".join(sections),
        raw_section=raw_section,
    )


# ---------------------------------------------------------------------------
# csv
# ---------------------------------------------------------------------------

def _report_csv(data, args):
    """CSV report — flatten nested structures into key,value rows."""
    import csv
    import io

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["key", "value"])

    def _flatten(prefix, obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                _flatten(f"{prefix}.{k}" if prefix else k, v)
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                if isinstance(item, dict):
                    _flatten(f"{prefix}[{i}]", item)
                else:
                    writer.writerow([f"{prefix}[{i}]", item])
        else:
            writer.writerow([prefix, obj])

    _flatten("", data)
    writer.writerow(["_generated", datetime.now().isoformat()])
    writer.writerow(["_tool", "wifistrike"])
    return output.getvalue()
