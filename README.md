# wifistrike

Offline Wi-Fi auditing toolkit — capture, extract, crack, and report on WPA/WPA2/WEP handshakes using the aircrack-ng suite, hashcat, and a custom Go pcap parser.

> **Authorized security testing only.** The operator is responsible for all scope and authorization. Do not use against networks you do not own or have written permission to test.

## Features

- **detect** — check which WiFi auditing tools are available (`aircrack-ng`, `hashcat`, `hcxdumptool`, `hcxtools`, `asleap`, etc.)
- **capture** — orchestrate `airmon-ng`, `airodump-ng`, `aireplay-ng`, `hcxdumptool` for:
  - `scan` — discover access points on a monitor-mode interface
  - `handshake` — deauth + capture WPA/WPA2 4-way handshake
  - `pmkid` — clientless PMKID capture via `hcxdumptool`
  - `wep` — WEP IV collection with ARP replay
- **extract** — offline pcap parsing via a custom Go binary (`pcap-parser`) for:
  - `eapol` — EAPOL 4-way handshake frames (M1–M4, ANonce/SNonce, MIC)
  - `pmkid` — PMKID frames from beacon/probe responses
  - `wep` — WEP IV count and uniqueness
  - `eap` — 802.1X EAP exchanges (EAP-TLS, PEAP, MS-CHAPv2)
- **crack** — password recovery via:
  - `auto` — detect hash format and pick the right engine
  - `hashcat` — hashcat with mode auto-detection (22000, 16800, 2500, etc.)
  - `aircrack` — aircrack-ng for `.cap` files
  - `asleap` — LEAP/MS-CHAPv2 challenge-response cracking
- **convert** — transform captures between hash formats (hc22000, hccapx, PMKID, john)
- **wordlist** — wordlist utilities:
  - `generate` — SSID-targeted wordlist generation (common patterns, mutations, year suffixes)
  - `merge` — deduplicate and merge multiple wordlists
  - `stats` — wordlist statistics (length distribution, charset analysis)
  - `validate` — validate wordlist entries against password policy rules
- **report** — generate reports from JSON scan/crack output in `text`, `json`, `html`, or `csv` format

All commands support `--output json` for machine-readable output and pipeline integration.

## Requirements

### Runtime (Linux / Kali)

```
aircrack-ng   # airodump-ng, aireplay-ng, airmon-ng, aircrack-ng
hashcat       # GPU/CPU hash cracking
hcxdumptool   # PMKID capture
hcxtools      # hcxpcapngtool (pcap → hash conversion)
asleap        # LEAP cracking
```

On Kali Linux most of these are preinstalled:

```bash
sudo apt update
sudo apt install -y aircrack-ng hashcat hcxdumptool hcxtools asleap
```

### Build (Go pcap parser)

```bash
sudo apt install -y golang-go
```

### Python

Python 3.8+. No third-party packages required — uses only the standard library.

## Installation

```bash
git clone https://github.com/ThelzenGroup/wifistrike.git
cd wifistrike

# Build the Go pcap parser (run from inside the module directory)
cd go/pcap-parser && go build -o pcap-parser . && cd ../..

# Optionally symlink for system-wide access
sudo ln -s "$(pwd)/wifistrike.py" /usr/local/bin/wifistrike
sudo chmod +x /usr/local/bin/wifistrike

# Verify
wifistrike detect
```

## Usage

```bash
# Check tool availability
wifistrike detect
wifistrike --output json detect

# Scan for access points (requires monitor-mode interface)
sudo wifistrike capture scan --interface wlan0mon

# Capture WPA handshake
sudo wifistrike capture handshake --interface wlan0mon --bssid AA:BB:CC:DD:EE:FF

# Capture PMKID (clientless)
sudo wifistrike capture pmkid --interface wlan0mon --bssid AA:BB:CC:DD:EE:FF

# Extract EAPOL frames from a pcap
wifistrike extract eapol --file capture.pcap
wifistrike extract pmkid --file capture.pcap

# Crack with auto-detection
wifistrike crack auto --hash hash.hc22000 --wordlist wordlist.txt

# Convert hash formats
wifistrike convert --file capture.pcap --format hc22000 --output hash.hc22000

# Generate a targeted wordlist
wifistrike wordlist generate --ssid "MyHomeNetwork" --output-file targeted.txt

# Generate a report
wifistrike report --input results.json --format html --output report.html
```

## Architecture

```
wifistrike.py          # CLI entry point + argparse wiring
lib/
  cli.py               # Shared output helpers (print, JSON, color, tables)
  detect.py            # Tool availability detection
  capture.py           # Live capture orchestration (aircrack-ng suite)
  extract.py           # Offline pcap parsing (calls Go binary)
  convert.py           # Hash format conversion
  crack.py             # Password cracking (hashcat/aircrack/asleap)
  wordlist.py          # Wordlist generation/merge/stats/validate
  report.py            # Report generation (text/json/html/csv)
go/pcap-parser/        # Go binary — high-performance pcap frame extraction
  main.go              # CLI entry, JSON output
  reader.go            # pcap/pcapng file reader
  dot11.go             # 802.11 frame parser (beacons, RSN IE, BSSIDs)
  eap.go               # EAP frame parser
  eapol.go             # EAPOL 4-way handshake parser
```

The Go `pcap-parser` binary reads a `.pcap`/`.pcapng` file, extracts 802.11 frames of interest, and emits JSON to stdout. `lib/extract.py` discovers and invokes it automatically.

## License

MIT — see [LICENSE](LICENSE).
