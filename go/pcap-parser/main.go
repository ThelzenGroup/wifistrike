// pcap-parser: high-performance offline pcap processor for wifistrike.
//
// Reads a .pcap/.pcapng file, extracts 802.11 frames of interest
// (EAPOL 4-way handshake, PMKID, WEP IVs, 802.1X EAP exchanges),
// and emits a JSON document to stdout for the Python orchestrator.
//
// Build: go build -o pcap-parser .
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

// Output is the top-level JSON document emitted to stdout.
type Output struct {
	File              string        `json:"file"`
	PacketsTotal      int           `json:"packets_total"`
	APs               []AP          `json:"aps"`
	EAPOLFrames       []EAPOLFrame  `json:"eapol_frames"`
	HandshakeComplete bool          `json:"handshake_complete"`
	HandshakeMessages []string      `json:"handshake_messages"`
	WEPIVs            int           `json:"wep_ivs"`
	EAPExchanges      []EAPExchange `json:"eap_exchanges"`
}

type AP struct {
	BSSID      string `json:"bssid"`
	SSID       string `json:"ssid"`
	SSIDHex    string `json:"ssid_hex"`
	Channel    int    `json:"channel"`
	Encryption string `json:"encryption"`
}

type EAPOLFrame struct {
	FrameNumber int    `json:"frame_number"`
	MsgType     string `json:"msg_type"`
	Direction   string `json:"direction"`
	BSSID       string `json:"bssid"`
	STA         string `json:"sta"`
	ANonce      string `json:"anonce"`
	SNonce      string `json:"snonce"`
	MICHex      string `json:"mic_hex"`
	HasPMKID    bool   `json:"has_pmkid"`
	PMKIDHex    string `json:"pmkid_hex"`
	EAPOLHex    string `json:"eapol_hex"`
}

type EAPExchange struct {
	Identity     string `json:"identity"`
	EAPType      string `json:"eap_type"`
	HasMSCHAPv2  bool   `json:"has_ms_chapv2"`
	HasCert      bool   `json:"has_cert"`
	ChallengeHex string `json:"challenge_hex"`
	ResponseHex  string `json:"response_hex"`
}

// Parser holds state accumulated across all packets in the capture.
type Parser struct {
	pktCount     int
	aps          map[string]*AP
	apOrder      []string
	eapolFrames  []EAPOLFrame
	eapExchanges []*EAPExchange
	wepIVs       map[string]bool
}

func newParser() *Parser {
	return &Parser{
		aps:     make(map[string]*AP),
		wepIVs:  make(map[string]bool),
	}
}

// finalize builds the Output document from accumulated parser state.
func (p *Parser) finalize(path string) Output {
	out := Output{
		File:              path,
		PacketsTotal:      p.pktCount,
		APs:               make([]AP, 0, len(p.apOrder)),
		EAPOLFrames:       p.eapolFrames,
		HandshakeMessages: []string{},
		EAPExchanges:      make([]EAPExchange, 0, len(p.eapExchanges)),
		WEPIVs:            len(p.wepIVs),
	}

	for _, bssid := range p.apOrder {
		if ap := p.aps[bssid]; ap != nil {
			out.APs = append(out.APs, *ap)
		}
	}

	for _, ex := range p.eapExchanges {
		out.EAPExchanges = append(out.EAPExchanges, *ex)
	}

	// Determine handshake completeness from collected EAPOL frames.
	// Group frames by (BSSID, STA) pair and check each pair for M1-M4 coverage.
	type pairKey struct{ bssid, sta string }
	pairs := make(map[pairKey]map[string]bool)
	for _, f := range p.eapolFrames {
		if f.MsgType == "unknown" {
			continue
		}
		key := pairKey{f.BSSID, f.STA}
		if pairs[key] == nil {
			pairs[key] = make(map[string]bool)
		}
		pairs[key][f.MsgType] = true
	}

	bestMsgs := []string{}
	for _, msgs := range pairs {
		if len(msgs) > len(bestMsgs) {
			bestMsgs = bestMsgs[:0]
			for m := range msgs {
				bestMsgs = append(bestMsgs, m)
			}
		}
	}

	// A complete handshake needs at least M1 and M2 (or PMKID in M1).
	hasM1 := false
	hasM2 := false
	hasM3 := false
	hasM4 := false
	hasPMKID := false
	for _, f := range p.eapolFrames {
		switch f.MsgType {
		case "M1":
			hasM1 = true
			if f.HasPMKID {
				hasPMKID = true
			}
		case "M2":
			hasM2 = true
		case "M3":
			hasM3 = true
		case "M4":
			hasM4 = true
		}
	}

	// PMKID alone is crackable. M1+M2 is crackable. Full M1-M4 is ideal.
	out.HandshakeComplete = hasPMKID || (hasM1 && hasM2)
	if hasM1 {
		out.HandshakeMessages = append(out.HandshakeMessages, "M1")
	}
	if hasM2 {
		out.HandshakeMessages = append(out.HandshakeMessages, "M2")
	}
	if hasM3 {
		out.HandshakeMessages = append(out.HandshakeMessages, "M3")
	}
	if hasM4 {
		out.HandshakeMessages = append(out.HandshakeMessages, "M4")
	}
	if hasPMKID {
		out.HandshakeMessages = append(out.HandshakeMessages, "PMKID")
	}

	return out
}

func main() {
	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "pcap-parser — offline 802.11 pcap frame extractor for wifistrike\n\n")
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <file.pcap>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nReads a .pcap/.pcapng file and emits a JSON document to stdout\n")
		fmt.Fprintf(os.Stderr, "containing EAPOL frames, PMKID, WEP IVs, APs, and EAP exchanges.\n")
	}
	flag.Parse()

	if showVersion {
		fmt.Println("pcap-parser 1.0.0")
		return
	}

	args := flag.Args()
	if len(args) < 1 {
		flag.Usage()
		os.Exit(2)
	}
	path := args[0]

	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(os.Stderr, "cannot stat %s: %v\n", path, err)
		os.Exit(1)
	}

	src, err := OpenPacketSource(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open %s: %v\n", path, err)
		os.Exit(1)
	}

	parser := newParser()
	for {
		data, linkType, err := src.Next()
		if err != nil {
			// io.EOF or truncated record — stop gracefully.
			break
		}
		parser.pktCount++

		switch linkType {
		case DLT_IEEE802_11_RADIO:
			rtLen := skipRadiotap(data)
			if rtLen >= len(data) {
				continue
			}
			parser.parse80211(data[rtLen:], "")
		case DLT_IEEE802_11:
			parser.parse80211(data, "")
		case DLT_EN10MB:
			parser.parseEthernet(data)
		case DLT_LINUX_SLL:
			parser.parseLinuxSLL(data)
		default:
			// Unsupported link type — skip silently.
			continue
		}
	}

	out := parser.finalize(path)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "json encode failed: %v\n", err)
		os.Exit(1)
	}
}
