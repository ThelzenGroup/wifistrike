// dot11.go — 802.11 frame parsing: management frames (beacons, probe responses)
// for AP extraction, and data frames for LLC/SNAP payload extraction.
package main

import (
	"encoding/binary"
	"fmt"
)

// 802.11 frame type constants.
const (
	FC_TYPE_MGMT = 0
	FC_TYPE_CTRL = 1
	FC_TYPE_DATA = 2
)

const (
	FC_SUBTYPE_BEACON       = 8
	FC_SUBTYPE_PROBE_RESP   = 5
	FC_SUBTYPE_ASSOC_REQ    = 0
	FC_SUBTYPE_ASSOC_RESP   = 1
	FC_SUBTYPE_AUTH         = 11
)

// LLC/SNAP constants.
var (
	llcSnapOUI    = []byte{0x00, 0x00, 0x00}
	etherTypeEAPOL = uint16(0x888E)
	etherTypeEAP   = uint16(0x888E) // EAPOL carries EAP
)

// macString formats a 6-byte MAC as lowercase colon-separated hex.
func macString(mac []byte) string {
	if len(mac) < 6 {
		return "??:??:??:??:??:??"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

// skipRadiotap returns the length of the radiotap header at the start of data.
func skipRadiotap(data []byte) int {
	if len(data) < 4 {
		return 0
	}
	// Radiotap: version(1) + pad(1) + length(2 LE) + present(4+) ...
	// We only need the length field.
	return int(binary.LittleEndian.Uint16(data[2:4]))
}

// parse80211 processes a raw 802.11 frame (after radiotap removal if applicable).
func (p *Parser) parse80211(data []byte, bssidHint string) {
	if len(data) < 24 {
		return
	}

	fc0 := data[0]
	fc1 := data[1]
	ftype := (fc0 >> 2) & 0x03
	fsubtype := (fc0 >> 4) & 0x0f
	toDS := fc1 & 0x01
	fromDS := (fc1 >> 1) & 0x01
	protected := (fc1 >> 6) & 0x01

	addr1 := data[4:10]
	addr2 := data[10:16]
	addr3 := data[16:22]

	// Determine BSSID, SA, DA based on ToDS/FromDS.
	var bssid, src, dst []byte
	switch {
	case toDS == 0 && fromDS == 0: // IBSS / management
		bssid = addr3
		src = addr2
		dst = addr1
	case toDS == 0 && fromDS == 1: // AP -> STA
		bssid = addr2
		src = addr3
		dst = addr1
	case toDS == 1 && fromDS == 0: // STA -> AP
		bssid = addr1
		src = addr2
		dst = addr3
	case toDS == 1 && fromDS == 1: // WDS
		if len(data) < 30 {
			return
		}
		bssid = addr1 // RA, closest to BSSID for our purposes
		src = data[24:30]
		dst = addr3
	}

	switch ftype {
	case FC_TYPE_MGMT:
		p.parseMgmtFrame(data, fsubtype, bssid)
	case FC_TYPE_DATA:
		p.parseDataFrame(data, fsubtype, toDS, fromDS, protected, bssid, src, dst)
	}
}

// parseMgmtFrame extracts AP info from beacon and probe response frames.
func (p *Parser) parseMgmtFrame(data []byte, fsubtype byte, bssid []byte) {
	if fsubtype != FC_SUBTYPE_BEACON && fsubtype != FC_SUBTYPE_PROBE_RESP {
		return
	}
	if len(data) < 36 {
		return
	}

	bssidStr := macString(bssid)

	// Fixed params: timestamp(8) + beacon_interval(2) + capability(2) = 12 bytes at offset 24.
	capInfo := binary.LittleEndian.Uint16(data[34:36])
	privacy := (capInfo >> 4) & 0x01

	// Tagged parameters start at offset 36.
	tags := data[36:]
	ssid, ssidHex, channel, encryption := parseTaggedParams(tags, int(privacy))

	// Update or create AP entry.
	if ap, exists := p.aps[bssidStr]; exists {
		if ssid != "" && ap.SSID == "" {
			ap.SSID = ssid
			ap.SSIDHex = ssidHex
		}
		if channel != 0 && ap.Channel == 0 {
			ap.Channel = channel
		}
		if encryption != "" && ap.Encryption == "" {
			ap.Encryption = encryption
		}
	} else {
		p.aps[bssidStr] = &AP{
			BSSID:      bssidStr,
			SSID:       ssid,
			SSIDHex:    ssidHex,
			Channel:    channel,
			Encryption: encryption,
		}
		p.apOrder = append(p.apOrder, bssidStr)
	}
}

// parseTaggedParams walks the 802.11 tagged parameters and extracts
// SSID (tag 0), DS Parameter Set / channel (tag 3), and encryption info
// from RSN IE (tag 48) and WPA IE (tag 221).
func parseTaggedParams(tags []byte, privacy int) (ssid, ssidHex string, channel int, encryption string) {
	i := 0
	hasRSN := false
	hasWPA := false
	for i+1 < len(tags) {
		tagNum := tags[i]
		tagLen := int(tags[i+1])
		i += 2
		if i+tagLen > len(tags) {
			break
		}
		tagData := tags[i : i+tagLen]
		i += tagLen

		switch tagNum {
		case 0: // SSID
			if tagLen > 0 {
				ssid = string(tagData)
				ssidHex = hexEncode(tagData)
			}
		case 3: // DS Parameter Set
			if tagLen >= 1 {
				channel = int(tagData[0])
			}
		case 48: // RSN IE
			hasRSN = true
			encryption = parseRSNIE(tagData)
		case 221: // Vendor Specific IE
			if tagLen >= 6 && tagData[0] == 0x00 && tagData[1] == 0x50 && tagData[2] == 0xf2 {
				// WPA IE: OUI 00:50:F2 + type 0x01
				if tagData[3] == 0x01 {
					hasWPA = true
					if encryption == "" {
						encryption = parseWPAIE(tagData)
					}
				}
			}
		}
	}

	// Fallback encryption classification.
	if encryption == "" {
		switch {
		case hasRSN:
			encryption = "WPA2"
		case hasWPA:
			encryption = "WPA"
		case privacy == 1:
			encryption = "WEP"
		default:
			encryption = "OPEN"
		}
	}
	return
}

// parseRSNIE parses an RSN IE body (after tag number and length) and returns
// a compact encryption descriptor like "WPA2-CCMP-PSK".
func parseRSNIE(ie []byte) string {
	if len(ie) < 8 {
		return "WPA2"
	}
	// Version(2) + Group Cipher(4) + Pairwise Count(2) = 8 bytes minimum.
	groupCipher := ie[4] // OUI is 00:0F:AC, type is 4th byte
	pairwiseCount := int(binary.LittleEndian.Uint16(ie[8:10]))
	offset := 10
	if 10+pairwiseCount*4 > len(ie) {
		return "WPA2"
	}
	offset += pairwiseCount * 4
	if offset+2 > len(ie) {
		return "WPA2"
	}
	akmCount := int(binary.LittleEndian.Uint16(ie[offset : offset+2]))
	offset += 2
	if akmCount < 1 || offset+akmCount*4 > len(ie) {
		return "WPA2"
	}
	akmType := ie[offset+3] // first AKM suite type

	cipher := "CCMP"
	switch groupCipher {
	case 2:
		cipher = "TKIP"
	case 4:
		cipher = "CCMP"
	case 5:
		cipher = "GCMP"
	}

	akm := "PSK"
	switch akmType {
	case 1:
		akm = "802.1X"
	case 2:
		akm = "PSK"
	case 6:
		akm = "PSK-SHA256"
	case 7:
		akm = "SAE"
	case 8:
		akm = "FT-SAE"
	case 12:
		akm = "OWE"
	}

	return "WPA2-" + cipher + "-" + akm
}

// parseWPAIE parses a WPA vendor-specific IE body.
func parseWPAIE(ie []byte) string {
	if len(ie) < 12 {
		return "WPA"
	}
	// OUI(3) + type(1) + version(2) + group cipher(4) + pairwise count(2)
	groupCipher := ie[7]
	pairwiseCount := int(binary.LittleEndian.Uint16(ie[11:13]))
	offset := 13
	if offset+pairwiseCount*4 > len(ie) {
		return "WPA"
	}
	offset += pairwiseCount * 4
	if offset+2 > len(ie) {
		return "WPA"
	}
	akmCount := int(binary.LittleEndian.Uint16(ie[offset : offset+2]))
	offset += 2
	if offset+4 > len(ie) || akmCount == 0 {
		return "WPA"
	}
	akmType := ie[offset+3]

	cipher := "TKIP"
	switch groupCipher {
	case 2:
		cipher = "TKIP"
	case 4:
		cipher = "CCMP"
	}

	akm := "PSK"
	switch akmType {
	case 1:
		akm = "802.1X"
	case 2:
		akm = "PSK"
	}

	return "WPA-" + cipher + "-" + akm
}

// parseDataFrame extracts LLC/SNAP payloads from data frames.
func (p *Parser) parseDataFrame(data []byte, fsubtype byte, toDS, fromDS, protected byte,
	bssid, src, dst []byte) {

	// Skip non-data subtypes that carry no payload.
	if fsubtype&0x04 != 0 { // Null function / QoS null — no payload
		return
	}

	hdrLen := 24
	if toDS == 1 && fromDS == 1 {
		hdrLen = 30
	}
	// QoS data subtype has 2 extra bytes of QoS control.
	if fsubtype&0x08 != 0 {
		hdrLen += 2
	}

	if len(data) < hdrLen {
		return
	}

	payload := data[hdrLen:]

	// WEP-encrypted frames: first 3 bytes are IV, 4th is key index.
	// EAPOL frames are sent before key establishment so they're unencrypted,
	// but WEP data frames are encrypted. Count IVs for WEP.
	if protected == 1 {
		if len(payload) >= 4 {
			iv := fmt.Sprintf("%02x%02x%02x", payload[0], payload[1], payload[2])
			p.wepIVs[iv] = true
		}
		return
	}

	// Check for LLC/SNAP header: AA AA 03 + OUI(3) + ethertype(2).
	if len(payload) < 8 {
		return
	}
	if payload[0] != 0xAA || payload[1] != 0xAA || payload[2] != 0x03 {
		return
	}
	etherType := binary.BigEndian.Uint16(payload[6:8])
	snapPayload := payload[8:]

	if etherType == etherTypeEAPOL {
		direction := "ap_to_sta"
		if toDS == 1 && fromDS == 0 {
			direction = "sta_to_ap"
		}
		p.parseEAPOL(snapPayload, macString(bssid), macString(src), direction, p.pktCount)
	}
}

// parseEthernet processes a DLT_EN10MB frame (already decapped to Ethernet).
func (p *Parser) parseEthernet(data []byte) {
	if len(data) < 14 {
		return
	}
	dst := data[0:6]
	src := data[6:12]
	etherType := binary.BigEndian.Uint16(data[12:14])
	payload := data[14:]

	if etherType == etherTypeEAPOL {
		// In decapped Ethernet, the AP MAC is typically the src or dst.
		// Direction: if dst is a multicast/broadcast, it's AP->STA (beacon-like).
		// For EAPOL, we use src as STA and dst as AP (or vice versa).
		// Best heuristic: the AP is the one with the BSSID pattern.
		bssid := macString(src)
		sta := macString(dst)
		direction := "sta_to_ap"
		// If src looks like an AP (matches a known BSSID), swap.
		if _, exists := p.aps[macString(src)]; exists {
			bssid = macString(src)
			sta = macString(dst)
			direction = "ap_to_sta"
		} else if _, exists := p.aps[macString(dst)]; exists {
			bssid = macString(dst)
			sta = macString(src)
			direction = "ap_to_sta"
		}
		p.parseEAPOL(payload, bssid, sta, direction, p.pktCount)
	}
}

// parseLinuxSLL processes a Linux cooked-capture frame (DLT_LINUX_SLL).
func (p *Parser) parseLinuxSLL(data []byte) {
	if len(data) < 16 {
		return
	}
	etherType := binary.BigEndian.Uint16(data[14:16])
	payload := data[16:]
	if etherType == etherTypeEAPOL {
		// In SLL, we don't have reliable BSSID/STA info. Use placeholder.
		p.parseEAPOL(payload, "", "", "unknown", p.pktCount)
	}
}
