// eapol.go — EAPOL-Key frame parsing for WPA/WPA2 4-way handshake extraction.
package main

import (
	"encoding/binary"
	"encoding/hex"
)

// EAPOL Key Descriptor field offsets (relative to start of EAPOL frame).
const (
	EAPOL_HDR_LEN      = 4   // version(1) + type(1) + length(2)
	KEY_DESC_TYPE      = 4   // 1 byte
	KEY_INFO           = 5   // 2 bytes BE
	KEY_LENGTH         = 7   // 2 bytes BE
	REPLAY_COUNTER     = 9   // 8 bytes
	KEY_NONCE          = 17  // 32 bytes (ANonce in M1/M3, SNonce in M2/M4)
	KEY_IV             = 49  // 16 bytes
	KEY_RSC            = 65  // 8 bytes
	KEY_ID             = 73  // 8 bytes
	KEY_MIC            = 81  // 16 bytes (standard for all AKM types 1-3)
	KEY_DATA_LEN       = 97  // 2 bytes BE
	KEY_DATA           = 99  // variable
)

// Key Information bits.
const (
	KI_KEY_DESC_VER = 0x0007
	KI_PAIRWISE     = 0x0008
	KI_INSTALL      = 0x0040
	KI_KEY_ACK      = 0x0080
	KI_KEY_MIC      = 0x0100
	KI_SECURE       = 0x0200
	KI_ENCRYPTED_KD = 0x1000
)

// EAPOL types.
const (
	EAPOL_TYPE_EAP_PACKET = 0
	EAPOL_TYPE_EAPOL_KEY  = 3
)

// parseEAPOL processes an EAPOL frame and extracts key descriptor fields.
func (p *Parser) parseEAPOL(eapolData []byte, bssid, sta, direction string, frameNum int) {
	if len(eapolData) < EAPOL_HDR_LEN+1 {
		return
	}

	eapolType := eapolData[1]
	// eapolLen := binary.BigEndian.Uint16(eapolData[2:4]) // total EAPOL payload length

	if eapolType == EAPOL_TYPE_EAP_PACKET {
		// This is an EAP frame (802.1X authentication, not EAPOL-Key).
		p.parseEAP(eapolData[EAPOL_HDR_LEN:])
		return
	}

	if eapolType != EAPOL_TYPE_EAPOL_KEY {
		return
	}

	if len(eapolData) < KEY_DATA_LEN+2 {
		return
	}

	keyInfo := binary.BigEndian.Uint16(eapolData[KEY_INFO : KEY_INFO+2])
	keyAck := (keyInfo & KI_KEY_ACK) != 0
	keyMic := (keyInfo & KI_KEY_MIC) != 0
	install := (keyInfo & KI_INSTALL) != 0
	secure := (keyInfo & KI_SECURE) != 0

	// Classify message type.
	msgType := "unknown"
	switch {
	case keyAck && !keyMic && !install:
		msgType = "M1"
	case !keyAck && keyMic && !install && !secure:
		msgType = "M2"
	case keyAck && keyMic && install:
		msgType = "M3"
	case !keyAck && keyMic && !install && secure:
		msgType = "M4"
	}

	// Extract Nonce (ANonce for M1/M3, SNonce for M2/M4).
	nonce := eapolData[KEY_NONCE : KEY_NONCE+32]
	nonceHex := hex.EncodeToString(nonce)

	// Extract MIC (16 bytes at offset 81).
	micHex := ""
	if len(eapolData) >= KEY_MIC+16 {
		micHex = hex.EncodeToString(eapolData[KEY_MIC : KEY_MIC+16])
	}

	// Extract PMKID from M1's Key Data field.
	// PMKID is wrapped in a KDE: OUI 00:0F:AC + type 0x02 + 16-byte PMKID.
	hasPMKID := false
	pmkidHex := ""
	keyDataLen := int(binary.BigEndian.Uint16(eapolData[KEY_DATA_LEN : KEY_DATA_LEN+2]))
	if keyDataLen >= 20 && len(eapolData) >= KEY_DATA+20 {
		keyData := eapolData[KEY_DATA : KEY_DATA+keyDataLen]
		// Check for PMKID KDE: 00:0F:AC:02 + 16 bytes
		if keyData[0] == 0x00 && keyData[1] == 0x0f && keyData[2] == 0xac && keyData[3] == 0x02 {
			hasPMKID = true
			pmkidHex = hex.EncodeToString(keyData[4 : 4+16])
		}
	}

	// Full EAPOL frame hex (from version byte to end of frame).
	// Use the EAPOL length field to determine frame extent, capped by available data.
	eapolTotalLen := EAPOL_HDR_LEN + int(binary.BigEndian.Uint16(eapolData[2:4]))
	if eapolTotalLen > len(eapolData) {
		eapolTotalLen = len(eapolData)
	}
	eapolHex := hex.EncodeToString(eapolData[:eapolTotalLen])

	frame := EAPOLFrame{
		FrameNumber: frameNum,
		MsgType:     msgType,
		Direction:   direction,
		BSSID:       bssid,
		STA:         sta,
		ANonce:      nonceHex,
		SNonce:      nonceHex, // Will be interpreted by Python based on msg type
		MICHex:      micHex,
		HasPMKID:    hasPMKID,
		PMKIDHex:    pmkidHex,
		EAPOLHex:    eapolHex,
	}

	// For M1/M3, the nonce is ANonce; for M2/M4, it's SNonce.
	// Store both but set the correct one based on message type.
	switch msgType {
	case "M1", "M3":
		frame.SNonce = ""
	case "M2", "M4":
		frame.ANonce = ""
	}

	p.eapolFrames = append(p.eapolFrames, frame)
}

// hexEncode is a convenience wrapper.
func hexEncode(data []byte) string {
	return hex.EncodeToString(data)
}
