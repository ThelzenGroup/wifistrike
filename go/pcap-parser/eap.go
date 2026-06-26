// eap.go — 802.1X EAP frame parsing for enterprise authentication extraction.
package main

import (
	"encoding/hex"
)

// EAP codes.
const (
	EAP_CODE_REQUEST  = 1
	EAP_CODE_RESPONSE = 2
	EAP_CODE_SUCCESS  = 3
	EAP_CODE_FAILURE  = 4
)

// EAP types.
const (
	EAP_TYPE_IDENTITY  = 1
	EAP_TYPE_NAK       = 3 // Legacy NAK
	EAP_TYPE_MD5       = 4
	EAP_TYPE_OTP       = 5
	EAP_TYPE_GTC       = 6
	EAP_TYPE_TLS       = 13
	EAP_TYPE_LEAP      = 17
	EAP_TYPE_SIM       = 18
	EAP_TYPE_TTLS      = 21
	EAP_TYPE_AKA       = 23
	EAP_TYPE_PEAP      = 25
	EAP_TYPE_MSCHAPV2  = 26
	EAP_TYPE_FAST      = 43
	EAP_TYPE_AKAPRIME  = 50
)

// parseEAP processes an EAP packet (after the 4-byte EAPOL header).
func (p *Parser) parseEAP(eapData []byte) {
	if len(eapData) < 4 {
		return
	}

	code := eapData[0]
	// eapID := binary.BigEndian.Uint16(eapData[1:3])
	eapLen := int(eapData[3])<<8 | int(eapData[4])
	if eapLen > len(eapData) {
		eapLen = len(eapData)
	}

	// Only Request/Response carry a type byte.
	if code != EAP_CODE_REQUEST && code != EAP_CODE_RESPONSE {
		return
	}
	if len(eapData) < 5 {
		return
	}

	eapType := eapData[4]
	typeData := eapData[5:eapLen]

	exch := p.currentEAPExchange()

	switch eapType {
	case EAP_TYPE_IDENTITY:
		// Identity string (UTF-8, possibly NUL-terminated).
		if len(typeData) > 0 {
			ident := string(typeData)
			// Strip trailing NUL.
			for len(ident) > 0 && ident[len(ident)-1] == 0 {
				ident = ident[:len(ident)-1]
			}
			exch.Identity = ident
		}

	case EAP_TYPE_MSCHAPV2:
		exch.EAPType = "MS-CHAPv2"
		exch.HasMSCHAPv2 = true
		parseMSCHAPv2(exch, typeData, code)

	case EAP_TYPE_TLS:
		exch.EAPType = "EAP-TLS"
		exch.HasCert = true

	case EAP_TYPE_PEAP:
		exch.EAPType = "PEAP"
		exch.HasCert = true

	case EAP_TYPE_TTLS:
		exch.EAPType = "EAP-TTLS"
		exch.HasCert = true

	case EAP_TYPE_FAST:
		exch.EAPType = "EAP-FAST"
		exch.HasCert = true

	case EAP_TYPE_LEAP:
		exch.EAPType = "LEAP"
		// LEAP carries an 8-byte challenge and 24-byte response in separate
		// request/response pairs. Parse opportunistically.
		if code == EAP_CODE_REQUEST && len(typeData) >= 8 {
			exch.ChallengeHex = hex.EncodeToString(typeData[:8])
		}
		if code == EAP_CODE_RESPONSE && len(typeData) >= 24 {
			exch.ResponseHex = hex.EncodeToString(typeData[:24])
		}

	case EAP_TYPE_MD5:
		exch.EAPType = "MD5-Challenge"

	case EAP_TYPE_GTC:
		exch.EAPType = "GTC"

	default:
		if exch.EAPType == "" {
			exch.EAPType = "unknown"
		}
	}
}

// parseMSCHAPv2 parses MS-CHAPv2 challenge/response payloads.
// MS-CHAPv2 opcodes: 1=Challenge, 2=Response, 3=Success, 4=Failure.
func parseMSCHAPv2(exch *EAPExchange, data []byte, eapCode byte) {
	if len(data) < 1 {
		return
	}
	opcode := data[0]
	switch opcode {
	case 1: // Challenge
		// opcode(1) + identifier(1) + length(2) + value-size(1) + value(8) + name(...)
		if len(data) >= 6 {
			valSize := int(data[4])
			if 5+valSize <= len(data) {
				exch.ChallengeHex = hex.EncodeToString(data[5 : 5+valSize])
			}
		}
	case 2: // Response
		// opcode(1) + identifier(1) + length(2) + value-size(1) + value(49) + name(...)
		if len(data) >= 6 {
			valSize := int(data[4])
			if 5+valSize <= len(data) {
				exch.ResponseHex = hex.EncodeToString(data[5 : 5+valSize])
			}
		}
	}
}

// currentEAPExchange returns the active EAP exchange, creating one if needed.
// We treat a sequence of EAP frames as one exchange until we see a new
// Identity request (which starts a fresh authentication).
func (p *Parser) currentEAPExchange() *EAPExchange {
	if len(p.eapExchanges) == 0 {
		p.eapExchanges = append(p.eapExchanges, &EAPExchange{})
	}
	return p.eapExchanges[len(p.eapExchanges)-1]
}
