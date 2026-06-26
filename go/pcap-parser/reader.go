// reader.go — pcap and pcapng file readers (hand-rolled, no libpcap dependency).
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// DLT constants for link-layer header types we support.
const (
	DLT_EN10MB            = 1   // Ethernet
	DLT_IEEE802_11        = 105 // raw 802.11
	DLT_IEEE802_11_RADIO  = 127 // 802.11 with radiotap
	DLT_LINUX_SLL         = 113 // Linux cooked capture
)

// PacketSource yields raw packet payloads with their DLT link type.
type PacketSource interface {
	Next() (data []byte, linkType int, err error)
}

// ---------------------------------------------------------------------------
// pcap reader (libpcap classic format, magic 0xa1b2c3d4 / 0xd4c3b2a1)
// ---------------------------------------------------------------------------

type PcapReader struct {
	f        *os.File
	bo       binary.ByteOrder
	linkType int
}

func NewPcapReader(f *os.File) (*PcapReader, error) {
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return nil, fmt.Errorf("pcap global header: %w", err)
	}
	magic := binary.LittleEndian.Uint32(hdr[0:4])
	var bo binary.ByteOrder
	switch magic {
	case 0xa1b2c3d4, 0xa1b2cd34: // LE, possibly nanosecond resolution
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x34cdb2a1: // BE
		bo = binary.BigEndian
	default:
		return nil, fmt.Errorf("not a pcap file (magic 0x%08x)", magic)
	}
	linkType := int(bo.Uint32(hdr[20:24]))
	return &PcapReader{f: f, bo: bo, linkType: linkType}, nil
}

func (r *PcapReader) Next() ([]byte, int, error) {
	recHdr := make([]byte, 16)
	if _, err := io.ReadFull(r.f, recHdr); err != nil {
		return nil, 0, err
	}
	inclLen := r.bo.Uint32(recHdr[8:12])
	if inclLen == 0 || inclLen > 256*1024*1024 {
		return nil, 0, fmt.Errorf("pcap record length out of range: %d", inclLen)
	}
	data := make([]byte, inclLen)
	if _, err := io.ReadFull(r.f, data); err != nil {
		return nil, 0, err
	}
	return data, r.linkType, nil
}

// ---------------------------------------------------------------------------
// pcapng reader (block-based format, magic 0x0a0d0d0a)
// ---------------------------------------------------------------------------

type PcapngReader struct {
	f         *os.File
	bo        binary.ByteOrder
	linkTypes map[uint32]int // interface ID -> link type
}

func NewPcapngReader(f *os.File) (*PcapngReader, error) {
	// Peek first 4 bytes to confirm SHB block type.
	peek := make([]byte, 4)
	if _, err := io.ReadFull(f, peek); err != nil {
		return nil, fmt.Errorf("pcapng read: %w", err)
	}
	// SHB block type is 0x0a0d0d0a — same in both byte orders.
	if peek[0] != 0x0a || peek[1] != 0x0d || peek[2] != 0x0d || peek[3] != 0x0a {
		return nil, fmt.Errorf("not a pcapng file (first block type 0x%02x%02x%02x%02x)",
			peek[0], peek[1], peek[2], peek[3])
	}
	// Rewind so Next() can process the SHB uniformly.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("pcapng seek: %w", err)
	}
	return &PcapngReader{f: f, linkTypes: make(map[uint32]int)}, nil
}

func (r *PcapngReader) Next() ([]byte, int, error) {
	for {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(r.f, hdr); err != nil {
			return nil, 0, err
		}
		// Determine byte order from the first block (SHB).
		if r.bo == nil {
			// SHB body starts right after the 8-byte header: byte-order magic at body[0:4].
			// But we haven't read the body yet. Read the block total length first,
			// then peek at the byte-order magic.
			// Actually, the SHB block type is 0x0a0d0d0a which is palindrome-like.
			// We need to read the block total length, then the byte-order magic.
			// The block total length could be in either byte order, but the
			// byte-order magic (0x1a2b3c4d) tells us which.
			// Read byte-order magic (first 4 bytes of body) to determine endianness,
			// then interpret the block total length (hdr[4:8]) with the correct byte order.
			bomBuf := make([]byte, 4)
			if _, err := io.ReadFull(r.f, bomBuf); err != nil {
				return nil, 0, err
			}
			switch binary.LittleEndian.Uint32(bomBuf) {
			case 0x1a2b3c4d:
				r.bo = binary.LittleEndian
			case 0x4d3c2b1a:
				r.bo = binary.BigEndian
			default:
				return nil, 0, fmt.Errorf("pcapng: invalid byte-order magic 0x%08x",
					binary.LittleEndian.Uint32(bomBuf))
			}
			// Re-interpret total length with correct byte order.
			totLen := r.bo.Uint32(hdr[4:8])
			// We've read 12 bytes (8 header + 4 BOM). Skip the rest of the block.
			remaining := int64(totLen) - 12
			if remaining > 0 {
				if _, err := io.CopyN(io.Discard, r.f, remaining); err != nil {
					return nil, 0, err
				}
			}
			continue
		}

		blockType := r.bo.Uint32(hdr[0:4])
		blockLen := r.bo.Uint32(hdr[4:8])
		if blockLen < 12 || blockLen%4 != 0 {
			return nil, 0, fmt.Errorf("pcapng: invalid block length %d", blockLen)
		}
		body := make([]byte, blockLen-8) // includes trailing total-length copy
		if _, err := io.ReadFull(r.f, body); err != nil {
			return nil, 0, err
		}
		content := body[:len(body)-4] // strip trailing total-length copy

		switch blockType {
		case 0x0a0d0d0a: // SHB — new section, reset interface map
			r.linkTypes = make(map[uint32]int)
			continue
		case 0x00000001: // IDB
			if len(content) >= 4 {
				linkType := int(r.bo.Uint16(content[0:2]))
				ifaceID := uint32(len(r.linkTypes))
				r.linkTypes[ifaceID] = linkType
			}
			continue
		case 0x00000006: // EPB
			if len(content) >= 20 {
				ifaceID := r.bo.Uint32(content[0:4])
				capturedLen := r.bo.Uint32(content[12:16])
				if int(capturedLen) > len(content)-20 {
					capturedLen = uint32(len(content) - 20)
				}
				pktData := content[20 : 20+capturedLen]
				linkType, ok := r.linkTypes[ifaceID]
				if !ok {
					continue
				}
				return pktData, linkType, nil
			}
			continue
		case 0x00000003: // SPB
			if len(content) >= 4 {
				origLen := r.bo.Uint32(content[0:4])
				if int(origLen) > len(content)-4 {
					origLen = uint32(len(content) - 4)
				}
				pktData := content[4 : 4+origLen]
				linkType, ok := r.linkTypes[0]
				if !ok {
					continue
				}
				return pktData, linkType, nil
			}
			continue
		default:
			continue
		}
	}
}

// OpenPacketSource detects pcap vs pcapng and returns the right reader.
func OpenPacketSource(path string) (PacketSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// Read first 4 bytes to detect format.
	magicBuf := make([]byte, 4)
	if _, err := io.ReadFull(f, magicBuf); err != nil {
		f.Close()
		return nil, fmt.Errorf("read magic: %w", err)
	}
	f.Close()

	magic := binary.LittleEndian.Uint32(magicBuf)
	switch magic {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b2cd34, 0x34cdb2a1:
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return NewPcapReader(f)
	case 0x0a0d0d0a:
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return NewPcapngReader(f)
	default:
		return nil, fmt.Errorf("unrecognised file format (magic 0x%08x) — expected pcap or pcapng", magic)
	}
}
