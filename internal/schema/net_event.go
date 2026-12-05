package schema

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

const (
	FamilyIPv4 uint16 = 2
	FamilyIPv6 uint16 = 10
)

// RawNetEvent matches C struct ks_net_event byte-for-byte (56 bytes).
type RawNetEvent struct {
	TimestampNs uint64
	PID         uint32
	UID         uint32
	Family      uint16
	DPort       [2]byte
	DstIP       [16]byte
	Comm        [16]byte
	Pad         uint32
}

func (r RawNetEvent) DestPort() uint16 {
	return binary.BigEndian.Uint16(r.DPort[:])
}

func (r RawNetEvent) DestIPString() string {
	switch r.Family {
	case FamilyIPv4:
		return net.IP(r.DstIP[:4]).String()
	case FamilyIPv6:
		return net.IP(r.DstIP[:16]).String()
	default:
		return "unknown"
	}
}

func (r RawNetEvent) FamilyName() string {
	switch r.Family {
	case FamilyIPv4:
		return "ipv4"
	case FamilyIPv6:
		return "ipv6"
	default:
		return "unknown"
	}
}

func DecodeRawNetEvent(raw []byte) (RawNetEvent, error) {
	var ev RawNetEvent
	expected := binary.Size(ev)
	if len(raw) < expected {
		return ev, fmt.Errorf("short net event: got %d bytes, want %d", len(raw), expected)
	}
	if err := binary.Read(bytes.NewReader(raw[:expected]), binary.LittleEndian, &ev); err != nil {
		return ev, err
	}
	return ev, nil
}
