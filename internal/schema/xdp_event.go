package schema

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

const (
	XDPActionObserved uint8 = 0
	XDPActionDropped  uint8 = 1

	XDPReasonDenylist  uint8 = 1
	XDPReasonRateLimit uint8 = 2
	XDPReasonProtocol  uint8 = 3
)

// RawXDPEvent matches C struct ks_xdp_event byte-for-byte (32 bytes).
type RawXDPEvent struct {
	TimestampNs uint64
	SrcIP       [4]byte
	DstIP       [4]byte
	SrcPort     uint16
	DstPort     uint16
	Protocol    uint8
	Action      uint8
	Reason      uint8
	Pad         uint8
	PPSObserved uint32
	Pad2        uint32
}

func (r RawXDPEvent) SrcIPString() string {
	return net.IP(r.SrcIP[:]).String()
}

func (r RawXDPEvent) DstIPString() string {
	return net.IP(r.DstIP[:]).String()
}

func XDPProtocolName(p uint8) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return fmt.Sprintf("PROTO_%d", p)
	}
}

func XDPReasonName(r uint8) string {
	switch r {
	case XDPReasonDenylist:
		return "ip_denylist"
	case XDPReasonRateLimit:
		return "rate_limit_exceeded"
	case XDPReasonProtocol:
		return "protocol_filtered"
	default:
		return "unknown"
	}
}

func DecodeRawXDPEvent(raw []byte) (RawXDPEvent, error) {
	var ev RawXDPEvent
	expected := binary.Size(ev)
	if len(raw) < expected {
		return ev, fmt.Errorf("short xdp event: got %d bytes, want %d", len(raw), expected)
	}
	if err := binary.Read(bytes.NewReader(raw[:expected]), binary.LittleEndian, &ev); err != nil {
		return ev, err
	}
	return ev, nil
}
