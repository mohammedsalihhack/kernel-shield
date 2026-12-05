package schema

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	FSOpOpenWrite uint32 = 1
	FSOpUnlink    uint32 = 2
	FSOpRename    uint32 = 3
)

// RawFSEvent matches C struct ks_fs_event byte-for-byte (296 bytes).
type RawFSEvent struct {
	TimestampNs uint64
	PID         uint32
	UID         uint32
	OpType      uint32
	Flags       uint32
	Comm        [16]byte
	Path        [128]byte
	NewPath     [128]byte
}

func FSOpName(op uint32) string {
	switch op {
	case FSOpOpenWrite:
		return "fs_open_write"
	case FSOpUnlink:
		return "fs_unlink"
	case FSOpRename:
		return "fs_rename"
	default:
		return "fs_unknown"
	}
}

func DecodeRawFSEvent(raw []byte) (RawFSEvent, error) {
	var ev RawFSEvent
	expected := binary.Size(ev)
	if len(raw) < expected {
		return ev, fmt.Errorf("short fs event: got %d bytes, want %d", len(raw), expected)
	}
	if err := binary.Read(bytes.NewReader(raw[:expected]), binary.LittleEndian, &ev); err != nil {
		return ev, err
	}
	return ev, nil
}
