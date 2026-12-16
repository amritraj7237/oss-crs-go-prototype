package bmp

// Prototype harness for a Go bug-finding CRS (OSS-CRS LFX Winter 2027 proposal).
//
// Technique 1: structure-aware envelope + recover-unmasking oracle.
// - Envelope: the harness writes a valid BMP common header (version 3, exact
//   length, a supported message type), so every input reaches the body parsers.
// - Oracle: parseBMPMessage wraps decoding in `defer recover()` and turns any
//   runtime panic into the error "not all data bytes are available". A crash
//   oracle therefore never sees out-of-bounds reads in the body parsers. Because
//   the envelope already guarantees the header length matches the buffer, that
//   error can only come from a panic inside body/peer-header decoding, so the
//   harness re-raises it.

import (
	"encoding/binary"
	"testing"
)

var unmaskTypes = []uint8{
	BMP_MSG_ROUTE_MONITORING,
	BMP_MSG_STATISTICS_REPORT,
	BMP_MSG_PEER_DOWN_NOTIFICATION,
	BMP_MSG_PEER_UP_NOTIFICATION,
	BMP_MSG_ROUTE_MIRRORING,
}

func FuzzBMPUnmasked(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 1 {
			return
		}
		typ := unmaskTypes[int(data[0])%len(unmaskTypes)]
		body := data[1:]
		msg := make([]byte, BMP_HEADER_SIZE+len(body))
		msg[0] = BMP_VERSION
		binary.BigEndian.PutUint32(msg[1:5], uint32(len(msg)))
		msg[5] = typ
		copy(msg[BMP_HEADER_SIZE:], body)

		_, err := ParseBMPMessage(msg)
		if err != nil && err.Error() == "not all data bytes are available" {
			panic("recover-unmasked: runtime panic hidden by parseBMPMessage, msg type " + string('0'+rune(typ)))
		}
	})
}
