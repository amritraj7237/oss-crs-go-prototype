package bgp

// Prototype harness for a Go bug-finding CRS (OSS-CRS LFX Winter 2027 proposal).
//
// Technique 2: grammar generator + must-accept (well-formedness) oracle.
// - Generator: fuzz bytes only choose sub-TLV types, lengths and values. The
//   harness always emits a well-formed BGP Prefix-SID path attribute (RFC 8669 /
//   RFC 9252): attribute header, one SRv6 L3 Service TLV, RESERVED byte, then
//   sub-TLVs whose length fields are always correct.
// - Oracle: a well-formed attribute must decode without error. RFC 9252 says
//   unrecognised sub-TLVs are to be ignored, so rejecting one is a bug, even
//   though nothing crashes. A crash oracle cannot see this class.
// - Sub-TLV type 1 (SRv6 SID Information) is left out of the generator: it has
//   its own nested sub-sub-TLV grammar, which this prototype does not model.

import (
	"encoding/binary"
	"fmt"
	"testing"
)

func FuzzPrefixSIDWellFormed(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		// Build sub-TLVs: [type][len hi][len lo][value...]
		sub := make([]byte, 0, len(data)+16)
		for i := 0; i+1 < len(data) && len(sub) < 512; {
			typ := data[i]
			if typ == 1 {
				typ = 2
			}
			vlen := int(data[i+1] % 33)
			i += 2
			if i+vlen > len(data) {
				vlen = len(data) - i
			}
			sub = append(sub, typ, byte(vlen>>8), byte(vlen))
			sub = append(sub, data[i:i+vlen]...)
			i += vlen
		}
		// SRv6 L3 Service TLV: [type=5][len][RESERVED][sub-TLVs]
		tlvLen := 1 + len(sub)
		tlv := []byte{byte(TLVTypeSRv6L3Service), byte(tlvLen >> 8), byte(tlvLen), 0}
		tlv = append(tlv, sub...)
		// Path attribute: flags optional|transitive|extended-length, type 40.
		attr := []byte{byte(BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE | BGP_ATTR_FLAG_EXTENDED_LENGTH), byte(BGP_ATTR_TYPE_PREFIX_SID), 0, 0}
		binary.BigEndian.PutUint16(attr[2:4], uint16(len(tlv)))
		attr = append(attr, tlv...)

		p := &PathAttributePrefixSID{}
		if err := p.DecodeFromBytes(attr); err != nil {
			panic(fmt.Sprintf("must-accept: well-formed Prefix-SID rejected (%d sub-TLV bytes): %v", len(sub), err))
		}
	})
}
