package bgp

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"
)

func TestReplayPrefixSID(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(os.Getenv("POVS"), "*"))
	if len(files) > 400 {
		files = files[:400]
	}
	num := regexp.MustCompile(`\d+`)
	cnt := map[string]int{}
	for _, f := range files {
		data, _ := os.ReadFile(f)
		sub := make([]byte, 0, len(data)+16)
		types := map[byte]bool{}
		for i := 0; i+1 < len(data) && len(sub) < 512; {
			typ := data[i]
			if typ == 1 {
				typ = 2
			}
			types[typ] = true
			vlen := int(data[i+1] % 33)
			i += 2
			if i+vlen > len(data) {
				vlen = len(data) - i
			}
			sub = append(sub, typ, byte(vlen>>8), byte(vlen))
			sub = append(sub, data[i:i+vlen]...)
			i += vlen
		}
		tlvLen := 1 + len(sub)
		tlv := []byte{byte(TLVTypeSRv6L3Service), byte(tlvLen >> 8), byte(tlvLen), 0}
		tlv = append(tlv, sub...)
		attr := []byte{byte(BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE | BGP_ATTR_FLAG_EXTENDED_LENGTH), byte(BGP_ATTR_TYPE_PREFIX_SID), 0, 0}
		binary.BigEndian.PutUint16(attr[2:4], uint16(len(tlv)))
		attr = append(attr, tlv...)
		err := (&PathAttributePrefixSID{}).DecodeFromBytes(attr)
		// In an SRv6 L3 Service TLV only sub-TLV type 1 (SRv6 SID Information) is assigned
		// (RFC 9252). The generator never emits type 1, so every sub-TLV here is unrecognised.
		onlyKnown := true
		for ty := range types {
			if ty != 1 {
				onlyKnown = false
			}
		}
		k := "accepted (no alarm)"
		if err != nil {
			k = fmt.Sprintf("rejected, hasUnknownSubTLV=%v | %s", !onlyKnown, num.ReplaceAllString(err.Error(), "N"))
		}
		cnt[k]++
	}
	keys := make([]string, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return cnt[keys[i]] > cnt[keys[j]] })
	fmt.Printf("REPLAYED %d files\n", len(files))
	for _, k := range keys {
		fmt.Printf("%5d  %s\n", cnt[k], k)
	}
}
