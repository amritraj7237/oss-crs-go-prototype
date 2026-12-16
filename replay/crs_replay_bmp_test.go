package bmp

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// Replays PoVs from FuzzBMPUnmasked without the library's recover(), to show the real panic.
func replayOne(data []byte) (key string) {
	typ := unmaskTypes[int(data[0])%len(unmaskTypes)]
	body := data[1:]
	m := make([]byte, BMP_HEADER_SIZE+len(body))
	m[0] = BMP_VERSION
	binary.BigEndian.PutUint32(m[1:5], uint32(len(m)))
	m[5] = typ
	copy(m[BMP_HEADER_SIZE:], body)
	_, herr := ParseBMPMessage(m)
	alarm := herr != nil && herr.Error() == "not all data bytes are available"
	defer func() {
		if r := recover(); r != nil {
			frame := ""
			pcs := make([]uintptr, 32)
			n := runtime.Callers(3, pcs)
			fr := runtime.CallersFrames(pcs[:n])
			for {
				f, more := fr.Next()
				if strings.Contains(f.File, "pkg/packet") && !strings.Contains(f.File, "_test.go") {
					frame = fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
					break
				}
				if !more {
					break
				}
			}
			bl := len(body) - BMP_PEER_HEADER_SIZE
			bucket := "body<=0"
			if bl > 0 && bl < 20 {
				bucket = "body 1-19"
			} else if bl >= 20 {
				bucket = "body>=20"
			}
			key = fmt.Sprintf("alarm=%v type=%d %s | %v | at %s", alarm, typ, bucket, r, frame)
		}
	}()
	msg := &BMPMessage{}
	if err := msg.Header.DecodeFromBytes(m); err != nil {
		return fmt.Sprintf("alarm=%v header-err %v", alarm, err)
	}
	d := m[BMP_HEADER_SIZE:msg.Header.Length]
	switch typ {
	case BMP_MSG_ROUTE_MONITORING:
		msg.Body = &BMPRouteMonitoring{}
	case BMP_MSG_STATISTICS_REPORT:
		msg.Body = &BMPStatisticsReport{}
	case BMP_MSG_PEER_DOWN_NOTIFICATION:
		msg.Body = &BMPPeerDownNotification{}
	case BMP_MSG_PEER_UP_NOTIFICATION:
		msg.Body = &BMPPeerUpNotification{}
	case BMP_MSG_ROUTE_MIRRORING:
		msg.Body = &BMPRouteMirroring{}
	}
	if err := msg.PeerHeader.DecodeFromBytes(d); err != nil {
		return fmt.Sprintf("alarm=%v peerheader-err", alarm)
	}
	d = d[BMP_PEER_HEADER_SIZE:]
	if err := msg.Body.ParseBody(msg, d); err != nil {
		return fmt.Sprintf("alarm=%v type=%d parse-err (no panic)", alarm, typ)
	}
	return fmt.Sprintf("alarm=%v type=%d ok (no panic)", alarm, typ)
}

func TestReplayBMP(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(os.Getenv("POVS"), "*"))
	if len(files) > 400 {
		files = files[:400]
	}
	cnt := map[string]int{}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if len(b) < 1 {
			continue
		}
		cnt[replayOne(b)]++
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
