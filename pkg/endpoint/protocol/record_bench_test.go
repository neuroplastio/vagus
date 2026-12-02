package protocol

import (
	"bytes"
	"testing"
)

func BenchmarkWriteReadRecord(b *testing.B) {
	var buf bytes.Buffer
	buf.Grow(2048)
	payload := make([]byte, 1204)
	dst := make([]byte, 2048)

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		buf.Reset()
		buf.Write([]byte{byte(len(payload) >> 8), byte(len(payload))})
		buf.Write(payload)
		got, err := readRecordInto(&buf, 65535, dst)
		if err != nil || len(got) != len(payload) {
			b.Fatal(err)
		}
	}
}
