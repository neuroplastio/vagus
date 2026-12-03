package relay

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
)

// chunks reads its chunks one per Read, as a stream returns what has
// arrived, splitting a chunk only when it doesn't fit.
type chunks struct {
	queued [][]byte
	end    error
}

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.queued) == 0 {
		return 0, c.end
	}
	n := copy(p, c.queued[0])
	if c.queued[0] = c.queued[0][n:]; len(c.queued[0]) == 0 {
		c.queued = c.queued[1:]
	}
	return n, nil
}

func TestForward(t *testing.T) {
	big := bytes.Repeat([]byte("abcdefgh"), (sessionWait+5000)/8)
	huge := bytes.Repeat([]byte{7}, sessionBuffer+sessionWait)
	exact := bytes.Repeat([]byte{9}, sessionWait)
	for _, tc := range []struct {
		name   string
		in     [][]byte
		writes []int
	}{
		{"small", [][]byte{[]byte("hi"), []byte("there")}, []int{2, 5}},
		{"larger than the wait buffer", [][]byte{big}, []int{len(big)}},
		{"larger than the pooled buffer", [][]byte{huge}, []int{sessionBuffer, sessionWait}},
		{"exactly the wait buffer", [][]byte{exact, []byte("x")}, []int{sessionWait + 1}},
		{"exactly the wait buffer, then the end", [][]byte{exact}, []int{sessionWait}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got bytes.Buffer
			var sizes []int
			err := forward(&chunks{queued: slices.Clone(tc.in), end: io.EOF}, func(b []byte) error {
				sizes = append(sizes, len(b))
				got.Write(b)
				return nil
			})
			if !errors.Is(err, io.EOF) {
				t.Fatalf("forward = %v, want EOF", err)
			}
			if want := bytes.Join(tc.in, nil); !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("forwarded %d bytes, want the %d read", got.Len(), len(want))
			}
			if !slices.Equal(sizes, tc.writes) {
				t.Fatalf("writes of %v bytes, want %v", sizes, tc.writes)
			}
		})
	}
}

func TestForwardStopsAtAFailedWrite(t *testing.T) {
	failed := errors.New("page gone")
	for _, in := range [][]byte{[]byte("hi"), bytes.Repeat([]byte{1}, sessionWait+1)} {
		calls := 0
		err := forward(&chunks{queued: [][]byte{in, in}, end: io.EOF}, func([]byte) error {
			calls++
			return failed
		})
		if !errors.Is(err, failed) || calls != 1 {
			t.Fatalf("forward = %v after %d writes, want the write's error after one", err, calls)
		}
	}
}
