package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// result is one step's measurement. Fields that don't apply to a test stay
// zero and are left out.
type result struct {
	Test     string         `json:"test"`
	Load     int            `json:"load"`
	Unit     string         `json:"unit"`
	Seconds  float64        `json:"seconds"`
	Attempts int            `json:"attempts,omitempty"`
	Failures int            `json:"failures,omitempty"`
	Reasons  map[string]int `json:"failure_reasons,omitempty"`
	// Rate is what the step achieved each second: sessions opened, sessions
	// completed or packets delivered.
	Rate float64 `json:"rate,omitempty"`
	// Sent is the packets this program sent each second.
	Sent float64 `json:"sent_per_s,omitempty"`
	// MBps is the bytes each way through sessions, or of delivered packets,
	// in MB a second.
	MBps float64 `json:"mb_per_s,omitempty"`
	// Lost is the fraction of packets sent that didn't arrive.
	Lost float64 `json:"lost,omitempty"`
	// Echoed is the fraction of packets sent that came back, with -echo.
	Echoed float64 `json:"echoed,omitempty"`
	Held   int     `json:"held,omitempty"`
	// The latency of what the test times: opening a session, a session's
	// whole life, or a ticket.
	LatencyOf string  `json:"latency_of,omitempty"`
	P50ms     float64 `json:"p50_ms,omitempty"`
	P99ms     float64 `json:"p99_ms,omitempty"`
	Maxms     float64 `json:"max_ms,omitempty"`
	// The probe's 1 KiB round trips through a session of its own, while
	// the step runs.
	RTTP50ms float64 `json:"rtt_p50_ms,omitempty"`
	RTTP99ms float64 `json:"rtt_p99_ms,omitempty"`
	// LoadCPU is this program's CPU, in percent of one core, of LoadCores.
	LoadCPU   float64  `json:"load_cpu_pct"`
	LoadCores int      `json:"load_cores"`
	Relay     *vmUsage `json:"relay_vm,omitempty"`
	Stopped   string   `json:"stopped,omitempty"`
}

var printMu sync.Mutex

func report(cfg *config, r *result) {
	printMu.Lock()
	defer printMu.Unlock()
	if cfg.json {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-10s %6d %s:", r.Test, r.Load, r.Unit)
	if r.Sent > 0 {
		fmt.Fprintf(&b, " sent=%.0f/s", r.Sent)
	}
	if r.Rate > 0 {
		fmt.Fprintf(&b, " %.0f/s", r.Rate)
	}
	if r.MBps > 0 {
		fmt.Fprintf(&b, " %.1f MB/s", r.MBps)
	}
	if r.Held > 0 {
		fmt.Fprintf(&b, " held=%d", r.Held)
	}
	if r.Lost > 0 {
		fmt.Fprintf(&b, " lost=%.2f%%", 100*r.Lost)
	}
	if r.Echoed > 0 {
		fmt.Fprintf(&b, " echoed=%.2f%%", 100*r.Echoed)
	}
	if r.LatencyOf != "" {
		fmt.Fprintf(&b, " %s p50=%.1fms p99=%.1fms max=%.1fms", r.LatencyOf, r.P50ms, r.P99ms, r.Maxms)
	}
	if r.RTTP50ms > 0 {
		fmt.Fprintf(&b, " 1KiB rtt p50=%.1fms p99=%.1fms", r.RTTP50ms, r.RTTP99ms)
	}
	if r.Attempts > 0 {
		fmt.Fprintf(&b, " failed=%d/%d", r.Failures, r.Attempts)
	}
	for _, k := range slices.Sorted(maps.Keys(r.Reasons)) {
		fmt.Fprintf(&b, " [%s ×%d]", k, r.Reasons[k])
	}
	fmt.Fprintf(&b, " | load box cpu=%.0f%% of %d00%%", r.LoadCPU, r.LoadCores)
	if v := r.Relay; v != nil {
		fmt.Fprintf(&b, " | relay cpu=%.0f%% vm cpu=%.0f%% (steal %.0f%%) of %d cores rss=%.0fMB avail=%.0fMB",
			v.ProcessCPU, v.VMCPU, v.StealCPU, v.Cores, v.RSSMB, v.AvailableMB)
		if v.FDs >= 0 {
			fmt.Fprintf(&b, " fds=%d", v.FDs)
		}
		fmt.Fprintf(&b, " nic rx=%.0fMbit/%.0fkpps tx=%.0fMbit/%.0fkpps", v.RxMbit, v.RxKpps, v.TxMbit, v.TxKpps)
		if v.UDPErrors > 0 || v.UDPBufferDrops > 0 {
			fmt.Fprintf(&b, " udp errors=%d buffer drops=%d", v.UDPErrors, v.UDPBufferDrops)
		}
	}
	if r.Stopped != "" {
		fmt.Fprintf(&b, "\n  stopped: %s", r.Stopped)
	}
	fmt.Fprintln(os.Stderr, b.String())
}

// latencies collects durations, keeping at most a fixed number, chosen
// evenly once there are more.
type latencies struct {
	mu   sync.Mutex
	all  []time.Duration
	seen int
}

const maxLatencies = 100000

func (l *latencies) add(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen++
	if len(l.all) < maxLatencies {
		l.all = append(l.all, d)
	} else if i := rand.IntN(l.seen); i < maxLatencies {
		l.all[i] = d
	}
}

func (l *latencies) take() []time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	all := l.all
	l.all, l.seen = nil, 0
	return all
}

// fill sets the result's percentiles from durations.
func fill(r *result, of string, d []time.Duration) {
	if len(d) == 0 {
		return
	}
	slices.Sort(d)
	ms := func(q float64) float64 {
		return float64(d[min(len(d)-1, int(q*float64(len(d))))]) / float64(time.Millisecond)
	}
	r.LatencyOf, r.P50ms, r.P99ms, r.Maxms = of, ms(0.5), ms(0.99), float64(d[len(d)-1])/float64(time.Millisecond)
}

// fillRTT sets the result's round trips from the probe's.
func fillRTT(r *result, d []time.Duration) {
	var p result
	fill(&p, "", d)
	r.RTTP50ms, r.RTTP99ms = p.P50ms, p.P99ms
}

// reasons counts why attempts failed.
type reasons struct {
	mu sync.Mutex
	m  map[string]int
	n  int
}

func (r *reasons) add(why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]int{}
	}
	r.m[why]++
	r.n++
}

func (r *reasons) take() (map[string]int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, n := r.m, r.n
	r.m, r.n = nil, 0
	return m, n
}

// span is a measured window: its start, and this program's CPU time then.
type span struct {
	start time.Time
	cpu   time.Duration
}

func begin() span { return span{start: time.Now(), cpu: cpuTime()} }

// end fills the result's duration, this program's CPU and the relay VM's
// usage over the window.
func (s span) end(r *result, w *watch) {
	now := time.Now()
	dt := now.Sub(s.start)
	r.Seconds = dt.Seconds()
	r.LoadCPU = 100 * float64(cpuTime()-s.cpu) / float64(dt)
	r.LoadCores = numCPU()
	if w != nil {
		r.Relay = w.between(s.start, now)
	}
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
