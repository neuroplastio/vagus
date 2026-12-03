package main

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sampler runs on the relay's VM, over ssh, and prints a line a second: the
// relay process's CPU ticks, resident memory and open files, the VM's busy
// and idle CPU ticks and the share stolen by its hypervisor, its available
// memory, its network counters outside loopback, and its UDP receive errors.
const sampler = `pid=%d
[ "$pid" = 0 ] && pid=$(pgrep -o -x vagus)
[ -z "$pid" ] && { echo "error=no process named vagus"; exit 1; }
hz=$(getconf CLK_TCK); n=$(nproc)
while kill -0 "$pid" 2>/dev/null; do
  fds=$(ls /proc/$pid/fd 2>/dev/null | wc -l)
  [ -r /proc/$pid/fd ] || fds=-1
  echo "hz=$hz cores=$n proc=$(awk '{print $14+$15}' /proc/$pid/stat) rss=$(awk '/^VmRSS/{print $2}' /proc/$pid/status) fds=$fds" \
    "cpu=$(awk '/^cpu /{print $2+$3+$4+$7+$8+$9","$5+$6","$9}' /proc/stat)" \
    "avail=$(awk '/^MemAvailable/{print $2}' /proc/meminfo)" \
    "net=$(awk 'NR>2{gsub(":"," "); if($1!="lo"){rb+=$2;rp+=$3;tb+=$10;tp+=$11}} END{printf "%%.0f,%%.0f,%%.0f,%%.0f", rb,rp,tb,tp}' /proc/net/dev)" \
    "udp=$(awk '/^Udp:/{n++; if(n==2) print $4","$6}' /proc/net/snmp)"
  sleep 1
done
echo "error=the relay process ended"
`

type sample struct {
	at                     time.Time
	hz, cores              float64
	proc, rssKB, fds       float64
	busy, idle, steal      float64
	availKB                float64
	rxB, rxP, txB, txP     float64
	udpErrors, udpBufDrops float64
}

// vmUsage is the relay VM's use over a window.
type vmUsage struct {
	// ProcessCPU is the relay's CPU in percent of one core, VMCPU the
	// whole VM's busy time in percent of all of its cores, and StealCPU the
	// part of VMCPU its hypervisor took, as when a burstable VM is out of
	// credits.
	ProcessCPU float64 `json:"process_cpu_pct"`
	VMCPU      float64 `json:"vm_cpu_pct"`
	StealCPU   float64 `json:"steal_cpu_pct"`
	Cores      int     `json:"cores"`
	RSSMB      float64 `json:"rss_mb"`
	// AvailableMB is the VM's memory still available at the window's end.
	AvailableMB float64 `json:"available_mb"`
	// FDs is the relay's open files, -1 when the ssh user can't see them.
	FDs            int     `json:"fds"`
	RxMbit         float64 `json:"rx_mbit_per_s"`
	TxMbit         float64 `json:"tx_mbit_per_s"`
	RxKpps         float64 `json:"rx_kpps"`
	TxKpps         float64 `json:"tx_kpps"`
	UDPErrors      int     `json:"udp_in_errors"`
	UDPBufferDrops int     `json:"udp_rcvbuf_errors"`
}

type watch struct {
	mu      sync.Mutex
	samples []sample
	err     string
}

func startWatch(ctx context.Context, destination string, pid int) (*watch, error) {
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-T", destination, "sh", "-s")
	cmd.Stdin = strings.NewReader(fmt.Sprintf(sampler, pid))
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := &watch{}
	first := make(chan string, 1)
	go func() {
		defer func() { _ = cmd.Wait() }()
		sc := bufio.NewScanner(out)
		reported := false
		for sc.Scan() {
			s, problem := parseSample(sc.Text())
			if !reported {
				reported = true
				first <- problem
			}
			w.mu.Lock()
			if problem != "" {
				w.err = problem
			} else {
				w.samples = append(w.samples, s)
				if len(w.samples) > 4*3600 {
					w.samples = append(w.samples[:0], w.samples[len(w.samples)/2:]...)
				}
			}
			w.mu.Unlock()
			if problem != "" && !strings.HasPrefix(problem, "unreadable") {
				logf("-ssh: %s", problem)
			}
		}
		if !reported {
			first <- "ssh ended without a sample"
		}
	}()
	select {
	case problem := <-first:
		if problem != "" {
			return nil, fmt.Errorf("-ssh %s: %s", destination, problem)
		}
	case <-time.After(20 * time.Second):
		return nil, fmt.Errorf("-ssh %s: no sample in 20 seconds", destination)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return w, nil
}

func parseSample(line string) (sample, string) {
	s := sample{at: time.Now()}
	for _, field := range strings.Fields(line) {
		k, v, _ := strings.Cut(field, "=")
		if k == "error" {
			return s, strings.TrimPrefix(line, "error=")
		}
		var nums []float64
		for _, part := range strings.Split(v, ",") {
			n, err := strconv.ParseFloat(part, 64)
			if err != nil {
				return s, "unreadable sample: " + line
			}
			nums = append(nums, n)
		}
		want := map[string]int{"cpu": 3, "net": 4, "udp": 2}[k]
		if want == 0 {
			want = 1
		}
		if len(nums) != want {
			return s, "unreadable sample: " + line
		}
		switch k {
		case "hz":
			s.hz = nums[0]
		case "cores":
			s.cores = nums[0]
		case "proc":
			s.proc = nums[0]
		case "rss":
			s.rssKB = nums[0]
		case "avail":
			s.availKB = nums[0]
		case "fds":
			s.fds = nums[0]
		case "cpu":
			s.busy, s.idle, s.steal = nums[0], nums[1], nums[2]
		case "net":
			s.rxB, s.rxP, s.txB, s.txP = nums[0], nums[1], nums[2], nums[3]
		case "udp":
			s.udpErrors, s.udpBufDrops = nums[0], nums[1]
		}
	}
	if s.hz == 0 || s.cores == 0 {
		return s, "unreadable sample: " + line
	}
	return s, ""
}

// between is the VM's use from the last sample before start, or else the
// first after it, to the last at or before end, nil without two. Starting
// before start keeps a burst at the window's start, such as dropped
// packets, in it.
func (w *watch) between(start, end time.Time) *vmUsage {
	w.mu.Lock()
	defer w.mu.Unlock()
	var a, b *sample
	for i := range w.samples {
		s := &w.samples[i]
		if s.at.After(end) {
			break
		}
		if s.at.Before(start) || a == nil {
			a = s
		}
		b = s
	}
	if a == nil || a == b {
		return nil
	}
	dt := b.at.Sub(a.at).Seconds()
	v := &vmUsage{
		ProcessCPU:     100 * (b.proc - a.proc) / b.hz / dt,
		Cores:          int(b.cores),
		RSSMB:          b.rssKB / 1024,
		AvailableMB:    b.availKB / 1024,
		FDs:            int(b.fds),
		RxMbit:         (b.rxB - a.rxB) * 8 / dt / 1e6,
		TxMbit:         (b.txB - a.txB) * 8 / dt / 1e6,
		RxKpps:         (b.rxP - a.rxP) / dt / 1e3,
		TxKpps:         (b.txP - a.txP) / dt / 1e3,
		UDPErrors:      int(b.udpErrors - a.udpErrors),
		UDPBufferDrops: int(b.udpBufDrops - a.udpBufDrops),
	}
	if total := (b.busy - a.busy) + (b.idle - a.idle); total > 0 {
		v.VMCPU = 100 * (b.busy - a.busy) / total
		v.StealCPU = 100 * (b.steal - a.steal) / total
	}
	return v
}

func numCPU() int { return runtime.NumCPU() }
