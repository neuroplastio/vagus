package main

import (
	"math"
	"testing"
	"time"
)

func TestSamples(t *testing.T) {
	a, problem := parseSample("hz=100 cores=4 proc=1000 rss=20480 fds=12 cpu=5000,15000,100 avail=102400 net=1000000,1000,2000000,2000 udp=3,1")
	if problem != "" {
		t.Fatal(problem)
	}
	b, problem := parseSample("hz=100 cores=4 proc=1150 rss=40960 fds=-1 cpu=5200,15200,140 avail=51200 net=126000000,101000,252000000,202000 udp=5,4")
	if problem != "" {
		t.Fatal(problem)
	}
	start := time.Now()
	a.at, b.at = start, start.Add(2*time.Second)
	w := &watch{samples: []sample{a, b}}
	v := w.between(start, start.Add(3*time.Second))
	near := func(got, want float64) bool { return math.Abs(got-want) < 1e-9 }
	if v == nil || !near(v.ProcessCPU, 75) || !near(v.VMCPU, 50) || !near(v.StealCPU, 10) || !near(v.AvailableMB, 50) || v.Cores != 4 || !near(v.RSSMB, 40) || v.FDs != -1 ||
		!near(v.RxMbit, 500) || !near(v.TxMbit, 1000) || !near(v.RxKpps, 50) || !near(v.TxKpps, 100) || v.UDPErrors != 2 || v.UDPBufferDrops != 3 {
		t.Fatalf("%+v", v)
	}
	if v := w.between(start.Add(time.Second), start.Add(3*time.Second)); v == nil || v.UDPBufferDrops != 3 {
		t.Fatalf("a window lost the sample before its start: %+v", v)
	}
	if w.between(start.Add(3*time.Second), start.Add(4*time.Second)) != nil {
		t.Fatal("a window with one sample measured something")
	}
	for _, line := range []string{"hz=100 cores=4 cpu=1", "hz=x cores=4", "cores=4", "error=no process named vagus"} {
		if _, problem := parseSample(line); problem == "" {
			t.Fatalf("%q parsed", line)
		}
	}
}
