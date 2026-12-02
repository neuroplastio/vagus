// Command vagus-stress measures how much a relay carries. It attaches its own
// connectors, opens browser sessions and QUIC routes to them through the
// relay, and raises the load in steps, measuring each one. Run it against a
// relay started for the test with -disable-per-source-limits, never a public one.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"neuroplast.io/vagus/pkg/connector"
	"neuroplast.io/vagus/pkg/connector/protocol"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "vagus-stress:", err)
		os.Exit(1)
	}
}

const usage = `usage: vagus-stress <test> -https <host> -origin <origin> [flags]

Tests:
  throughput  bytes per second through browser sessions, as sessions rise
  idle        idle browser sessions held open at once, as they rise
  open        new browser sessions per second, as the rate rises
  quic        QUIC Initials per second, then packets per second, on native routes

Run "vagus-stress <test> -h" for a test's flags.
`

// tests holds each test's unit and default steps.
var tests = map[string][2]string{
	"throughput": {"sessions", "1,4,16,64,256,1024"},
	"idle":       {"sessions held", "250,500,1000,2000,4000"},
	"open":       {"new sessions per second", "10,25,50,100,200,400,800"},
	"quic":       {"packets per second", "10000,25000,50000,100000,200000,400000"},
}

type config struct {
	test       string
	relay      string // the HTTPS host[:port], -https
	host       string // its hostname
	domain     string
	control    string
	public     string
	origin     string
	ca         string
	routes     int
	steps      []int
	hold       time.Duration
	warmup     time.Duration
	parallel   int
	stopAt     float64
	size       int
	mode       string
	quicRoutes int
	echo       bool
	watch      string
	watchPID   int
	json       bool
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || tests[args[0]][0] == "" {
		fmt.Fprint(os.Stderr, usage)
		return flag.ErrHelp
	}
	cfg := &config{test: args[0]}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.StringVar(&cfg.relay, "https", "", "the relay's HTTPS `host[:port]`, as its certificate names it")
	f.StringVar(&cfg.domain, "domain", "", "the relay's routing domain (default: the -https host)")
	f.StringVar(&cfg.control, "control", "", "the relay's control address (default: <host>:19451)")
	f.StringVar(&cfg.public, "public", "", "the relay's public QUIC address (default: <host>:443)")
	f.StringVar(&cfg.origin, "origin", "", "a page origin the relay admits, one of its -allow-origins")
	f.StringVar(&cfg.ca, "ca", "", "PEM root certificate for a relay whose certificate isn't publicly trusted")
	f.IntVar(&cfg.routes, "connectors", 0, "connectors to attach, each its own route (default: enough for the largest step, at least 8)")
	steps := f.String("steps", tests[args[0]][1], "the load at each step, in "+tests[args[0]][0])
	f.DurationVar(&cfg.hold, "measure", 20*time.Second, "how long each step is measured")
	f.DurationVar(&cfg.warmup, "warmup", 3*time.Second, "how long each step runs before it is measured")
	f.IntVar(&cfg.parallel, "parallel", 64, "sessions or tickets opened at once")
	f.Float64Var(&cfg.stopAt, "max-failure", 0.05, "stop after a step in which this fraction of attempts failed or of packets was lost")
	f.IntVar(&cfg.size, "size", 0, "bytes per write (throughput, default 16384) or per packet (quic, default 1200)")
	f.StringVar(&cfg.mode, "mode", connector.ModeStream, "the connectors' control link: stream or datagram")
	f.IntVar(&cfg.quicRoutes, "clients", 1000, "QUIC client routes to open (quic); the relay holds 1,024 in all")
	f.BoolVar(&cfg.echo, "echo", false, "send QUIC packets back to their client, so the relay carries both ways (quic)")
	f.StringVar(&cfg.watch, "ssh", "", "ssh `destination` of the relay's VM, to sample its CPU, memory and network in each step")
	f.IntVar(&cfg.watchPID, "relay-pid", 0, "the relay's process ID on the VM (default: the oldest process named vagus)")
	f.BoolVar(&cfg.json, "json", false, "print each step as a JSON object on stdout")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if cfg.relay == "" || cfg.origin == "" {
		return errors.New("-https and -origin required")
	}
	cfg.host = cfg.relay
	if h, _, err := net.SplitHostPort(cfg.relay); err == nil {
		cfg.host = h
	}
	if cfg.domain == "" {
		cfg.domain = cfg.host
	}
	if cfg.control == "" {
		cfg.control = net.JoinHostPort(cfg.host, "19451")
	}
	if cfg.public == "" {
		cfg.public = net.JoinHostPort(cfg.host, "443")
	}
	for _, s := range strings.Split(*steps, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n <= 0 {
			return fmt.Errorf("-steps: %q is not a positive number", s)
		}
		cfg.steps = append(cfg.steps, n)
	}
	largest := 0
	for _, n := range cfg.steps {
		largest = max(largest, n)
	}
	switch cfg.test {
	case "throughput", "idle":
		// One more session for the latency probe.
		if largest+1 > 4096 {
			return errors.New("-steps: the relay carries at most 4,096 sessions, one of them the probe's")
		}
		if cfg.routes == 0 {
			cfg.routes = max(8, (largest+1+protocol.MaxSessions-1)/protocol.MaxSessions)
		}
		if cfg.routes*protocol.MaxSessions < largest+1 {
			return fmt.Errorf("-connectors: %d connectors carry at most %d sessions", cfg.routes, cfg.routes*protocol.MaxSessions)
		}
	case "open", "quic":
		if cfg.routes == 0 {
			cfg.routes = 16
		}
	}
	if cfg.size == 0 {
		cfg.size = 16384
		if cfg.test == "quic" {
			cfg.size = 1200
		}
	}
	if cfg.test == "quic" && (cfg.size < 64 || cfg.size > 1400) {
		return errors.New("-size: a QUIC packet here is 64 to 1,400 bytes")
	}
	if cfg.quicRoutes <= 0 || cfg.quicRoutes > protocol.MaxRoutes {
		return fmt.Errorf("-clients: 1 to %d", protocol.MaxRoutes)
	}
	if cfg.routes > 1024 {
		return errors.New("-connectors: the relay holds at most 1,024 connectors")
	}
	if cfg.parallel <= 0 || cfg.stopAt <= 0 || cfg.hold <= 0 || cfg.warmup < 0 {
		return errors.New("-parallel, -max-failure and -measure must be positive")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var w *watch
	if cfg.watch != "" {
		var err error
		if w, err = startWatch(ctx, cfg.watch, cfg.watchPID); err != nil {
			return err
		}
	}
	r, err := newRig(ctx, cfg)
	if err != nil {
		return err
	}
	defer r.close()
	logf("%d connectors attached to %s (%s mode)", len(r.endpoints), cfg.control, cfg.mode)
	switch cfg.test {
	case "throughput":
		return r.throughput(ctx, w)
	case "idle":
		return r.holdSessions(ctx, w)
	case "open":
		return r.connect(ctx, w)
	default:
		return r.quic(ctx, w)
	}
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
