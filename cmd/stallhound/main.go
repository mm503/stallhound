// Command stallhound diagnoses intermittent per-connection transfer faults
// on a home connection, on demand: it opens parallel transfers, watches
// every connection's kernel TCP statistics, and says where the fault is.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/probe"
	runpkg "github.com/mm503/stallhound/internal/run"
	"github.com/mm503/stallhound/internal/ui"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `stallhound finds intermittent per-connection transfer faults on your connection.

Usage:
  stallhound [check] [flags] [URL | target ...]   run a check (the default)
  stallhound targets [--config FILE]              list the targets a check can use
  stallhound version

Check flags:
  -n N             connections per batch (default 8, at most 16)
  -4, -6           IPv4 or IPv6 only
  --size SIZE      bytes per connection, e.g. 5MiB (default 20MiB)
  --repeat N       batches per target (default 1)
  --every DUR      gap between repeats of one target (default 30s, at least 15s)
  --no-up          skip the upload test
  --long           add a 60 s capped-rate transfer
  --short          add many small requests, to find a few percent that are
                   delayed (40 s; 80 s with a backup line)
  --ndt7           add an M-Lab NDT test
  --no-followup    skip the automatic follow-up tests
  --no-controls    do not add a control server when targets are named
  --pcap FILE      save the captured probe packets (needs sudo or BPF access)
  --config FILE    config file (default ~/.config/stallhound/config.yaml)
  --plain          line output instead of the live view
  -y, --yes        do not ask before testing over Wi-Fi or without a server
                   that is refusing requests; go on
  -v               show every connection and the traceroutes

Exit status: 0 no fault found, 1 a fault was found, 2 an error or no batch
finished, 130 stopped by Ctrl-C or at a question with no fault found.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "check"
	if len(args) > 0 {
		switch args[0] {
		case "check", "targets", "version", "help":
			cmd, args = args[0], args[1:]
		case "-h", "--help":
			cmd = "help"
		case "--version":
			cmd = "version"
		}
	}
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, "stallhound", version)
		return 0
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "targets":
		return cmdTargets(args, stdout, stderr)
	}
	return cmdCheck(args, stdout, stderr)
}

// parseInterspersed parses flags that come before or after positional
// arguments, and returns the positional ones.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	o := runpkg.DefaultOptions()
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var (
		v4, v6, noUp, noFollow, noControls, plain, verbose, yes bool
		size, cfgPath                                           string
	)
	fs.IntVar(&o.Flows, "n", 0, "")
	fs.BoolVar(&v4, "4", false, "")
	fs.BoolVar(&v6, "6", false, "")
	fs.StringVar(&size, "size", "", "")
	fs.IntVar(&o.Repeat, "repeat", 1, "")
	fs.DurationVar(&o.Every, "every", 30*time.Second, "")
	fs.BoolVar(&noUp, "no-up", false, "")
	fs.BoolVar(&o.Long, "long", false, "")
	fs.BoolVar(&o.Short, "short", false, "")
	fs.BoolVar(&o.NDT7, "ndt7", false, "")
	fs.BoolVar(&noFollow, "no-followup", false, "")
	fs.BoolVar(&noControls, "no-controls", false, "")
	fs.StringVar(&o.Pcap, "pcap", "", "")
	fs.StringVar(&cfgPath, "config", "", "")
	fs.BoolVar(&plain, "plain", false, "")
	fs.BoolVar(&verbose, "v", false, "")
	fs.BoolVar(&yes, "y", false, "")
	fs.BoolVar(&yes, "yes", false, "")
	pos, err := parseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	o.Args, o.Upload, o.FollowUps, o.Controls = pos, !noUp, !noFollow, !noControls
	switch {
	case v4 && v6:
		fmt.Fprintln(stderr, "stallhound: -4 and -6 together mean both: leave them out")
		return 2
	case v4:
		o.Families = []string{"ipv4"}
	case v6:
		o.Families = []string{"ipv6"}
	}
	if size != "" {
		if o.Size, err = config.ParseSize(size); err != nil {
			fmt.Fprintln(stderr, "stallhound:", err)
			return 2
		}
	}
	if err := o.Validate(); err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}
	cfg, path, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}
	o.Config = cfgPath
	plan, err := runpkg.MakePlan(cfg, o)
	if err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first Ctrl-C, restore the default handling, so a second one
	// quits at once.
	context.AfterFunc(ctx, stop)
	f, isFile := stdout.(*os.File)
	tty := !plain && isFile && term.IsTerminal(int(f.Fd()))
	color := tty && os.Getenv("NO_COLOR") == ""
	var live *ui.Live
	logOut := stderr
	if tty {
		width := 100
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 40 {
			width = w
		}
		live = ui.NewLive(stdout, width, color)
		logOut = liveLog{live} // log lines on stderr would land in the middle of a redraw
	}
	logLevel := slog.LevelError + 1 // quiet: problems reach the screen as events
	if verbose {
		logLevel = slog.LevelWarn
	}
	env := probe.NewEnv(cfg, version, slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: logLevel})))
	link := probe.DetectLink(cfg)
	env.WANCapacityMbps = link.CapacityMbps
	r := &runpkg.Runner{Cfg: cfg, Env: env, Privs: probe.DetectPrivileges(), Link: link, ConfigPath: path, Opts: o}

	iface := cfg.Capture.Interface
	if iface == "" {
		iface = link.Iface
	}
	capCtx, capStop := context.WithCancel(context.Background())
	defer capStop()
	c := evidence.NewCapturer(cfg.Capture)
	if err := c.Start(capCtx, iface); err != nil {
		r.CapErr = err.Error()
	} else {
		r.Cap, env.Flows = c, c
	}

	// put prints a question and waits for the answer read gives.
	put := func(q string, read func() bool) bool {
		fmt.Fprint(stdout, q)
		return read()
	}
	if live != nil {
		env.Watch = live.Watch
		r.Sink = live
		live.Start()
		defer live.Stop()
		put = live.Ask
	} else {
		r.Sink = ui.NewPlain(stdout)
	}
	// Questions need somebody at a terminal on both ends. In a script, a
	// pipe or cron the run goes on as it always did.
	if !yes && interactive(stdout) && term.IsTerminal(int(os.Stdin.Fd())) {
		r.Ask = asker(os.Stdin, put)
	}

	rep := r.Run(ctx, plan)
	if l, ok := r.Sink.(*ui.Live); ok {
		l.Stop()
		r.Sink = nil
	}
	ui.Final(stdout, rep, color, verbose)
	return exitCode(rep)
}

// interactive reports whether w is a terminal somebody can read a question on.
func interactive(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// asker returns a run's Ask function. It puts each question with put,
// followed by " [Y/n] ", and reads the answer from in: Enter or yes goes on,
// no stops, anything else asks again. A closed input or the end of ctx
// stops.
func asker(in io.Reader, put func(question string, read func() bool) bool) func(context.Context, string) bool {
	lines := bufio.NewReader(in)
	return func(ctx context.Context, question string) bool {
		for {
			again := false
			yes := put(question+" [Y/n] ", func() bool {
				// The read cannot be cancelled, so it runs apart: after
				// Ctrl-C the process exits with it still waiting.
				type reply struct{ yes, again bool }
				got := make(chan reply, 1)
				go func() {
					line, err := lines.ReadString('\n')
					switch a := strings.ToLower(strings.TrimSpace(line)); {
					case err != nil && a == "":
						got <- reply{}
					case a == "" || a == "y" || a == "yes":
						got <- reply{yes: true}
					case a == "n" || a == "no":
						got <- reply{}
					default:
						got <- reply{again: true}
					}
				}()
				select {
				case r := <-got:
					again = r.again
					return r.yes
				case <-ctx.Done():
					return false
				}
			})
			if ctx.Err() != nil {
				return false
			}
			if !again {
				return yes
			}
		}
	}
}

// exitCode is 1 when a fault was found, even in a run cut short; else 130
// when Ctrl-C or a no at a question stopped the run; else 2 when no batch
// finished that could be assessed; else 0.
func exitCode(rep *runpkg.Report) int {
	switch {
	case rep.Result.Fault():
		return 1
	case rep.Interrupted, rep.Declined != "":
		return 130
	case rep.Assessed == 0:
		return 2
	}
	return 0
}

// liveLog hands each log line to the live view as a note, which prints it
// above the live block. slog writes one whole line per Write.
type liveLog struct{ l *ui.Live }

func (w liveLog) Write(p []byte) (int, error) {
	w.l.Event(runpkg.Note{Text: strings.TrimSuffix(string(p), "\n")})
	return len(p), nil
}

func cmdTargets(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("targets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, path, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}
	builtin := map[string]config.Target{}
	for _, t := range config.Builtin() {
		builtin[t.Name] = t
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tGROUP\tKIND\tADDRESS\tFROM")
	for _, t := range cfg.Targets {
		addr := t.URL
		if addr == "" {
			addr = t.Addr
		}
		from := "config"
		if b, ok := builtin[t.Name]; ok && b.URL == t.URL && b.Addr == t.Addr {
			from = "built-in"
		}
		when := ""
		switch t.Kind {
		case config.KindHTTPLong:
			when = " (--long)"
		case config.KindHTTPShort:
			when = " (--short)"
		case config.KindNDT7:
			when = " (--ndt7)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s%s\t%s\t%s\n", t.Name, t.Group, t.Kind, when, addr, from)
	}
	tw.Flush()
	if path != "" {
		fmt.Fprintf(stdout, "\nConfig: %s\n", path)
	}
	return 0
}
