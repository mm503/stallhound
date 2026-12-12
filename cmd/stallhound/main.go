// Command stallhound is a home WAN transfer diagnostics agent.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mm503/stallhound/internal/agent"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/diagnose"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.5.0-dev"

const usage = `stallhound catches intermittent per-connection transfer faults on a home WAN.

Usage:
  stallhound run      [-config FILE]                 run the agent
  stallhound validate [-config FILE]                 check the configuration and every target, then exit
  stallhound status   [-addr URL]                    show the running agent's last-hour summary
  stallhound capture  -target NAME [-addr URL]       run a batch now and capture an evidence bundle
  stallhound mark     EVENT [-addr URL]              record shaper_disabled, shaper_enabled or failover
  stallhound report   [-config FILE] [-since 7d] [-out FILE] [-pdf] [-gateway-host HOST] [PATH...]
                                                     write the ISP report from recorded data
  stallhound replay   [-config FILE] PATH...         run recorded data through the diagnosis engine
  stallhound version

The default configuration file is /etc/stallhound/config.yaml.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args, false)
	case "validate":
		err = cmdRun(args, true)
	case "status":
		err = cmdAPI(args, http.MethodGet, "/api/status", "")
	case "capture":
		err = cmdAPI(args, http.MethodPost, "/api/capture", "target")
	case "mark":
		err = cmdMark(args)
	case "report":
		err = cmdReport(args)
	case "replay":
		err = cmdReplay(args)
	case "version", "-v", "--version":
		fmt.Println("stallhound", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "stallhound:", err)
		os.Exit(1)
	}
}

const defaultConfig = "/etc/stallhound/config.yaml"

func cmdRun(args []string, validateOnly bool) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "configuration file")
	debug := fs.Bool("debug", false, "verbose logging")
	fs.Parse(args)
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := agent.New(cfg, version, log)
	if err != nil {
		return err
	}
	if validateOnly {
		n := a.Validate(ctx)
		fmt.Printf("%d of %d targets usable\n", n, len(cfg.Targets))
		if n < len(cfg.Targets) {
			return fmt.Errorf("some targets failed validation")
		}
		return nil
	}
	log.Info("stallhound starting", "version", version, "host", cfg.HostLabel, "targets", len(cfg.Targets), "data_dir", cfg.DataDir)
	return a.Run(ctx)
}

func cmdAPI(args []string, method, path, param string) error {
	fs := flag.NewFlagSet(path, flag.ExitOnError)
	addr := fs.String("addr", "http://127.0.0.1:9799", "address of the running agent")
	var value *string
	if param != "" {
		value = fs.String(param, "", param+" name")
	}
	fs.Parse(args)
	u := strings.TrimRight(*addr, "/") + path
	if value != nil {
		if *value == "" {
			return fmt.Errorf("-%s is required", param)
		}
		u += "?" + url.Values{param: {*value}}.Encode()
	}
	return call(method, u)
}

func cmdMark(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: stallhound mark shaper_disabled|shaper_enabled|failover [-addr URL]")
	}
	fs := flag.NewFlagSet("mark", flag.ExitOnError)
	addr := fs.String("addr", "http://127.0.0.1:9799", "address of the running agent")
	fs.Parse(args[1:])
	return call(http.MethodPost, strings.TrimRight(*addr, "/")+"/api/mark?"+url.Values{"event": {args[0]}}.Encode())
}

func call(method, u string) error {
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return fmt.Errorf("is the agent running? %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var v any
	if json.Unmarshal(body, &v) == nil {
		body, _ = json.MarshalIndent(v, "", "  ")
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

// loadData reads records from the given paths, or from the configured
// records directory when none are given.
func loadData(cfgPath string, paths []string, since time.Time) (*config.Config, []record.Conn, []record.Obs, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if len(paths) == 0 {
			return nil, nil, nil, err
		}
		cfg = config.Default() // records given explicitly: defaults are enough
	}
	if len(paths) == 0 {
		paths = []string{cfg.RecordsDir()}
	}
	conns, obs, err := record.Read(paths, since, time.Time{})
	return cfg, conns, obs, err
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig, "configuration file")
	since := fs.String("since", "7d", "how far back to report")
	out := fs.String("out", "", "write the report to this file instead of standard output")
	pdf := fs.Bool("pdf", false, "also write a PDF next to -out (needs pandoc)")
	host := fs.String("host", "", "probe host to report on (default: the one with the most records)")
	gw := fs.String("gateway-host", "", "label of a probe host connected directly to the ISP gateway")
	fs.Parse(args)
	d, err := config.ParseDuration(*since)
	if err != nil {
		return err
	}
	cfg, conns, obs, err := loadData(*cfgPath, fs.Args(), time.Now().Add(-d))
	if err != nil {
		return err
	}
	if len(conns) == 0 {
		return fmt.Errorf("no records in the last %s", *since)
	}
	md := report.Build(conns, obs, cfg.Classify, report.Options{Host: *host, GatewayHost: *gw})
	if *out == "" {
		if *pdf {
			return fmt.Errorf("-pdf needs -out")
		}
		fmt.Print(md)
		return nil
	}
	if err := os.WriteFile(*out, []byte(md), 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", *out)
	if *pdf {
		if _, err := exec.LookPath("pandoc"); err != nil {
			return fmt.Errorf("-pdf needs pandoc on the PATH; the Markdown report was written")
		}
		target := strings.TrimSuffix(*out, ".md") + ".pdf"
		if b, err := exec.Command("pandoc", *out, "-o", target).CombinedOutput(); err != nil {
			return fmt.Errorf("pandoc: %v: %s", err, strings.TrimSpace(string(b)))
		}
		fmt.Println("wrote", target)
	}
	return nil
}

func cmdReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig, "configuration file")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: stallhound replay PATH...")
	}
	cfg, conns, obs, err := loadData(*cfgPath, fs.Args(), time.Time{})
	if err != nil {
		return err
	}
	if len(conns) == 0 {
		return fmt.Errorf("no connection records found")
	}
	trs, eng := diagnose.Replay(conns[0].Host, cfg.Classify, conns, obs)
	fmt.Printf("%d connections, %d observations\n", len(conns), len(obs))
	for _, tr := range trs {
		e := tr.Episode
		at := e.Start
		if e.State == "close" {
			at = e.End
		}
		fmt.Printf("\n%s  episode %s  %s\n", at.Format("2006-01-02 15:04:05"), e.State, e.ID)
		fmt.Printf("  pattern %d: %s\n  segment: %s\n  confidence: %s\n", e.Pattern, e.Name, e.Segment, e.Confidence)
		for _, ev := range e.Evidence {
			fmt.Println("  -", ev)
		}
	}
	if len(trs) == 0 {
		fmt.Println("no episodes")
	}
	if n := len(eng.Active()); n > 0 {
		fmt.Printf("\n%d episode(s) still open at the end of the data\n", n)
	}
	return nil
}
