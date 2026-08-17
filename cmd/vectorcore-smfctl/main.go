package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	smfconfig "vectorcore-upf/internal/config/smf"
	upfconfig "vectorcore-upf/internal/config/upf"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

type commandError struct {
	code int
	err  error
}

func (e commandError) Error() string { return e.err.Error() }

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var ce commandError
		if errors.As(err, &ce) {
			fmt.Fprintln(os.Stderr, ce.err)
			os.Exit(ce.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vectorcore-smfctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("v", false, "print version and exit")
	smfAPI := fs.String("smf-api", "http://127.0.0.1:8080", "SMF API base URL")
	upfAPI := fs.String("upf-api", "http://127.0.0.1:8081", "UPF API base URL")
	timeout := fs.Duration("timeout", 5*time.Second, "HTTP request timeout")
	fs.Usage = func() { usage(stderr, fs) }
	if err := fs.Parse(args); err != nil {
		return commandError{code: 2, err: err}
	}
	if *showVersion {
		fmt.Fprintf(stdout, "VectorCore smfctl %s\nbuild_date: %s\ngo: %s\n", version, buildDate, runtime.Version())
		return nil
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return commandError{code: 2, err: fmt.Errorf("missing command")}
	}

	c := &ctl{
		stdout: stdout,
		stderr: stderr,
		smfAPI: strings.TrimRight(*smfAPI, "/"),
		upfAPI: strings.TrimRight(*upfAPI, "/"),
		client: &http.Client{Timeout: *timeout},
	}
	switch fs.Arg(0) {
	case "validate":
		return c.validate(fs.Args()[1:])
	case "dry-run":
		return c.validate(fs.Args()[1:])
	case "health":
		if err := c.fetch("SMF health", c.smfAPI, "/health"); err != nil {
			return err
		}
		fmt.Fprintln(c.stdout)
		return c.fetch("UPF health", c.upfAPI, "/health")
	default:
		fs.Usage()
		return commandError{code: 2, err: fmt.Errorf("unknown command %q", fs.Arg(0))}
	}
}

type ctl struct {
	stdout io.Writer
	stderr io.Writer
	smfAPI string
	upfAPI string
	client *http.Client
}

func usage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, "Usage: vectorcore-smfctl [flags] <command> [args]\n\n")
	fmt.Fprintf(w, "Commands:\n")
	fmt.Fprintf(w, "  validate   Validate SMF and/or UPF config files\n")
	fmt.Fprintf(w, "  dry-run    Alias for validate; no sockets or BPF hooks are opened\n")
	fmt.Fprintf(w, "  health     Show SMF and UPF health\n")
	fmt.Fprintf(w, "\nValidate examples:\n")
	fmt.Fprintf(w, "  vectorcore-smfctl validate -smf configs/smf.yaml -upf configs/upf.yaml\n")
	fmt.Fprintf(w, "\nFlags:\n")
	fs.PrintDefaults()
}

func (c *ctl) validate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	smfPath := fs.String("smf", "", "SMF config path")
	upfPath := fs.String("upf", "", "UPF config path")
	if err := fs.Parse(args); err != nil {
		return commandError{code: 2, err: err}
	}
	if *smfPath == "" && *upfPath == "" {
		return commandError{code: 2, err: fmt.Errorf("validate requires -smf and/or -upf")}
	}
	if *smfPath != "" {
		cfg, err := smfconfig.Load(*smfPath)
		if err != nil {
			return fmt.Errorf("SMF config invalid: %w", err)
		}
		fmt.Fprintf(c.stdout, "SMF config valid: %s\n", *smfPath)
		fmt.Fprintf(c.stdout, "  node_id=%s api=%s metrics=%s\n", cfg.SMF.NodeID, cfg.API.Listen, cfg.Metrics.Listen)
	}
	if *upfPath != "" {
		cfg, err := upfconfig.Load(*upfPath)
		if err != nil {
			return fmt.Errorf("UPF config invalid: %w", err)
		}
		fmt.Fprintf(c.stdout, "UPF config valid: %s\n", *upfPath)
		fmt.Fprintf(c.stdout, "  node_id=%s api=%s metrics=%s\n", cfg.UPF.NodeID, cfg.API.Listen, cfg.Metrics.Listen)
	}
	return nil
}

func (c *ctl) fetch(title, base, path string) error {
	body, err := c.get(base, path)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "%s\n", title)
	return prettyPrint(c.stdout, body)
}

func (c *ctl) get(base, path string) ([]byte, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("invalid API URL %q: %w", base, err)
	}
	ref, _ := url.Parse(path)
	full := u.ResolveReference(ref).String()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, full, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", full, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", full, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("GET %s: status %s: %s", full, resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func prettyPrint(w io.Writer, body []byte) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		_, writeErr := w.Write(body)
		return writeErr
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
