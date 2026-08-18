package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"

	"context"
	"os/signal"
	"syscall"
	"time"

	"vectorcore-upf/internal/api"
	smfconfig "vectorcore-upf/internal/config/smf"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/log"
	"vectorcore-upf/internal/metrics"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/ippool"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/smf/recovery"
	"vectorcore-upf/internal/smf/s5c"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

func main() {
	var cfgPath string
	var debug bool
	var validateOnly bool
	var showVersion bool

	flag.StringVar(&cfgPath, "c", smfconfig.DefaultPath, "path to SMF YAML config")
	flag.BoolVar(&debug, "d", false, "enable debug console logging")
	flag.BoolVar(&validateOnly, "validate", false, "load and validate config, then exit")
	flag.BoolVar(&showVersion, "v", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("VectorCore SMF %s\nbuild_date: %s\ngo: %s\n", version, buildDate, runtime.Version())
		return
	}

	fmt.Fprintf(os.Stdout, "Starting VectorCore SMF %s\n", version)

	cfg, err := smfconfig.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VectorCore SMF: %v\n", err)
		os.Exit(1)
	}
	if validateOnly {
		fmt.Printf("config valid: %s\n", cfgPath)
		return
	}

	logger, err := log.New(log.Config{Level: cfg.Logging.Level, File: cfg.Logging.File}, debug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VectorCore SMF: %v\n", err)
		os.Exit(1)
	}
	defer logger.Close() //nolint:errcheck

	logger.Info("VectorCore SMF starting",
		"node_id", cfg.SMF.NodeID,
		"mcc", cfg.SMF.PLMN.MCC,
		"mnc", cfg.SMF.PLMN.MNC,
		"version", version,
		"build_date", buildDate,
		"config", cfgPath,
		"api", cfg.API.Listen,
		"metrics", cfg.Metrics.Listen,
	)

	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		sig := <-sigCh
		logger.Info("VectorCore SMF shutdown requested", "signal", sig.String())
		cancel()
	}()

	metricsSrv := metrics.NewServer(cfg.Metrics.Listen, logger.Logger)
	if err := metricsSrv.Start(ctx); err != nil {
		logger.Error("metrics server failed to start", "error", err)
		os.Exit(1)
	}

	apiSrv := api.NewServer(cfg.API.Listen, api.BuildInfo{Component: "SMF", Version: version, BuildDate: buildDate}, logger.Logger)
	if err := apiSrv.Start(ctx); err != nil {
		logger.Error("API server failed to start", "error", err)
		os.Exit(1)
	}

	// Recovery counter persistence per TS 29.274 Rel-15 §7.1.1/§7.1.2: the
	// counter must increment on each restart so peers detect context loss.
	stateDir := cfg.SMF.StateDir
	if stateDir == "" {
		stateDir = "/var/lib/vectorcore-upf"
	}
	counterPath := filepath.Join(stateDir, "recovery.counter")
	rc, err := recovery.LoadOrInit(counterPath)
	if err != nil {
		logger.Warn("SMF: recovery counter not persisted; restarts may be invisible to peers",
			"error", err, "path", counterPath)
		rc = recovery.New(0)
	}

	controlIP, err := netip.ParseAddr(cfg.SMF.ControlPlaneIP)
	if err != nil {
		logger.Error("SMF: invalid smf.control_plane_ip", "value", cfg.SMF.ControlPlaneIP, "error", err)
		os.Exit(1)
	}

	// APN profiles (rule C2: the SMF owns APN config, unlike the
	// APN-agnostic SGW). Config validation already guarantees at least
	// one entry with a valid IPv4 CIDR.
	apns := make(map[string]*s5c.APN, len(cfg.APNs))
	for _, a := range cfg.APNs {
		pool, err := ippool.New(a.IPv4Pool)
		if err != nil {
			logger.Error("SMF: failed to create APN IPv4 pool", "apn", a.Name, "cidr", a.IPv4Pool, "error", err)
			os.Exit(1)
		}
		dns := make([]netip.Addr, 0, len(a.DNS))
		for _, d := range a.DNS {
			// Config validation already guarantees each entry parses as
			// a valid IPv4 address.
			dns = append(dns, netip.MustParseAddr(d))
		}
		apns[a.Name] = &s5c.APN{
			Name: a.Name, Pool: pool, NetworkInstance: a.NetworkInstanceOrName(),
			DNS: dns, MTU: uint16(a.MTU),
		}
	}

	// PFCP client toward the UPF (Stage A Phase 3) — replaces Phase 2's
	// dataplane.StubProvisioner per rule C21.
	pfcpClient, err := pfcpclient.New(cfg.PFCP.Listen, cfg.PFCP.Timers.T1ResponseSeconds, cfg.PFCP.Timers.N1Requests, controlIP, cfg.PFCP.UPFAddr, logger.Logger)
	if err != nil {
		logger.Error("PFCP client failed to start", "error", err)
		os.Exit(1)
	}
	// C9: Serve loop must be running before any outbound Send() calls
	// (Associate/Heartbeat/EstablishSession/DeleteSession) can receive a
	// response.
	go func() {
		if err := pfcpClient.Serve(ctx); err != nil {
			logger.Error("PFCP client serve error", "error", err)
		}
	}()
	if err := pfcpClient.Associate(ctx); err != nil {
		// Non-fatal: Create Session Request will fail per-request via
		// dataplane.PFCPProvisioner.Provision (which checks
		// pfcpClient.Associated() up front) until association succeeds —
		// see internal/smf/pfcpclient.EstablishSession. The UPF may simply
		// not be up yet at SMF startup.
		logger.Warn("PFCP: initial Association Setup failed; will retry on heartbeat", "upf", cfg.PFCP.UPFAddr, "error", err)
	}
	go pfcpClient.RunHeartbeat(ctx, time.Duration(cfg.PFCP.Heartbeat.IntervalSeconds)*time.Second)
	dp := dataplane.NewPFCPProvisioner(pfcpClient)

	// GTPv2-C S5/S8-C access front-end (the role TS 29.274 calls PGW-C
	// toward an LTE SGW). Stage A Phase 1 (Echo) and Phase 2
	// (Create/Modify/Delete Session) both live here. PFCP and the
	// XDP/eBPF dataplane are added by their respective phases per
	// CLAUDE.md.
	s5cConn, err := transport.Listen(cfg.GTPC.S5C.Listen, cfg.GTPC.S5C.Timers.T3ResponseSeconds, cfg.GTPC.S5C.Timers.N3Requests, logger.Logger)
	if err != nil {
		logger.Error("S5/S8-C listener failed to start", "error", err)
		os.Exit(1)
	}
	if cfg.QoS.OuterMarking.GTPC.Enabled {
		if err := s5cConn.SetDSCP(uint8(cfg.QoS.OuterMarking.GTPC.DSCP)); err != nil {
			logger.Error("S5/S8-C QoS outer marking failed", "error", err)
			os.Exit(1)
		}
	}
	s5cHandler := s5c.New(apns, controlIP, rc, dp, logger.Logger)
	s5cConn.SetHandler(s5cHandler.Handle)
	// C9: Serve loop must be running before any outbound Send() calls
	// reach this Conn. This phase never calls Send on s5cConn (inbound
	// request handling only), but starting Serve here keeps the liveness
	// invariant true from the moment the listener exists.
	go func() {
		if err := s5cConn.Serve(ctx); err != nil {
			logger.Error("S5/S8-C serve error", "error", err)
		}
	}()

	logger.Info("VectorCore SMF ready",
		"api", cfg.API.Listen,
		"metrics", cfg.Metrics.Listen,
		"s5c", cfg.GTPC.S5C.Listen,
		"recovery_counter", rc.Value(),
		"apns", len(apns),
	)

	<-ctx.Done()

	shutdownTimeout := time.Duration(cfg.Shutdown.TimeoutSeconds) * time.Second
	logger.Info("VectorCore SMF shutting down", "timeout", shutdownTimeout)

	waitComponent(logger, "s5c", shutdownTimeout, s5cConn.Close)
	waitComponent(logger, "pfcp", shutdownTimeout, pfcpClient.Close)
	waitComponent(logger, "api", shutdownTimeout, apiSrv.Stop)
	waitComponent(logger, "metrics", shutdownTimeout, metricsSrv.Stop)

	logger.Info("VectorCore SMF stopped")
}

func waitComponent(logger *log.Logger, component string, timeout time.Duration, stop func() error) {
	done := make(chan error, 1)
	go func() { done <- stop() }()
	select {
	case err := <-done:
		if err != nil {
			logger.Warn("shutdown component failed", "component", component, "error", err)
		}
	case <-time.After(timeout):
		logger.Error("shutdown timeout", "component", component, "waited", timeout)
	}
}
