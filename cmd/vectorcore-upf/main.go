package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"net/netip"

	"vectorcore-upf/internal/api"
	upfconfig "vectorcore-upf/internal/config/upf"
	"vectorcore-upf/internal/dataplane/bpf"
	"vectorcore-upf/internal/log"
	"vectorcore-upf/internal/metrics"
	"vectorcore-upf/internal/pfcp/transport"
	"vectorcore-upf/internal/upf/enrichrunner"
	upfmetrics "vectorcore-upf/internal/upf/metrics"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// pfcpSessionSource adapts a live *pfcpserver.Server into
// enrichrunner.SessionSource (Stage F Phase 14c) — pfcpserver.Server.All()
// already returns deep copies per session (see that method's doc comment),
// so this adapter never exposes enrichrunner to live, concurrently-mutated
// PFCP state, matching SessionSource's own doc comment in
// internal/upf/enrichrunner/farlookup.go.
type pfcpSessionSource struct {
	srv *pfcpserver.Server
}

func (s pfcpSessionSource) All() []enrichrunner.SessionView {
	sessions := s.srv.All()
	out := make([]enrichrunner.SessionView, 0, len(sessions))
	for _, sess := range sessions {
		pdrs := make(map[uint16]enrichrunner.PDRView, len(sess.PDRs))
		for id, pdr := range sess.PDRs {
			pdrs[id] = enrichrunner.PDRView{LocalTEID: pdr.LocalTEID, FARID: pdr.FARID}
		}
		fars := make(map[uint32]enrichrunner.FARView, len(sess.FARs))
		for id, far := range sess.FARs {
			fars[id] = enrichrunner.FARView{
				HasHeaderEnrichment: far.HasHeaderEnrichment,
				HeaderName:          far.HeaderEnrichment.Name,
				HeaderValue:         far.HeaderEnrichment.Value,
			}
		}
		out = append(out, enrichrunner.SessionView{PDRs: pdrs, FARs: fars})
	}
	return out
}

var (
	version   = "dev"
	buildDate = "unknown"
)

func main() {
	var cfgPath string
	var debug bool
	var validateOnly bool
	var showVersion bool

	flag.StringVar(&cfgPath, "c", upfconfig.DefaultPath, "path to UPF YAML config")
	flag.BoolVar(&debug, "d", false, "enable debug console logging")
	flag.BoolVar(&validateOnly, "validate", false, "load and validate config, then exit")
	flag.BoolVar(&showVersion, "v", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("VectorCore UPF %s\nbuild_date: %s\ngo: %s\n", version, buildDate, runtime.Version())
		return
	}

	fmt.Fprintf(os.Stdout, "Starting VectorCore UPF %s\n", version)

	cfg, err := upfconfig.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VectorCore UPF: %v\n", err)
		os.Exit(1)
	}
	if validateOnly {
		fmt.Printf("config valid: %s\n", cfgPath)
		return
	}

	logger, err := log.New(log.Config{Level: cfg.Logging.Level, File: cfg.Logging.File}, debug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VectorCore UPF: %v\n", err)
		os.Exit(1)
	}
	defer logger.Close() //nolint:errcheck

	logger.Info("VectorCore UPF starting",
		"node_id", cfg.UPF.NodeID,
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
		logger.Info("VectorCore UPF shutdown requested", "signal", sig.String())
		cancel()
	}()

	metricsSrv := metrics.NewServer(cfg.Metrics.Listen, logger.Logger)
	if err := metricsSrv.Start(ctx); err != nil {
		logger.Error("metrics server failed to start", "error", err)
		os.Exit(1)
	}

	apiSrv := api.NewServer(cfg.API.Listen, api.BuildInfo{Component: "UPF", Version: version, BuildDate: buildDate}, logger.Logger)
	if err := apiSrv.Start(ctx); err != nil {
		logger.Error("API server failed to start", "error", err)
		os.Exit(1)
	}

	nodeIP, err := netip.ParseAddr(cfg.PFCP.NodeIP)
	if err != nil {
		logger.Error("UPF: invalid pfcp.node_ip", "value", cfg.PFCP.NodeIP, "error", err)
		os.Exit(1)
	}
	// Recovery Time Stamp per TS 29.244 Rel-15 §8.2.65: NTP seconds since
	// 1900-01-01. This is a distinct concept from GTPv2-C's restart
	// *counter* — see internal/smf/pfcpclient's ntpEpochOffset doc comment.
	const ntpEpochOffset = 2208988800
	recoveryTS := uint32(time.Now().Unix() + ntpEpochOffset)

	pfcpConn, err := transport.Listen(cfg.PFCP.Listen, 3, 5, logger.Logger)
	if err != nil {
		logger.Error("PFCP listener failed to start", "error", err)
		os.Exit(1)
	}
	pfcpSrv := pfcpserver.New(nodeIP, recoveryTS, logger.Logger)
	// Network Instance validation (Stage A Phase 4 fix-up — see
	// docs/compliance/phase4-xdp-ebpf-dataplane.md): reject a Session
	// Establishment whose uplink FAR names a Network Instance this UPF has
	// no local SGi interface configured for, regardless of whether
	// AttachOnStart is true (an empty list here correctly disables this
	// validation — see Server.supportsNetworkInstance's doc comment).
	pfcpSrv.SetSupportedNetworkInstances(cfg.Dataplane.SGiNetworkInstances())

	// XDP/eBPF dataplane (Stage A Phase 4). AttachOnStart=false lets the
	// PFCP control plane run without a working dataplane — the config
	// default is true for real deployments, but some environments cannot
	// load BPF programs at all (see
	// docs/compliance/phase4-xdp-ebpf-dataplane.md) and this keeps the
	// rest of the UPF (PFCP, session state, API/metrics) usable there.
	var dp *bpf.XDPDataplane
	var compiler *bpf.Compiler
	if cfg.Dataplane.AttachOnStart {
		sgiIfnames := cfg.Dataplane.SGiIfnames()
		dp, err = bpf.NewWithMode(cfg.Dataplane.S5UIfname, sgiIfnames, cfg.Dataplane.MapMaxEntries, cfg.Dataplane.DriverMode)
		if err != nil {
			logger.Error("UPF: XDP dataplane attach failed", "error", err,
				"s5u_ifname", cfg.Dataplane.S5UIfname, "sgi_ifnames", sgiIfnames, "driver_mode", cfg.Dataplane.DriverMode)
			os.Exit(1)
		}
		if err := dp.ConfigureConfig(cfg.Dataplane.UnknownTEID == "drop", cfg.Dataplane.QoS.Enabled, uint8(cfg.Dataplane.QoS.DSCP)); err != nil {
			logger.Error("UPF: XDP dataplane config failed", "error", err)
			os.Exit(1)
		}
		compiler = bpf.NewCompiler(dp, nodeIP, logger.Logger)
		pfcpSrv.SetCompiler(compiler)
		logger.Info("UPF: XDP dataplane attached",
			"s5u_ifname", cfg.Dataplane.S5UIfname, "sgi_ifnames", sgiIfnames,
			"driver_mode", cfg.Dataplane.DriverMode, "shared_interface", dp.SharedInterface())
	} else {
		logger.Warn("UPF: dataplane.attach_on_start is false — PFCP sessions will be established with no fast-path dataplane behind them")
	}

	// Prometheus PFCP session/rule/peer observability (Stage A Phase 6).
	// statsReader stays a nil interface (not a nil *bpf.XDPDataplane) when
	// no dataplane is attached, so upfmetrics.Collector's nil check works
	// correctly — see StatsReader's doc comment.
	var statsReader upfmetrics.StatsReader
	if dp != nil {
		statsReader = dp
	}
	metricsSrv.Registry().MustRegister(upfmetrics.New(pfcpSrv, statsReader, bpf.RuleCounterID))

	// Stage C Phase 10: URR usage-report polling needs the same
	// statsReader/counter-ID function as the metrics collector above, plus
	// pfcpSrv's own outbound-capable Conn (set below, once the Serve loop
	// is running — rule C9).
	if pfcpStatsReader, ok := any(statsReader).(pfcpserver.StatsReader); ok {
		pfcpSrv.SetStatsReader(pfcpStatsReader, bpf.RuleCounterID)
	}

	pfcpConn.SetHandler(pfcpSrv.Handle)
	// C9: Serve loop must be running before any outbound Send() calls
	// reach this Conn — both this UPF's Session Report Request (Stage C
	// Phase 10, pfcpSrv.SetConn/RunURRPolling below) and any future
	// UPF-initiated request depend on this.
	go func() {
		if err := pfcpConn.Serve(ctx); err != nil {
			logger.Error("PFCP serve error", "error", err)
		}
	}()
	pfcpSrv.SetConn(pfcpConn)
	go pfcpSrv.RunURRPolling(ctx, time.Duration(cfg.Charging.URRPollIntervalSeconds)*time.Second)

	// The XDP/eBPF dataplane (PDR/FAR/QER compiler, map lifecycle, GTP-U
	// encap/decap) is added by Stage A Phase 4 per CLAUDE.md. This phase's
	// UPF terminates PFCP and maintains full PDR/FAR state but moves no
	// packets.

	// Header enrichment AF_XDP runtime (Stage F Phase 14/14b/14c).
	// Enrichment.Enabled defaults to false — no socket is opened and no
	// interface is touched unless an operator explicitly turns this on
	// (see internal/config/upf.EnrichmentConfig's doc comment).
	var enrichRxSock *enrichrunner.AFXDPSocket
	var enrichTxSock *enrichrunner.VethInjectSocket
	if cfg.Enrichment.Enabled {
		if dp == nil {
			logger.Error("UPF: enrichment.enabled is true but dataplane.attach_on_start is false — header enrichment requires a working XDP dataplane")
			os.Exit(1)
		}
		accessIface, err := net.InterfaceByName(cfg.Enrichment.AccessInterface)
		if err != nil {
			logger.Error("UPF: enrichment.access_interface lookup failed", "interface", cfg.Enrichment.AccessInterface, "error", err)
			os.Exit(1)
		}
		localIface, err := net.InterfaceByName(cfg.Enrichment.LoopbackVethLocal)
		if err != nil {
			logger.Error("UPF: enrichment.loopback_veth_local lookup failed", "interface", cfg.Enrichment.LoopbackVethLocal, "error", err)
			os.Exit(1)
		}
		peerIface, err := net.InterfaceByName(cfg.Enrichment.LoopbackVethPeer)
		if err != nil {
			logger.Error("UPF: enrichment.loopback_veth_peer lookup failed", "interface", cfg.Enrichment.LoopbackVethPeer, "error", err)
			os.Exit(1)
		}
		// The XDP program compares ctx->ingress_ifindex (the PEER end,
		// where re-injected frames actually ingress — see
		// EnrichmentConfig's own doc comment) against this value to
		// recognize already-enriched traffic, never the local end this
		// process writes to.
		if err := dp.SetEnrichLoopbackIfindex(uint32(peerIface.Index)); err != nil {
			logger.Error("UPF: failed to configure enrichment loopback ifindex", "error", err)
			os.Exit(1)
		}
		enrichRxSock, err = enrichrunner.NewAFXDPSocket(accessIface.Index, cfg.Enrichment.QueueID)
		if err != nil {
			logger.Error("UPF: failed to open AF_XDP enrichment socket", "interface", cfg.Enrichment.AccessInterface, "queue", cfg.Enrichment.QueueID, "error", err)
			os.Exit(1)
		}
		if err := dp.RegisterEnrichSocket(cfg.Enrichment.QueueID, enrichRxSock.FD()); err != nil {
			logger.Error("UPF: failed to register enrichment AF_XDP socket into upf_enrich_xsks_map", "error", err)
			os.Exit(1)
		}
		enrichTxSock, err = enrichrunner.NewVethInjectSocket(localIface.Index)
		if err != nil {
			logger.Error("UPF: failed to open enrichment loopback injection socket", "interface", cfg.Enrichment.LoopbackVethLocal, "error", err)
			os.Exit(1)
		}
		fars := enrichrunner.NewSessionFARLookup(pfcpSessionSource{srv: pfcpSrv})
		enrichRunner := enrichrunner.New(enrichRxSock, enrichTxSock, fars, logger.Logger)
		go func() {
			if err := enrichRunner.Run(ctx); err != nil && ctx.Err() == nil {
				logger.Error("UPF: header enrichment runner stopped unexpectedly", "error", err)
			}
		}()
		logger.Info("UPF: header enrichment runtime started",
			"access_interface", cfg.Enrichment.AccessInterface, "queue_id", cfg.Enrichment.QueueID,
			"loopback_local", cfg.Enrichment.LoopbackVethLocal, "loopback_peer", cfg.Enrichment.LoopbackVethPeer)
	}

	logger.Info("VectorCore UPF ready",
		"api", cfg.API.Listen,
		"metrics", cfg.Metrics.Listen,
		"pfcp", cfg.PFCP.Listen,
	)

	<-ctx.Done()

	shutdownTimeout := time.Duration(cfg.Shutdown.TimeoutSeconds) * time.Second
	logger.Info("VectorCore UPF shutting down", "timeout", shutdownTimeout)

	if dp != nil && cfg.Dataplane.CleanupOnExit {
		waitComponent(logger, "dataplane", shutdownTimeout, dp.Close)
	}
	waitComponent(logger, "pfcp", shutdownTimeout, pfcpConn.Close)
	waitComponent(logger, "api", shutdownTimeout, apiSrv.Stop)
	waitComponent(logger, "metrics", shutdownTimeout, metricsSrv.Stop)

	logger.Info("VectorCore UPF stopped")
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
