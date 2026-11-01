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
	"vectorcore-upf/internal/upf/gtpu"
	upfmetrics "vectorcore-upf/internal/upf/metrics"
	"vectorcore-upf/internal/upf/neigh"
	"vectorcore-upf/internal/upf/pfcpserver"
	"vectorcore-upf/internal/upf/redirect"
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

// redirectTargets adapts pfcpserver.Server.RedirectTarget to
// redirect.Targets (audit C-4).
type redirectTargets struct{ srv *pfcpserver.Server }

func (r redirectTargets) RedirectTarget(teid uint32) (redirect.Target, bool) {
	t, ok := r.srv.RedirectTarget(teid)
	return redirect.Target{Redirect: t.Redirect, PeerTEID: t.PeerTEID, PeerIPv4: t.PeerIPv4}, ok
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

		// Audit M-10: the XDP program reports next hops it found no
		// neighbour entry for; this resolves them so the fast path can
		// forward again (bpf_fib_lookup never starts ARP/ND itself).
		neighSrc, err := neigh.NewRingbufSource(dp.NeighRequestRingbuf())
		if err != nil {
			logger.Error("UPF: neighbour resolution ring buffer failed to open", "error", err)
			os.Exit(1)
		}
		go func() { // Run closes neighSrc when ctx is cancelled
			if err := neigh.New(neighSrc, neigh.NetlinkTrigger, logger.Logger).Run(ctx); err != nil {
				logger.Error("UPF: neighbour resolution stopped", "error", err)
			}
		}()
	} else {
		logger.Warn("UPF: dataplane.attach_on_start is false — PFCP sessions will be established with no fast-path dataplane behind them")
	}

	// Prometheus PFCP session/rule/peer observability (Stage A Phase 6).
	// statsReader stays a nil interface (not a nil *bpf.XDPDataplane) when
	// no dataplane is attached, so upfmetrics.Collector's nil check works
	// correctly — see StatsReader's doc comment.
	var statsReader upfmetrics.StatsReader
	// counterID resolves a PDR's rule-counter ID as allocated by the
	// compiler (audit H-7); with no dataplane there are no counters.
	counterID := func(uint64, uint16) uint32 { return 0 }
	if dp != nil {
		statsReader = dp
		counterID = compiler.CounterID
	}
	metricsSrv.Registry().MustRegister(upfmetrics.New(pfcpSrv, statsReader, counterID))

	// Stage C Phase 10: URR usage-report polling needs the same
	// statsReader/counter-ID function as the metrics collector above, plus
	// pfcpSrv's own outbound-capable Conn (set below, once the Serve loop
	// is running — rule C9).
	if pfcpStatsReader, ok := any(statsReader).(pfcpserver.StatsReader); ok {
		pfcpSrv.SetStatsReader(pfcpStatsReader, counterID)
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
	// Audit H-1: this UPF's own Heartbeat Requests, so a restarted or
	// unreachable SMF's sessions are deleted (TS 23.007 §17.1A.3).
	go pfcpSrv.RunHeartbeat(ctx, time.Duration(cfg.PFCP.Heartbeat.IntervalSeconds)*time.Second, time.Duration(cfg.PFCP.Heartbeat.CPUnreachableSeconds)*time.Second)

	// GTP-U Echo responder on this UPF's S5/S8-U address (pfcp.node_ip —
	// the address every Created PDR F-TEID advertises, and so the address
	// vectorcore-sgw's SGW-U path prober sends Echo Requests to). TS 29.281
	// Rel-15 §7.2.1: "Even if there is no path in use, a GTP-U peer shall
	// be prepared to receive an Echo Request at any time and it shall
	// reply with an Echo Response." Bound to that exact address, never a
	// wildcard — see internal/upf/gtpu's doc comment. The XDP program
	// passes every non-G-PDU GTP-U message to the kernel stack, so this
	// socket receives them whether or not the dataplane is attached.
	gtpuResponder, err := gtpu.Listen(&net.UDPAddr{IP: nodeIP.AsSlice(), Port: gtpu.Port}, logger.Logger)
	if err != nil {
		logger.Error("GTP-U Echo responder failed to start", "error", err)
		os.Exit(1)
	}
	// Audit C-5: Error Indications (TS 29.281 §7.3.1) for G-PDUs with no
	// context — decided from PFCP state (rule C21), set before Serve.
	gtpuResponder.SetKnownTEID(pfcpSrv.HasLocalTEID)
	// Audit H-1, TS 23.007 §17.1b.1: none for a configurable period after
	// this (re)start.
	gtpuResponder.SetErrorIndicationHoldoff(time.Now().Add(time.Duration(cfg.Dataplane.ErrorIndicationHoldoffSeconds) * time.Second))
	go func() { // Serve closes the socket itself when ctx is cancelled
		if err := gtpuResponder.Serve(ctx); err != nil {
			logger.Error("GTP-U Echo responder stopped", "error", err)
		}
	}()
	if dp != nil {
		// With dataplane.unknown_teid: drop, unknown-TEID G-PDUs are
		// dropped in XDP and reported here instead of reaching the socket.
		// The ring buffer reader is the same plain adapter neigh uses.
		teidSrc, err := neigh.NewRingbufSource(dp.UnknownTEIDRingbuf())
		if err != nil {
			logger.Error("UPF: unknown-TEID report ring buffer failed to open", "error", err)
			os.Exit(1)
		}
		go func() { // closes teidSrc when ctx is cancelled
			if err := gtpuResponder.RunUnknownTEIDReports(ctx, teidSrc); err != nil {
				logger.Error("UPF: unknown-TEID reports stopped", "error", err)
			}
		}()
	}

	// Header enrichment runtime (Stage F Phase 14/14b/14c; transport
	// redesigned to ring buffers + BPF_PROG_RUN live-frame re-injection —
	// see docs/compliance/header-enrichment-ringbuf-live-frames.md).
	// Enrichment.Enabled defaults to false — nothing is opened unless an
	// operator explicitly turns this on. No dedicated interface exists
	// for this any more: the ring buffers and both re-injection programs
	// are already part of the loaded XDP object, and re-injection uses
	// this UPF's real S5/S8-U ifindex (dp.S5UIfindex()), not a separate
	// enrichment-only interface.
	var enrichRxSock *enrichrunner.DualRingbufSocket
	if cfg.Enrichment.Enabled {
		if dp == nil {
			logger.Error("UPF: enrichment.enabled is true but dataplane.attach_on_start is false — header enrichment requires a working XDP dataplane")
			os.Exit(1)
		}
		ulSock, err := enrichrunner.NewRingbufSocket(dp.EnrichUplinkRingbuf())
		if err != nil {
			logger.Error("UPF: failed to open uplink enrichment ring buffer", "error", err)
			os.Exit(1)
		}
		dlSock, err := enrichrunner.NewRingbufSocket(dp.EnrichDownlinkRingbuf())
		if err != nil {
			logger.Error("UPF: failed to open downlink enrichment ring buffer", "error", err)
			os.Exit(1)
		}
		enrichRxSock = enrichrunner.NewDualRingbufSocket(ulSock, dlSock)
		txUplink := enrichrunner.NewUplinkReinjectSocket(dp.Program(), dp.S5UIfindex())
		txDownlink := enrichrunner.NewDownlinkReinjectSocket(dp.ReinjectTXProgram(), dp.S5UIfindex())
		fars := enrichrunner.NewSessionFARLookup(pfcpSessionSource{srv: pfcpSrv})
		enrichRunner := enrichrunner.New(enrichRxSock, txUplink, txDownlink, fars, logger.Logger)
		go func() {
			if err := enrichRunner.Run(ctx); err != nil && ctx.Err() == nil {
				logger.Error("UPF: header enrichment runner stopped unexpectedly", "error", err)
			}
		}()
		logger.Info("UPF: header enrichment runtime started", "s5u_ifindex", dp.S5UIfindex())
	}

	// Audit C-4: HTTP redirect for rules whose FAR carries Redirect
	// Information (TS 29.244 §5.4.7) — the OCS's Final-Unit-Action
	// REDIRECT. Always on with the dataplane: the ring buffer only
	// carries traffic once the SMF provisions such a FAR.
	if dp != nil {
		redirectRx, err := enrichrunner.NewRingbufSocket(dp.RedirectRingbuf())
		if err != nil {
			logger.Error("UPF: failed to open the redirect ring buffer", "error", err)
			os.Exit(1)
		}
		redirectTx := enrichrunner.NewDownlinkReinjectSocket(dp.ReinjectTXProgram(), dp.S5UIfindex())
		responder := redirect.New(redirectTargets{srv: pfcpSrv}, logger.Logger)
		go func() {
			<-ctx.Done()
			_ = redirectRx.Close()
		}()
		go func() {
			// Run returns only when the ring buffer reader fails or is
			// closed at shutdown.
			if err := responder.Run(redirectRx, redirectTx); ctx.Err() == nil {
				logger.Error("UPF: HTTP redirect responder stopped unexpectedly", "error", err)
			}
		}()
	}

	logger.Info("VectorCore UPF ready",
		"api", cfg.API.Listen,
		"metrics", cfg.Metrics.Listen,
		"pfcp", cfg.PFCP.Listen,
		"gtpu", gtpuResponder.LocalAddr().String(),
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
