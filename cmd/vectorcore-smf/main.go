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
	"vectorcore-upf/internal/diameter/peer"
	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/log"
	"vectorcore-upf/internal/metrics"
	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/gy"
	"vectorcore-upf/internal/smf/ippool"
	smfmetrics "vectorcore-upf/internal/smf/metrics"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/radius"
	"vectorcore-upf/internal/smf/recovery"
	"vectorcore-upf/internal/smf/s6b"
	"vectorcore-upf/internal/smf/session"
	"vectorcore-upf/internal/smf/teid"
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
	// one entry with a valid IPv4 CIDR. One shared map (gtpc-consolidation
	// fix-up) — every access type reads the same *gtpc.APN entries, and
	// therefore the same *ippool.Pool instance per APN, which is what
	// prevents any two access types from ever double-allocating the same
	// UE IPv4 address to two different sessions.
	apns := make(map[string]*gtpc.APN, len(cfg.APNs))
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
		pcscf := make([]netip.Addr, 0, len(a.PCSCF))
		for _, p := range a.PCSCF {
			// Config validation already guarantees each entry parses as
			// a valid IPv4 address.
			pcscf = append(pcscf, netip.MustParseAddr(p))
		}
		// Stage E Phase 13: this APN's IPv6 prefix pool + PCO content,
		// nil/empty unless ipv6_pool is configured.
		var pool6 *ippool.Pool6
		if a.IPv6Pool != "" {
			pool6, err = ippool.New6(a.IPv6Pool)
			if err != nil {
				logger.Error("SMF: failed to create APN IPv6 pool", "apn", a.Name, "cidr", a.IPv6Pool, "error", err)
				os.Exit(1)
			}
		}
		dnsV6 := make([]netip.Addr, 0, len(a.DNSv6))
		for _, d := range a.DNSv6 {
			dnsV6 = append(dnsV6, netip.MustParseAddr(d))
		}
		pcscfV6 := make([]netip.Addr, 0, len(a.PCSCFv6))
		for _, p := range a.PCSCFv6 {
			pcscfV6 = append(pcscfV6, netip.MustParseAddr(p))
		}
		// Stage B Phase 7: this APN's static local PCEF policy
		// (internal/smf/policy) — an operator config lookup, not a PCRF.
		dscpByQCI := make(map[uint8]uint8, len(a.PCC.DSCPByQCI))
		for qci, dscp := range a.PCC.DSCPByQCI {
			dscpByQCI[qci] = uint8(dscp)
		}
		rule := policy.Rule{
			AMBR:      policy.AMBR{UL: a.PCC.AMBRKbpsUL, DL: a.PCC.AMBRKbpsDL},
			DSCPByQCI: dscpByQCI,
		}
		// Stage F Phase 14: this APN's static header-enrichment rule, if
		// configured. Source attribute is validated to be exactly "msisdn"
		// in internal/config/smf.validate() — the only implemented value.
		if a.HeaderEnrichment.Enabled {
			rule.HeaderEnrichment = policy.HeaderEnrichmentRule{
				Enabled:         true,
				HeaderName:      a.HeaderEnrichment.HeaderName,
				SourceAttribute: policy.SourceAttributeMSISDN,
			}
		}
		// Stage B Phase 8: this APN's static dedicated-bearer trigger, if
		// configured (QCI==0 sentinel means none — see
		// DedicatedBearerConfig's doc comment).
		if db := a.PCC.DedicatedBearer; db.QCI != 0 {
			direction := tft.DirectionBidirection
			switch db.FilterDirection {
			case "downlink":
				direction = tft.DirectionDownlink
			case "uplink":
				direction = tft.DirectionUplink
			}
			rule.DedicatedBearer = &policy.DedicatedBearerRule{
				QCI: db.QCI,
				PCI: db.PreemptionCapabilityBit, PVI: db.PreemptionVulnerabilityBit, PL: db.PriorityLevel,
				GBRULKbps: db.GBRKbpsUL, GBRDLKbps: db.GBRKbpsDL,
				MBRULKbps: db.MBRKbpsUL, MBRDLKbps: db.MBRKbpsDL,
				HasProtocol: db.FilterProtocol != 0, Protocol: db.FilterProtocol,
				HasRemotePort: db.FilterRemotePort != 0, RemotePort: db.FilterRemotePort,
				Direction: direction,
			}
		}
		apns[a.Name] = &gtpc.APN{
			Name: a.Name, Pool: pool, NetworkInstance: a.NetworkInstanceOrName(),
			DNS: dns, MTU: uint16(a.MTU), PCSCF: pcscf, S6bIMSAuth: a.S6bIMSAuth,
			PCC:                     rule,
			ChargingEnabled:         a.Charging.Enabled,
			InitialVolumeQuotaBytes: a.Charging.InitialVolumeQuotaBytes,
			ChargingRadiusEnabled:   a.Charging.RadiusEnabled,
			Pool6:                   pool6, DNSv6: dnsV6, PCSCFv6: pcscfV6,
		}
	}

	// gtpcHandler/gyClient are declared here (var, not :=) and assigned
	// later — the PFCP ReportHandler closure below is registered before
	// either exists (it must be, per rule C9: before pfcpClient.Serve's
	// goroutine starts, a few lines down), but Go's memory model
	// guarantees every statement in main()'s single goroutine — including
	// the later assignments to these two variables — happens-before the
	// `go` statements that start the goroutines which could ever actually
	// invoke this closure (pfcpClient.Serve, gtpcConn.Serve). Declaring
	// them as plain fields the closure captures by reference, rather than
	// reordering the whole construction sequence, keeps this correct
	// without introducing an unsynchronized read/write on
	// pfcpclient.Client's own reportHandler field (see SetReportHandler's
	// doc comment: it is not mutex-guarded, unlike SetGxClient/
	// SetGyClient/SetConn, so it must only ever be called once, before
	// Serve starts, not reassigned later).
	var gtpcHandler *gtpc.Handler
	var gyClient *gy.Client
	var radiusClient *radius.Client

	// PFCP client toward the UPF (Stage A Phase 3) — replaces Phase 2's
	// dataplane.StubProvisioner per rule C21.
	pfcpClient, err := pfcpclient.New(cfg.PFCP.Listen, cfg.PFCP.Timers.T1ResponseSeconds, cfg.PFCP.Timers.N1Requests, controlIP, cfg.PFCP.UPFAddr, logger.Logger)
	if err != nil {
		logger.Error("PFCP client failed to start", "error", err)
		os.Exit(1)
	}
	// Stage C Phase 10b: the UPF's Session Report Request (Volume Quota
	// exhausted, Stage C Phase 10) lands here and now drives Gy end to
	// end: report the usage via CCR-U, and if the OCS grants a new quota,
	// push it to the UPF via a PFCP Update URR (internal/smf/pfcpclient.
	// Client.UpdateURR). gtpcHandler/gyClient are read here via the
	// closure-captured variables declared above — both are guaranteed
	// assigned (or still nil, if Gy is disabled) by the time this can
	// ever actually run, per that declaration's own doc comment.
	pfcpClient.SetReportHandler(func(cpSEID uint64, usageReports []*ie.IE) {
		if gtpcHandler == nil {
			return
		}
		sess, ok := gtpcHandler.Sessions().GetByCPSEID(cpSEID)
		if !ok {
			logger.Warn("PFCP: Usage Report for unrecognized CP SEID", "cp_seid", cpSEID)
			return
		}
		for _, ur := range usageReports {
			children, err := ur.Children()
			if err != nil {
				logger.Warn("PFCP: Usage Report malformed", "cp_seid", cpSEID, "imsi", sess.IMSI, "error", err)
				continue
			}
			var urrID uint32
			var totalBytes uint64
			if idIE := ie.Find(children, ie.TypeURRID); idIE != nil {
				urrID, _ = idIE.URRIDValue()
			}
			if vmIE := ie.Find(children, ie.TypeVolumeMeasurement); vmIE != nil {
				if vol, err := vmIE.VolumeMeasurementValue(); err == nil {
					totalBytes = vol.Total
				}
			}
			logger.Info("PFCP: Usage Report received (Volume Quota exhausted)",
				"cp_seid", cpSEID, "imsi", sess.IMSI, "urr_id", urrID, "total_bytes", totalBytes)

			// Stage C Phase 10c: RADIUS Interim-Update, independent of Gy —
			// gated by the APN's own RadiusEnabled (see
			// s5c.APN.ChargingRadiusEnabled's doc comment), not by whether
			// Gy also happens to be enabled/succeeded for this session.
			if radiusClient != nil {
				if apn, ok := apns[sess.APN]; ok && apn.ChargingRadiusEnabled {
					if err := radiusClient.SendInterimUpdate(context.Background(), radius.AccountingParams{
						ChargingID: sess.ChargingID, IMSI: sess.IMSI, APN: sess.APN, UEIP: sess.UEIP,
					}); err != nil {
						logger.Warn("RADIUS: Accounting-Interim-Update failed", "imsi", sess.IMSI, "error", err)
					}
				}
			}

			if gyClient == nil || sess.GySessionID == "" {
				// Gy disabled, or this session's CCR-I failed and used
				// the "static" fallback — nothing to report/renew.
				continue
			}
			requestedNext := totalBytes // default: ask for another chunk the same size as what was just used
			if apn, ok := apns[sess.APN]; ok && apn.InitialVolumeQuotaBytes > 0 {
				requestedNext = apn.InitialVolumeQuotaBytes
			}
			reqNum := sess.GyCCRequestNumber
			sess.GyCCRequestNumber++
			ccaRes, ccErr := gyClient.SendCCRU(context.Background(), gy.CCRUParams{
				GySessionID: sess.GySessionID, CCRequestNumber: reqNum,
				UsedTotalOctets: totalBytes, RequestedTotalOctets: requestedNext,
			})
			if ccErr != nil || ccaRes.ResultCode != 2001 {
				logger.Warn("Gy: CCR-U failed, URR quota not renewed on the UPF", "imsi", sess.IMSI, "urr_id", urrID, "error", ccErr)
				continue
			}
			sess.GyLastReportedUsageBytes = totalBytes
			if !ccaRes.HasGrant {
				logger.Warn("Gy: CCA-U carried no Granted-Service-Unit, URR quota not renewed", "imsi", sess.IMSI, "urr_id", urrID)
				continue
			}
			updateURR := ie.NewUpdateURR(ie.NewURRID(urrID), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: ccaRes.GrantedTotalOctets}))
			if err := pfcpClient.UpdateURR(context.Background(), sess.UPFProvisioned.SEID, updateURR); err != nil {
				logger.Warn("PFCP: UpdateURR failed after Gy grant", "imsi", sess.IMSI, "urr_id", urrID, "error", err)
			}
		}
	})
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

	// GTPv2-C access front-end — one shared listener serving S5/S8-C (the
	// role TS 29.274 calls PGW-C toward an LTE SGW, Stage A), S2b
	// (untrusted non-3GPP/ePDG, Stage D Phase 11), and S2a (trusted
	// non-3GPP/TWAN, Stage D Phase 12) together (internal/smf/gtpc — see
	// docs/compliance/gtpc-consolidation-and-collision-key-fix.md). One
	// session.Manager/teid.Allocator shared across all three, so rule C8
	// re-attach collision detection is correct per TS 29.274 §7.2.1's
	// [IMSI, EPS Bearer ID, Interface type] triplet (same-access-type
	// collides, different-access-type coexists) and Sessions()
	// observability sees every access type.
	gtpcConn, err := transport.Listen(cfg.GTPC.S5C.Listen, cfg.GTPC.S5C.Timers.T3ResponseSeconds, cfg.GTPC.S5C.Timers.N3Requests, logger.Logger)
	if err != nil {
		logger.Error("GTPv2-C listener failed to start", "error", err)
		os.Exit(1)
	}
	if cfg.QoS.OuterMarking.GTPC.Enabled {
		if err := gtpcConn.SetDSCP(uint8(cfg.QoS.OuterMarking.GTPC.DSCP)); err != nil {
			logger.Error("GTPv2-C QoS outer marking failed", "error", err)
			os.Exit(1)
		}
	}
	sessions := session.NewManager()
	ctrlTEIDs := teid.NewAllocator()

	// diameterManager is the one internal/diameter/peer.Manager shared by
	// Gx, Gy, and S6b (Stage C/D fix-ups, see
	// docs/compliance/phase10d-unified-diameter-manager.md — each
	// previously ran its own independent Manager/connection/CER-CEA
	// stack, which made no sense when every application talks to peers
	// configured under the same diameter: block). Constructed, and
	// S6bClient built, *before* gtpcHandler below — gtpc.New needs
	// s6bClient already in hand (unlike Gx/Gy, which are installed via
	// SetGxClient/SetGyClient after gtpcHandler exists, since gx.New
	// needs gtpcHandler itself as its RARHandler).
	var diameterManager *peer.Manager
	var s6bClient *s6b.Client
	if cfg.Gx.Enabled || cfg.Gy.Enabled || cfg.S6b.Enabled {
		diameterCfg := peer.Config{
			OriginHost: cfg.Diameter.OriginHost, OriginRealm: cfg.Diameter.OriginRealm,
			// VendorID 10415: TS 29.212 §5.1, "vendor identifier assigned
			// by IANA to 3GPP... is 10415" (same constant
			// internal/smf/gx's own vendor3GPP names) — this node's own
			// Vendor-Id AVP, shared across every application on this
			// Manager since there is one Diameter node regardless of how
			// many applications it runs.
			VendorID:         10415,
			ProductName:      "vectorcore-smf",
			WatchdogInterval: time.Duration(cfg.Diameter.WatchdogIntervalSeconds) * time.Second,
		}
		if cfg.Diameter.RetryDelaySeconds > 0 {
			diameterCfg.RetryDelay = time.Duration(cfg.Diameter.RetryDelaySeconds) * time.Second
		}
		diameterCfg.QoS.DSCP = cfg.Diameter.QoS.DSCP
		for _, p := range cfg.Diameter.Peers {
			diameterCfg.Peers = append(diameterCfg.Peers, peer.PeerConfig{Name: p.Name, Address: p.Address, Transport: p.Transport, Priority: p.Priority})
		}
		diameterManager = peer.New(diameterCfg, logger.Logger)
	}
	if cfg.S6b.Enabled {
		// Stage D Phase 11: shares diameterManager with Gx/Gy — see
		// internal/smf/s6b's doc comment for why this is not an
		// independent Diameter stack, applying the same lesson Gx/Gy's
		// own unification fix-up established.
		s6bClient, err = s6b.New(diameterManager, s6b.Config{
			OriginHost: cfg.Diameter.OriginHost, OriginRealm: cfg.Diameter.OriginRealm,
			DestinationRealm: cfg.S6b.DestinationRealm, RequestTimeoutSeconds: cfg.S6b.RequestTimeoutSeconds,
		}, logger.Logger)
		if err != nil {
			logger.Error("S6b: failed to construct Diameter client", "error", err)
			os.Exit(1)
		}
		logger.Info("S6b: Diameter application registered", "peers", len(cfg.Diameter.Peers))
	}

	gtpcHandler = gtpc.New(sessions, ctrlTEIDs, apns, controlIP, rc, dp, s6bClient, []gtpc.AccessConfig{
		gtpc.S5S8AccessConfig(true), // S5/S8-C is always enabled — the baseline access type since Stage A
		gtpc.S2BAccessConfig(cfg.GTPC.S2B.Enabled),
		gtpc.S2AAccessConfig(cfg.GTPC.S2A.Enabled),
	}, logger.Logger)
	// Stage C Phase 9b: installed before gx.New below so HandleReAuth
	// (registered as the Gx client's RARHandler) always has a non-nil
	// conn by the time any real RAR can arrive — see Handler.SetConn's
	// doc comment for why that ordering is safe.
	gtpcHandler.SetConn(gtpcConn)

	var gxClient *gx.Client
	if cfg.Gx.Enabled {
		// Stage C Phase 9c: internal/diameter/peer's Manager connects (and
		// reconnects) asynchronously — unlike Phase 9's original gx.Dial,
		// gx.New itself only fails on a local dictionary-load error, never
		// on the PCRF being unreachable. SetGxClient is therefore called
		// unconditionally below; every CCR-I sent before the Manager's
		// peer reaches Ready fails with "no Diameter peer available" from
		// gx.Client.roundTrip's SelectPeer call, which already flows into
		// the exact same ccErr != nil / gx.fallback branch in
		// gtpc.Handler.handleCreateSession as any other Gx failure — no
		// change needed there. Diameter peer bind_addr is never set here
		// (see internal/smf/gx's package doc comment: the hard PCEF-only
		// scope boundary is enforced both here and in
		// internal/config/smf.Config.validate()).
		gxClient, err = gx.New(diameterManager, gx.Config{
			OriginHost: cfg.Diameter.OriginHost, OriginRealm: cfg.Diameter.OriginRealm,
			DestinationRealm: cfg.Gx.DestinationRealm, RequestTimeoutSeconds: cfg.Gx.RequestTimeoutSeconds,
		}, gtpcHandler, logger.Logger)
		if err != nil {
			logger.Error("Gx: failed to construct Diameter client", "error", err)
			os.Exit(1)
		}
		gtpcHandler.SetGxClient(gxClient, cfg.Gx.Fallback)
		logger.Info("Gx: Diameter application registered", "peers", len(cfg.Diameter.Peers))
	}
	if cfg.Gy.Enabled {
		// Stage C Phase 10b: gyClient is the same variable the
		// ReportHandler closure above already captured — assigning it
		// here (not via :=) is what makes that closure see a real client
		// once one exists. Shares diameterManager with Gx (Stage C
		// fix-up) rather than an independent Manager.
		gyClient, err = gy.New(diameterManager, gy.Config{
			OriginHost: cfg.Diameter.OriginHost, OriginRealm: cfg.Diameter.OriginRealm,
			DestinationRealm: cfg.Gy.DestinationRealm, RequestTimeoutSeconds: cfg.Gy.RequestTimeoutSeconds,
		}, logger.Logger)
		if err != nil {
			logger.Error("Gy: failed to construct Diameter client", "error", err)
			os.Exit(1)
		}
		gtpcHandler.SetGyClient(gyClient, cfg.Gy.Fallback)
		logger.Info("Gy: Diameter application registered", "peers", len(cfg.Diameter.Peers))
	}
	if diameterManager != nil {
		go func() {
			if err := diameterManager.Start(); err != nil {
				logger.Error("Diameter: peer manager stopped", "error", err)
			}
		}()
		logger.Info("Diameter: peer manager started", "peers", len(cfg.Diameter.Peers), "gx_enabled", cfg.Gx.Enabled, "gy_enabled", cfg.Gy.Enabled, "s6b_enabled", cfg.S6b.Enabled)
	}
	if cfg.Radius.Enabled {
		// Stage C Phase 10c: radiusClient is the same variable the
		// ReportHandler closure above already captured, same pattern as
		// gyClient just above.
		radiusClient, err = radius.New(radius.Config{
			ServerAddr: cfg.Radius.ServerAddr, Secret: cfg.Radius.Secret, TimeoutSeconds: cfg.Radius.TimeoutSeconds,
		})
		if err != nil {
			logger.Error("RADIUS: failed to construct accounting client", "error", err)
			os.Exit(1)
		}
		gtpcHandler.SetRadiusClient(radiusClient)
		logger.Info("RADIUS: accounting client started", "server_addr", cfg.Radius.ServerAddr)
	}
	// Prometheus session/peer observability (Stage A Phase 6, the
	// handoff's Observability section).
	metricsSrv.Registry().MustRegister(smfmetrics.New(gtpcHandler.Sessions(), pfcpClient.Associated))
	gtpcConn.SetHandler(gtpcHandler.Handle)
	// C9: Serve loop must be running before any outbound Send() calls
	// reach this Conn. gtpcConn.Send is called for SMF-initiated Create/
	// Delete Bearer Request (Stage B Phase 8, Stage C Phase 9b) — Serve
	// must already be running by the time any of those can fire, which
	// starting it here (before any inbound traffic that could trigger
	// them) guarantees.
	go func() {
		if err := gtpcConn.Serve(ctx); err != nil {
			logger.Error("GTPv2-C serve error", "error", err)
		}
	}()

	logger.Info("VectorCore SMF ready",
		"api", cfg.API.Listen,
		"metrics", cfg.Metrics.Listen,
		"gtpc", cfg.GTPC.S5C.Listen,
		"s2b_enabled", cfg.GTPC.S2B.Enabled,
		"s2a_enabled", cfg.GTPC.S2A.Enabled,
		"recovery_counter", rc.Value(),
		"apns", len(apns),
	)

	<-ctx.Done()

	shutdownTimeout := time.Duration(cfg.Shutdown.TimeoutSeconds) * time.Second
	logger.Info("VectorCore SMF shutting down", "timeout", shutdownTimeout)

	waitComponent(logger, "gtpc", shutdownTimeout, gtpcConn.Close)
	waitComponent(logger, "pfcp", shutdownTimeout, pfcpClient.Close)
	if diameterManager != nil {
		waitComponent(logger, "diameter", shutdownTimeout, diameterManager.Close)
	}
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
