# VectorCore SMF/UPF

A converged SMF/UPF (not a PGW — see `CLAUDE.md`'s "PRODUCT IDENTITY"
section). Stage A builds the CUPS control/user-plane split with an
XDP/eBPF user plane, and a GTPv2-C S5/S8-C access front-end so the SMF can
interoperate with `vectorcore-sgw`, our existing LTE SGW. The GTPv2-C
front-end plays the role TS 29.274 calls "PGW-C"/"PGW-U" toward that SGW;
future stages add N1/N2 and N4 access front-ends onto the same converged
node rather than building a separate product.

See `docs/handoff/phase1-pgw-development-handoff.md` for the original
Phase 1 scope and acceptance criteria (a starting point, not the complete
plan — written before the SMF/UPF naming decision, so read "PGW-C/PGW-U"
there as "the SMF/UPF's GTPv2-C access front-end"), and
`docs/vectorcore-upf-project.md` for current status and the full staged
roadmap. `CLAUDE.md` defines the mandatory spec-driven development process
for this project, including the requirement to verify S5/S8 behavior
against `vectorcore-sgw` directly.

## Layout

```
cmd/vectorcore-smf/     SMF (control plane) daemon entrypoint
cmd/vectorcore-upf/     UPF (user plane) daemon entrypoint
cmd/vectorcore-smfctl/  Operational CLI
internal/api/           Huma (OpenAPI) + Echo JSON API — no web UI
internal/config/        YAML config loaders (smf, upf)
internal/log/           Structured logging
internal/metrics/       Prometheus metrics server
internal/gtpv2/         GTPv2-C IE/message wire layer — header, Echo, Create/Modify/Delete Session
internal/smf/           SMF session/bearer/TEID/IP-pool logic, S5/S8-C handler, Phase-3 dataplane seam
internal/pfcp/          PFCP IE/message wire layer (not yet implemented — Stage A Phase 3)
internal/upf/           UPF PFCP server/BPF compiler logic (not yet implemented — Stage A Phase 3/4)
internal/dataplane/     BPF program sources and Go bindings (not yet implemented — Stage A Phase 4)
ebpf/                   XDP/eBPF C sources (not yet implemented — Stage A Phase 4)
configs/                Example YAML configs
deploy/systemd/         systemd unit files
docs/specs/              Local 3GPP spec documents (Rel-15, all Stage A specs present)
docs/handoff/            Fixed requirements documents
docs/compliance/         Per-phase spec-review, constant-inventory, and compliance-audit records
```

## Build

```
make build   # builds bin/smf, bin/upf, bin/smfctl
make test
make vet
make verify
```

## Status

Stage A Phases 1–2 complete: `smf` is a real GTPv2-C S5/S8-C endpoint —
answers Echo Request and handles the full Create/Modify/Delete Session
lifecycle (IPv4 allocation from per-APN pools, one default bearer,
re-attach collision handling, correct rejection causes). No PFCP or
XDP/eBPF dataplane yet, so a session's PGW-U F-TEID currently comes from a
local placeholder, not a real UPF. See `docs/vectorcore-upf-project.md`
for the full roadmap and current status detail.
