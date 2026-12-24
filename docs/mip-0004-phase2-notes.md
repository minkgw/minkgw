# MIP-0004 Phase 2 Notes

Restart-survival notes for Phase 2 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## What landed

| PR | Content |
|---|---|
| #80 (2a) | Issue #77: a listener certificate needs a current ReferenceGrant, checked by the reconciler and again at each compile |
| #81 (2b) | The same check at compile time for a Gateway's backend client certificate |
| #83 (2c) | Issue #76: one TLS configuration per active HTTPS port, installed before the first report; handshakes on withdrawn ports are refused |
| #85 (2d) | Listeners on the dataplane's reserved ports are rejected on Gateways and ListenerSets |
| #86 (2e) | Certificate Secrets are validated on arrival; ListenerSets follow Secret events and check `certificateRefs[].group/kind` |
| #87 (2f) | A malformed server certificate denies its hostname; an empty client CA list rejects every client; schema `5.0.0` |
| #89 | Performance gate on instruction counts (§7) |
| 2g, branch `claude/mip-0004-p2g-startup-model` | Receiver and startup-gate model (§4.1); trailing dot in SNI for the L4 mux and the 421 check; `--since` advice of the performance gate |

## Decisions in 2f

- The empty client CA list replaces the listener omission that #83 introduced.
  A listener is withdrawn only by its owner's reconciliation.
- `load_server_pair` in `minkgw-types` holds the certificate checks for both sides.
- Only the HTTPS listener marker is supported. A policy-blocked TLSRoute or
  backend client certificate, and any `enforce` policy, still make the data
  plane refuse the config (MIP-0002 phase 2).

## The startup model (2g)

- `dp_model/startup.rs` runs the production `receive_configs` loop (reconnects,
  backoff, `handle_config`, `apply_config`, reports), `StartupGate`,
  `Readiness` and `ListenerManager::tick`. The controller's RPCs, the clocks and
  the sockets are scripted. `ConfigTransport` is the seam for the RPCs.
- `Spec` restates the table of §4.1. Each step is compared with it: claims on
  connect, reports and what was installed when they arrived, installs, reuse of
  the TLS handle, readiness and timestamps. The progress verdict is that of
  Phase 1, where a pod that waits for ever at the gate is also a failure.
- `Readiness` uses Tokio's `Instant`, which follows the paused clock in tests.
- The model found no product bug.

| Fast world | States | Edges |
|---|---:|---:|
| cold start | 397 | 950 |
| rollback | 321 | 927 |
| skipped and failed configs | 1161 | 3207 |
| lost controller | 692 | 2218 |
| acknowledged listener | 1182 | 3303 |

| Deep world | States | Edges |
|---|---:|---:|
| every config, cold | 46092 | 156015 |
| every config, warm | 14464 | 53528 |
| simultaneous faults, no grace period | 65904 | 253476 |
| simultaneous faults, 5 s grace period | 103382 | 379653 |

- The state key holds the receiver's real backoff and identity next to the
  specified ones. Without the real value, a fault that shows only later merges
  with a healthy state and escapes. The live identity is also compared after
  every step, because no RPC carries it.
- Thirteen deliberate faults are found with their expected failure, eleven of
  them with the exact shortest trace: twelve in the receiver, `Readiness` or the gate,
  and `IgnoreRetry` from Phase 1.
- Bounds: the gate polls only at the listed instants and as soon as a config or
  a dead receiver is there to see. At most one message waits while a report is
  pending. Failing to connect is modelled as a refused stream.
- `dp-deep.yml` runs the deep worlds in its step for `minkgw-dataplane-core`.
  `minkgw-dataplane` has no `dp_model` before Phase 4, so it has no step.

## Open findings

- The mixed-version traces replay the version check on each side. They do not run
  the old receiver binary (`6f2ac56`).
- The install, ACK, handshake and HTTP 500 checks of the grant section came after
  the close-out ([notes](mip-0004-phase5-notes.md#gaps-closed-after-the-close-out)).
- A first report whose answer takes until after the startup deadline ends the
  process although the controller counted the report. §4.1 accepts this.
- The startup model identifies an installed config by its route, L4 ports and
  HTTPS ports. Handshakes and requests are covered by the tests of 2c and 2f,
  not by the model.
- TLSRoute parents on ListenerSets are still unsupported (§8).
