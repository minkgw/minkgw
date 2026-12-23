# MIP-0004 Phase 2 Notes

Restart-survival notes for Phase 2 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## PR plan

| PR (branch `claude/mip-0004-p<id>-…`) | Content | State |
|---|---|---|
| 2a `cert-grant` | Issue #77, controller part of §4.2 "Cross-namespace certificate permission" | in review |
| 2b | Backend client certificate grant recheck (see below) | not started |
| 2e `secret-validation` | Secret validation, ListenerSet Secret events | in review |
| 2f `cert-denial` | §4.2 "One malformed server certificate" (data plane), "Removing the last client CA", "Mixed versions": schema `5.0.0`. Stacked on 2e | in review |

Still to plan: reserved ports, receiver and startup-gate model.

## Decisions in 2f

- The empty client CA list replaces the listener omission that #83 introduced.
  A listener is withdrawn only by its owner's reconciliation.
- `load_server_pair` in `minkgw-types` holds the certificate checks for both sides.
- Only the HTTPS listener marker is supported. A policy-blocked TLSRoute or
  backend client certificate, and any `enforce` policy, still make the data
  plane refuse the config (MIP-0002 phase 2).

## Open findings

- The mixed-version traces replay the version check on each side. They do not run
  the old receiver binary (`6f2ac56`).

- `compile_gateway_backend_tls` does not recheck the ReferenceGrant for the
  Gateway's backend client certificate. Confirmed by a temporary test: after
  revocation the key is still compiled until the Gateway reconciles. Fix in 2b.
- The ListenerSet reconciler ignores `certificateRefs[].group/kind`. The grant
  check still applies. Fold into the certificate validation PR.
- Deferred from 2a to a dataplane PR: the install, ACK, handshake and HTTP 500
  checks of the grant section.
