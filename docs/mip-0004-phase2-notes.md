# MIP-0004 Phase 2 Notes

Restart-survival notes for Phase 2 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## PR plan

| PR (branch `claude/mip-0004-p<id>-…`) | Content | State |
|---|---|---|
| 2a `cert-grant` | Issue #77, controller part of §4.2 "Cross-namespace certificate permission" | in review |
| 2b | Backend client certificate grant recheck (see below) | not started |

Still to plan: reserved ports, Secret validation and ListenerSet Secret events,
frontend TLS install before ACK with port-aware selection (issue #76), client CA
removal and schema 5, receiver and startup-gate model.

## Open findings

- `compile_gateway_backend_tls` does not recheck the ReferenceGrant for the
  Gateway's backend client certificate. Confirmed by a temporary test: after
  revocation the key is still compiled until the Gateway reconciles. Fix in 2b.
- The ListenerSet reconciler ignores `certificateRefs[].group/kind`. The grant
  check still applies. Fold into the certificate validation PR.
- Deferred from 2a to a dataplane PR: the install, ACK, handshake and HTTP 500
  checks of the grant section.
