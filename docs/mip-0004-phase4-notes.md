# MIP-0004 Phase 4 Notes

Restart-survival notes for Phase 4 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## 4d: a time limit for TLS handshakes

Branch `claude/mip-0004-p4d-handshake-limit`, from `main`, independent of 4a to
4c. Their branches have the PR plan and their own sections of this file.

Product bugs found. Each has a test that failed before the fix:

1. A client of a `TLSRoute` listener in `Terminate` mode that stopped during the
   handshake kept its connection open, and with it one of the 10,000 places for
   L4 connections.
2. HTTPS listeners had no limit either. Their connections leave the L4 limit at
   the hand-off, but each one held the shutdown guard, so one stalled client
   made the drain run into its limit.
3. The same for a `TLSRoute` backend with a `BackendTLSPolicy` that accepts the
   connection and never answers the handshake.

How it works now:

- `limit_handshake` in the core's `tls.rs` gives a handshake 10 s in total
  (`TLS_HANDSHAKE_TIMEOUT`). Bytes that trickle in do not extend it. 10 s is a
  judgement, not a measurement, and is not configurable.
- The listener manager waits up to 5 s for the ClientHello before that, so a
  client can hold a socket for 15 s. TLS passthrough has only this first limit,
  because the dataplane takes no part in the handshake.
- Rama's acceptor serves the connection in the same future as the handshake.
  `PortTlsAcceptor` gives it an inner service that returns the stream, and
  serves the requests after the limit has ended.

Tests:

- `l4_idle_tests.rs`, on the paused clock with scripted peers: a client that
  stops after its ClientHello, one that trickles it, and a silent backend. Each
  session is open 1 ms before the limit, and has ended and freed its place at it.
- `rama/tls.rs`, over loopback: a silent client, one that stops after its
  ClientHello, and a connection that outlives the limit after its handshake.

Open finding: the TCP connect and TLS handshake to an HTTP backend
(`Upstream::connect` in `client.rs`) have no limit of their own, only the
timeouts of the route, if it has any.
