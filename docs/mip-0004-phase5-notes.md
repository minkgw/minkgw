# MIP-0004 Phase 5 Notes

Phase 5 of `docs/mip-0004-dp-verification.md` is the optional check of private
Rama code (§6). It was **skipped**. §8 defers it until a concrete property needs
it, and none did.

## Why no phase needed private Rama state

| Phase | What the checks observe |
|---|---|
| 1, 2 | The listener manager, receiver, startup gate and TLS table. All of it is minkgw code |
| 3 | Requests through the production handler, with scripted or real peers |
| 4, HTTP/1 | Reuse, abandonment and upgrades, through the public client and server over `TestIo` and loopback |
| 4, HTTP/2 | Cancellation, reset and failed upload of one of two streams. The peer is Rama's own server, and the sibling's response shows that the connection goes on |
| 4, drain | The guard through Rama's public API, and the exit status of the real process |

The notes of Phases 1 to 4 record no property that was left open because Rama's
state is private. The open items in §9 of the MIP are about minkgw's behaviour or
tests.

Nothing was vendored: there is no `verification/rama/` workspace and no
`[patch.crates-io]`, and `rama` comes from the registry.

## What this leaves unchecked

HTTP/2 flow-control arithmetic and the agreement of Rama's stream queues after a
cancellation are trusted, not verified.

## When to take it up

When a property fails or cannot be decided through the public API, for example a
stall that points to a wrong stream window. Start with the one-file experiment of
§6.1 and follow §6.2 for provenance.

## Also in this change

The ejection model of 4g waits at most 1 s of its paused clock for a timer's
report, less than one tick of 10 s. A lost report now ends the search as
`INCONCLUSIVE`; before, the test hung. `Mutation::LoseTimerDone` checks this.

Checks of §4.2 that Phase 2 had left out. They found no bug:

- `a_tls_route_does_not_bind_to_a_healthy_listener_set` records that a TLSRoute
  cannot attach to a ListenerSet. It was replaced when support landed
  ([notes](mip-0004-followups-notes.md#tlsroute-parents-on-listenersets)).
- ListenerSet component checks for TLS listeners in `Terminate` mode: the Secret
  event tests in `esr_model/scenarios.rs` now also run with protocol `TLS`. They
  build the route entries with the compiler's `compile_tls_route_entry`, extracted
  for this, and install each slice on a cold and a warm data plane core. For that
  the controller has `minkgw-dataplane-core` as a dev-dependency.
- The TLSRoute rotation trace: the controller's `tls_route_rotation_tests.rs`
  breaks A's Secret while B's rotates, checks the status and both scoped slices,
  and runs those slices through the receiver. For pairs malformed on the wire,
  `config_receiver.rs` checks what is installed at each ACK. `frontend_tls_tests.rs`
  checks the traffic over real sockets for both inputs. With a loader that only
  decodes the PEM on the L4 path, the last two fail, as §4.2 asks. Without
  `Event::Secret` in the ListenerSet trigger, the component checks fail.

## Gaps closed after the close-out

- **Fast tier under 30 s (§7).** Both suites took 65 s (45.6 s and 19.3 s, debug
  build, 4 cores) and now take 16 to 20 s, with the same states, edges, unmerged
  keys and fault traces. The shared search expands states of equal depth on all
  cores and merges the results in the order of the states, so the graph does not
  depend on the threads. The startup world parses its bootstrap certificate once
  and formats only what differs, and the L4 session world yields 4 times per
  event instead of 16. Four is an empirical budget and not a proven bound: with
  one yield, the current scenarios gave the same graphs. On a single core the
  suites take about 45 s.
- **Grant slices on a data plane (§4.2).** `grant_tests.rs` in `minkgw-dataplane`
  reconciles and compiles the never granted, revoked and revoked with a secondary
  cases for both listener owners, and streams each slice from the controller's
  gRPC server to the real receiver and proxy. It checks the installed certificate
  when the report arrives, the bootstrap leaf on a full handshake, and the HTTP
  500 without a call to auth or the backend. The fixture is shared with the
  compiler tests (`grant_fixture.rs`, feature `test-support`), so
  `minkgw-dataplane` has the controller as a dev-dependency. No bug was found.
  Without the grant check of the compiler, or with its last reference in place of
  the first, the tests fail.
- **Mixed versions (§4.2).** `scripts/ci/mixed-versions.sh` builds the data plane
  and the config server of `6f2ac56` (schema 4.0.0) and runs the CA-only trace of
  `mixed_version_tests.rs` with them, on the first connection and on a reconnect.
  This controller rejects the old pod, cold and warm, without a delivery, a report
  or a credited fingerprint, and the warm pod still refuses anonymous clients. The
  new receiver has the reject-all verifier installed when its report arrives, and
  the old controller rejects it. Without the version check, both tests of the old
  pod fail. The build takes about 2 minutes and the tests 12 s, so they run in a
  job of their own in the nightly `dp-deep` workflow and are ignored elsewhere.
- **X.509 v1 and critical policy leaves (§4.2).** `legacy_leaf_tests.rs` signs both
  leaves with a CA and requires `ResolvedRefs=True`, the same leaf on the wire and
  one backend request. webpki rejects both leaves, so the client is
  `openssl s_client` with CA and hostname verification, and the test also checks
  that it refuses another CA or name. The nightly mixed-version job first requires
  the same from the previous release with the same leaf and client. No bug was
  found.
- **Protocol replays in the deep tier (§5.2, §7).** `client/tests/dp_model.rs`
  runs every sequence of three HTTP/1 exchanges of 15 kinds against a scripted
  peer (3,375 replays): the nine framings, abandonment before the head and in the
  body, a failed body, an early response, `connection: close` and a peer that
  closes an idle connection. The next request is polled at once after an
  abandoned exchange. For HTTP/2, three streams on one connection end in each of
  six ways and in every order (1,296 replays). Each replay checks the payloads,
  the dials and that only finished connections are reused. They ran 17 s and
  0.2 s in release. A replay is one run and not a search: it prints replays and
  exchanges in place of states and edges, and Tokio orders the tasks. Reuse
  before the request or the response has ended, and retiring an HTTP/2
  connection after a reset stream, are found. No bug was found.
- The whole deep tier passes in 95 s of run time on 4 cores, with the states and
  edges of the notes of Phases 2 and 4.
