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
  cannot attach to a ListenerSet. Support for it must replace this test (§8).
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
  event instead of 16 (one is enough). On a single core the suites take about
  45 s.
