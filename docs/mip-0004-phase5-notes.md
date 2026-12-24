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
