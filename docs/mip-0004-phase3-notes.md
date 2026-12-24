# MIP-0004 Phase 3 Notes

Restart-survival notes for Phase 3 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## PR plan

| PR | Content |
|---|---|
| 3a, branch `claude/mip-0004-p3a-mirrors`, stacked on 2g (#90) | §4.3: mirror payloads, retry while a response is in flight, effect order |
| 3b | §4.4 clocks: one Tokio clock for request, attempt, auth, idle and L4 deadlines |
| 3c | §4.4 selection inputs: choice provider, replay of scripted choices, zero-total weights |
| 3d | §4.5: namespaced TCP and UDP backends, weighted position across applies |
| 3e | The bounded request world of §7: two snapshots and requests, reload during auth, one retry, one cancellation. Needs the inputs of 3b and 3c |

3b, 3c and 3d are independent of each other.

## Product bugs found in 3a

1. Mirrors got the headers, including `Content-Length`, but no body.
2. A discarded 503 whose body was still arriving put its connection back into
   the pool. The retry took it and ended in 502. This is the response half of
   the reuse rule in §5.2: `Conn::response_complete`, set by `TrackedBody`.
3. Trailers of a buffered body never reached an HTTP/1 backend. Its client
   sends them only with `Transfer-Encoding: chunked` and a `Trailer` header
   that names them, so names the client did not announce are added.

## How mirrors work now

- `mirror.rs` in the core: `select_mirrors` samples and resolves at the
  checkpoints that `fire_mirrors` had, but sends nothing. The adapter calls
  `mirror_buffered` or `mirror_stream` before the first attempt.
- `MirrorFeed::data` is synchronous, so a mirror cannot make the primary wait.
- Limits: 5 s to connect, for each write and for the client's next part, 1 MiB
  queued per mirror (each part costs 128 bytes extra), 128 mirrors per pod.
- The feed and the task share a one-shot `Report`, so a mirror is counted once
  even if it fails while the feed cancels it.
- Queued parts are copies. The HTTP/1 server hands out slices of its read
  buffer, and a queued slice would keep the whole buffer alive.
- A mirror ends once its target closes, even if the body is not finished.
- §4.3 asks for a bounded queue that never stalls the primary. It sets no limit
  on idle clients and no reserve. We added both: at most 64 mirrors may stream,
  so slow uploads cannot stop mirrors of requests with a complete body. A
  client that keeps trickling bytes can still use up the streaming slots, and
  streams that pause for over 5 s (idle gRPC) lose their mirror.
- After a body, the mirror reads the response until the target closes, for up to
  5 s. Closing earlier could reset the connection and lose the end of the body.
- Without a primary endpoint, a mirror is sent only if its body is already at
  hand (empty, or buffered for auth). Nothing reads a streaming body then.
- Announced trailers force chunked framing. A client that declares a length and
  sends trailers without a `Trailer` header loses them at the mirror.

## Tests

- `request_effects_tests.rs` in the adapter runs the §4.3 table over raw
  sockets. `effect_log` in `proxy.rs` records the calls to auth, mirrors and
  primary in order.
- `dp_model/mirror.rs` runs the production feed and task between a scripted
  client and target. Only a finished mirror is good, so none may wait for ever.

| World | States | Edges |
|---|---:|---:|
| chunked mirror | 172 | 219 |
| mirror with a length | 165 | 218 |

- Eleven mirror faults, listed in `Mutation`, are found: ten in the mirror
  with their exact shortest trace, and premature selection in the planner.
- Covered by tests from before Phase 3: auth before the 421 check, namespace
  isolation and invalid backend TLS, `attempt_timeout` limits, shared request
  deadline. Not covered here: the group orders of TCPRoute and UDPRoute (3d).

## Left for Phase 4

- The upload half of the §5.2 reuse rule, and `is_ready()` at checkout.
