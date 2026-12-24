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
   sends them only with `Transfer-Encoding: chunked` and a `Trailer` header.

## How mirrors work now

- `mirror.rs` in the core: `select_mirrors` samples and resolves at the
  checkpoints that `fire_mirrors` had, but sends nothing. The adapter calls
  `mirror_buffered` or `mirror_stream` before the first attempt.
- `MirrorFeed::data` is synchronous, so a mirror cannot make the primary wait.
- Limits: 5 s to connect and for each write, 1 MiB queued per mirror (each part
  costs 64 bytes extra), 128 mirrors per pod.
- A mirror whose body streams follows the client. Waiting for the client's next
  part has no limit of its own, so long uploads and gRPC streams hold a slot.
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
  client and target. `is_good` lets a mirror wait only for its client.

| World | States | Edges |
|---|---:|---:|
| chunked mirror | 155 | 238 |
| mirror with a length | 147 | 227 |

- Eight mirror faults, listed in `Mutation`, are found: seven in the mirror
  with their exact shortest trace, and premature selection in the planner.
- Covered by tests from before Phase 3: auth before the 421 check, namespace
  isolation and invalid backend TLS, `attempt_timeout` limits, shared request
  deadline. Not covered here: the group orders of TCPRoute and UDPRoute (3d).

## Left for Phase 4

- The upload half of the §5.2 reuse rule, and `is_ready()` at checkout.
