# MIP-0004 Phase 3 Notes

Restart-survival notes for Phase 3 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## PR plan

| PR | Content |
|---|---|
| 3a, branch `claude/mip-0004-p3a-mirrors`, stacked on 2g (#90) | §4.3: mirror payloads, retry while a response is in flight, effect order |
| 3b, branch `claude/mip-0004-p3b-deadlines`, after 3a (#92) | §4.4 clocks: one Tokio clock for request, attempt, auth, idle and L4 deadlines |
| 3c, branch `claude/mip-0004-p3c-selection-inputs`, stacked on 3b (#93) | §4.4 selection inputs: choice provider, replay of scripted choices, zero-total weights |
| 3d, branch `claude/mip-0004-p3d-l4-selection`, stacked on 3c | §4.5: namespaced TCP and UDP backends, weighted position across applies |
| 3e, branch `claude/mip-0004-p3e-request-snapshots`, after 3d (#95) | The bounded request world of §7: two snapshots and requests, reload during auth, one retry, one cancellation. Needs the inputs of 3b and 3c |

3b and 3c are independent of each other. 3d uses the choices of 3c.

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

## 3b: clocks and deadlines

Product bugs found:

1. An L4 session waited without a limit for a blocked write, and for the
   shutdown after EOF. It kept its connection permit all that time.
2. A direction whose timer fired while the other one was active waited for a
   whole new idle timeout. A half-closed session could stay open for almost two.
3. `TLSRoute` Terminate never flushed. A TLS stream accepts a write that it
   cannot send yet, and only the next write sent the rest.
4. `L4_IDLE_TIMEOUT_SECS` may be any number. The absolute deadline would
   overflow, so idle timeouts are capped at ten years.

How it works now:

- `clock.rs` in the core: `now()` reads Tokio's clock for every decision that a
  Tokio timer acts on, `wall_now()` is for timestamps that leave the process.
  Latency metrics and logs still use `std::time::Instant`.
- `IdleDeadline` in `l4_proxy.rs` is shared by both directions. Bytes read count
  as activity, and so does each partial write. EOF, a flush and a shutdown do
  not, so a TLS client has one idle timeout to take what rustls has buffered.
  That is one chunk, up to 16 KiB, because every chunk is flushed. A direction's timer moves only when it fires. When a session
  wakes late, the deadline wins over an operation that has become ready.
- `request.time` in an auth check is supplied by the adapter, through
  `AuthCheckInput::time`.

Tests:

- `l4_idle_tests.rs`: the cases of §4.4 at one millisecond before and at the
  deadline, with a real TLS client for Terminate and with the connection permit.
- `dp_model/idle.rs`: every order of parts, reads, closes and ticks of a third of
  the idle timeout. Eight faults are found with their exact trace.

  | World | States | Edges |
  |---|---:|---:|
  | L4 session | 869 | 2574 |
  | terminated TLS session | 869 | 2574 |

  The key holds the production deadline and timer. Without them a fault that
  only shifts a deadline is merged into a healthy state and missed.
- `deadline_tests.rs` in the adapter: `timeouts.request` and `backendRequest`
  over an in-memory backend connection, in steps of one millisecond.
- Auth deadlines, channel age, ejections, idle connections and UDP sessions have
  paused-clock tests next to their code.

## 3c: selection inputs and zero weights

Product bug found: a rule whose weights are all zero sent every request to its
first backend. Now HTTP requests get 500 and gRPC requests `UNAVAILABLE`, like
those of a route without a valid backend, after route auth allows them. §4.4
names only the 500; gRPC keeps its own convention. These requests are not
mirrored.

How it works now:

- `choice.rs` in the core: `Choices` supplies rotation positions and mirror
  rolls. `WorkerChoices` is the production one. The adapter's `handle` passes
  one through `plan_request_with_choices`, `forward_inner` and
  `select_mirrors_with_choices`. The old functions without choices are wrappers.
- `select_weighted_backend` returns `Unweighted`, `NoTraffic` or `Backend`, so
  a list of zeros cannot be taken for an empty one.
- Draws happen in this order: position, route auth, rolls. A request that the
  dataplane answers itself draws nothing.

Tests:

- `request_effects_tests.rs`: scripted requests through the whole handler, each
  run twice on one worker. Draws are in the effect log, between auth and sends.
- `dp_model/selection.rs`: every order of requests to six routes and of the
  answers of their auth, with the script's cursors in the key: 109 states and
  424 edges with three requests. Seven faults are found with their exact trace.
  The mirrors after an allow are selected by the harness, as the adapter does.

Open finding:

- All routes of a worker share one position. Requests that alternate between
  two routes with weights `[1, 1]` therefore always get the same backend of
  each. §4.4 specifies the worker's counter, so 3c keeps it.

## 3d: L4 selection

Product bugs found:

1. TCP connections and UDP sessions looked up their backend by Service name and
   port alone. With `a/db` and `b/db` on one Gateway, the last backend group
   won, and a backend without endpoints got those of its namesake.
2. Every applied config restarted the rotation of all TCP and UDP targets.
3. `resolve_namespaced_backend` fell back to the name-only map whenever a config
   had no backend groups. That map belongs to the newest config, so a connection
   of an older one, `TLSRoute` included, could reach a namesake.

How it works now:

- `select_upstream` in `l4_proxy.rs` chooses backend and endpoint for both
  transports, from the `L4Config` that supplied the target. It uses the
  name-only map only for a backend without a namespace in a config without
  backend groups, which no compiled config has.
- `l4_targets` takes the targets of the previous config of the same transport
  and keeps the `Arc` if port, `L4Listener` and backends are equal. A listener
  that loses its route for one config starts again at zero.
- `Choices` of 3c is split: `Positions` supplies the position, `Choices` adds
  the roll. The counter of a target is a `Positions`, and so are the scripts.
- A backend without endpoints still takes its position, so its share of the
  connections fails. A UDP client keeps such a backend: its session drops the
  datagrams until the backend has an endpoint. When the list changes, the client
  stays with its backend, else goes to a new one of the same weight, else
  chooses again: `counterpart` in `udp_proxy.rs`.

Tests:

- `l4_selection_tests.rs`: the cases of §4.5 over real sockets and the production
  accept and datagram loops, for both transports.
- `dp_model/l4_selection.rs`: every order of publications of six configs, of
  arrivals, and of choices. A connection takes its config first and chooses
  later. The key holds the production allocations and counters next to the
  harness's own account. Nine faults are found with their exact trace.

  | World | States | Edges |
  |---|---:|---:|
  | two publications, three connections | 4,874 | 16,056 |
  | three publications, four connections (deep) | 104,724 | 474,726 |

## 3e: requests across a reload

Product bug found: the key of pooled TLS connections contained the address of
the parsed client certificate (`spec.tls.backend.clientCertificateRef`). Every
config parses it again, so a new certificate could get the address of a freed
one and its idle connections. An unchanged certificate also got a new key with
every config, and thus new connections. The key now follows the content, in
`upstream_identity_for`. The model found no bug in the handler itself.

Tests:

- `rama/dp_model/` in the adapter runs the production handler, `apply_config`,
  `ExtAuthzClient` and upstream client. Auth servers and backends are in memory
  and the paused clock never moves. Mirrors are recorded where they would be
  sent. The harness gives each request the config that was current on arrival
  and compares every check, mirror, send, response and lost connection.
- A and B differ in auth server, auth stage, endpoints, mirror, header
  mutations and retry codes. In the shared worlds they have the same endpoints
  and must keep one pool with its rotation.

  | World | States | Edges |
  |---|---:|---:|
  | reload to other endpoints | 345 | 1,051 |
  | reload with a shared pool | 219 | 499 |
  | rollback, 8 variants (deep) | 634 to 1,110 | 2,258 to 4,281 |
  | three requests, other endpoints (deep) | 3,557 | 15,653 |
  | three requests, shared pool (deep) | 3,083 | 13,697 |

- Nine faults are found with their exact trace, three of them handlers that
  outlive their client: during listener auth, route auth and the exchange. After
  a cancellation the handler must stop, and the auth server or backend it was
  waiting for must see that.
- `reload_tests.rs`: the TLS half of §4.2 over real sockets, with server name and
  client certificate as the backend sees them.
- The search moved from the core's `dp_model` to `minkgw-model-check`, because
  test code of one crate is not visible in another. A world names its `Effects`.
- `dp-deep.yml` has a step for `minkgw-dataplane`.

Bounds: GET without a body over HTTP/1. A cancellation aborts the handler, as the
server does when its client leaves; the server itself is not in the model.
Failed connects, resets and deadlines are covered by the tests of 3a and 3b.

Phase 3 still owes:

- A decision on the performance of the whole phase. Compared with 2g (5b3f221),
  `plan_request_exact` executes 5.55% more instructions (limit 5%). 3e adds none
  of it; the increases of 3a to 3d were each below the limit.
- The publication scenario of §4.2: a reader between the stores of
  `publish_config`, with the generation that each reader loaded.

## Left for Phase 4

- HTTP/2 connections to a target that no config uses any more, such as one with
  an old client certificate, stay open until the backend closes them, and their
  entry in `Upstream::h2` stays for ever.
- When an ejection ends, a failure that is recorded before its timer has run
  starts a new ejection, which that timer then lifts at once. The fix belongs to
  the per-pool ejections of §5.1: skipping the timer while records are shared by
  address could leave an endpoint disabled in another pool.
- The TLS handshakes of `TLSRoute` Terminate have no time limit.
- The upload half of the §5.2 reuse rule, and `is_ready()` at checkout.

## 3g: readers between stores, and planning cost

Branch `claude/mip-0004-p3g-plan-perf`, from `main` after 3f (#96).

Product bug found: a plaintext connection that was accepted while its port had
an HTTP listener was served by the routes of an HTTPS listener that replaced it,
without the client certificate which that listener may require. New connections
could still do this between the stores of the snapshot and of the L4 config. The
snapshot now lists its HTTPS ports, and `resolve_listener` answers 421.

- `publication_tests.rs` is the publication scenario of §4.2. A hook after each
  store of `publish_config` runs one reader of each kind through production
  code: TLS handshake, HTTP plan, TCP selection, listener manager pass and the
  name-only pool map. Each records which config it got. Snapshots and L4 configs
  loaded at earlier points are used again at every later one.
- The stores become visible in the order frontend TLS, name-only pools, HTTP
  snapshot, L4 config. The test makes no claim of an atomic cutover.
- Not changed: a TLS connection keeps the client validation of its handshake,
  so one that is older than a new or stricter policy goes on being served. §4.2
  excludes prior handshakes from its assertion.

`plan_request_exact` had grown because mirror selection ran for routes without
mirrors and the compiler stopped inlining the exact host lookup. Routes without
mirrors now skip the selection, and pool and TLS policy lookups borrow their key
instead of allocating both names.

Cumulative instructions since 5b3f221, without 3e:

| Scenario | `main` after 3f | With 3g |
|---|---:|---:|
| `plan_request_exact` | +5.82% | -32.23% |
| `plan_request_prefix_scan` | -0.78% | -15.84% |
| `plan_request_no_match` | +1.70% | +1.14% |
| `apply_config_cold` | -0.04% | -0.03% |
| `apply_config_endpoint_update` | +0.08% | -0.08% |
| `frontend_tls_select` | +0.23% | 0.00% |
| `listener_manager_idle_100_ticks` | +0.49% | +0.49% |
| `compile_config` | -0.17% | +0.11% |
