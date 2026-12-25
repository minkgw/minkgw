# MIP-0004 Phase 4 Notes

Restart-survival notes for Phase 4 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes. 4g is the
last slice. What the phase leaves open is under "Known limits" at the end.

## PR plan

| PR | Content |
|---|---|
| 4a (#99), branch `claude/mip-0004-p4a-worker-races` | §5.1: ejection races, ejections per pool, the idle connection budget |
| 4b (#101), branch `claude/mip-0004-p4b-http1-reuse`, stacked on 4a | §5.2, HTTP/1: split the dial from the handshake for `TestIo`; reuse only after the upload has finished too; `is_ready()` at checkout; abandonment and the next exchange; early response with two clients; the nine reuse pairs |
| 4c (#102), branch `claude/mip-0004-p4c-h2-udp`, stacked on 4b | §5.2, HTTP/2 and UDP: cancel one of two streams on a shared connection; UDP with one session slot, a reload and a dead peer; close HTTP/2 connections to targets that no config uses any more |
| 4d (#100), branch `claude/mip-0004-p4d-handshake-limit`, from `main` | A time limit for the TLS handshakes of `TLSRoute` Terminate. Check whether HTTPS listeners need one as well |
| 4e (#103), branch `claude/mip-0004-p4e-session-drain`, 4c with 4d merged | §5.3, product change: TCP, `TLSRoute`, WebSocket and UDP sessions hold the shutdown guard; listeners and new UDP peers stop when the drain starts |
| 4f (#104), branch `claude/mip-0004-p4f-drain-tests`, stacked on 4e | §5.3, evidence: the subprocess tests for each protocol alone and for all together, with normal and timed-out drain |
| 4g, branch `claude/mip-0004-p4g-deep-tier`, from `main` | Deep tier: every order of the worker steps of 4a as a `dp_model`, and the phase-end comparison `make perf-gate PERF_BASE=96cf428`, the commit before Phase 4 |

4c needs the handshake split of 4b, and 4f needs 4e. The others are independent,
but 4b and 4a both change `client.rs`, and 4d and 4e both change `l4_proxy.rs`.

## Where the items deferred to Phase 4 went

| Item | From | PR |
|---|---|---|
| A late timer lifts the next ejection | Phase 3 notes | 4a, done |
| Upload half of the reuse rule, `is_ready()` at checkout | Phase 3 notes | 4b, done |
| No time limit on `TLSRoute` Terminate handshakes | Phase 3 notes | 4d, done |
| HTTP/2 connections to unused targets stay open, with their entry in `Upstream::h2` | Phase 3 notes | 4c, done |
| A `dp-deep.yml` step for `minkgw-dataplane` with its first `dp_model` | Phase 1 and 2 notes | #97 (3e), done |

The install, ACK, handshake and HTTP 500 checks of the grant section, which 2a
deferred to "a dataplane PR", have no PR yet. They are not part of §5, so they
stay open after this phase.

## 4a: worker races and ejections per pool

Product bugs found. Each has a test that failed before the fix:

1. Two workers could each see two ready endpoints and eject one, which left the
   pool without any until the first ejection ended (10 s by default).
2. While an endpoint was ejected in one pool, failures in another pool did not
   eject it there. That affects two Services that share an endpoint, and every
   Service whose endpoints change during an ejection, because it gets a new pool.
3. A failure recorded after an ejection had ended but before its timer had run
   was ignored, or started an ejection that the old timer lifted at once.
4. Two workers returning connections could exceed the budget of 1,024 idle
   HTTP/1 connections, on the fast path and after either way of evicting.

The first and last are reproductions against the threaded Rust code with a forced
schedule. They say nothing about how often this happens in production.

How it works now:

- `Pool` in the core owns its ejections and their ends, behind a mutex that only
  ejections and their timers take. The check for another ready endpoint and the
  update of the flag are one step. `readmit` names the end of its ejection, so a
  late timer does nothing. Selection reads the atomic flags without the mutex.
  If it finds no ready endpoint, it scans once more under the mutex, because the
  ready endpoint can change during a scan.
- `Outliers` keeps the failure history per address, as before: the run of 5xx
  responses and the count that makes ejections longer. Ejections in several pools
  during one outage raise the count once, else an endpoint that five Services
  share would be out five times as long. §5.1 does not cover this.
- The HTTP/1 pool reserves a place with a compare-and-swap before it inserts a
  connection. If another worker takes the place that an eviction freed, `put`
  evicts once more, then drops the connection. `idle_total` counts reserved places, so it can briefly be above
  the number of idle connections, never below.

Tests:

- `race.rs` in `minkgw-model-check` stops a worker thread at a named checkpoint.
  §5.1 proposes a field in each instance under test. A thread-local gate needs no
  field and cannot affect other threads. The calls exist only under
  `cfg(all(test, not(coverage)))`.
- The checkpoints are between a check and the step that relies on it, so the tests
  also fail if the check under the lock or the reservation is removed.

Contention, measured once with a throwaway benchmark on 4 cores (median of 7, ns
per round, each thread with its own target):

| Work | Threads | Before | After |
|---|---:|---:|---:|
| return and take | 1 | 191 | 185 |
| return and take | 4 | 1,466 | 832 |
| return and take | 16 | 5,197 | 3,293 |
| return with a full budget | 1 | 4,483 | 4,242 |
| return with a full budget | 4 | 15,581 | 14,621 |
| return with a full budget | 16 | 278,824 | 284,374 |

Read this as "not slower": the runs vary, and nothing explains a real gain. No
Loom test was added, because the pool uses a mutex and the budget is one atomic.

Open findings:

- A return to a target that already has 256 idle connections still evicts another
  target's connection first if the budget is full. This was so before 4a. Fixed
  in 4b.
- The run of 5xx responses is shared by address, so responses to one Service count
  towards, or clear, the run of another Service with the same endpoint.

## 4b: reuse of HTTP/1 connections

Product bugs found. Each has a test that failed before the fix or fails without it:

1. A backend that answered before the upload had ended got its connection pooled
   with the upload still running. The next request to that backend took it and
   waited for the first client.
2. A return to a full target evicted another target's connection when the budget
   was full, and was then dropped itself.

How it works now:

- `Exchange` in `client.rs` has one flag for each body, set by `TrackedBody`. A
  lease starts as not reusable. It becomes reusable with an HTTP/1 response that
  is no upgrade, and returns its connection only if both flags are set by then.
- A request body of known length is also complete after that many bytes. §5.2
  does not list this case. The HTTP/1 client drops such a body without polling it
  again, and over HTTP/2 the end of the client's stream may come in a later
  frame. Without the rule, those uploads would never reuse a connection. The
  length is read once, at the start: the hint of a limited body can reach zero
  before the body ends.
- `take` drops an idle connection that is locked or not ready, and counts it as
  `idle_not_ready`.
- `put` checks the target before it evicts. Two workers that return to the same
  target when it has one place left can still both evict. One of the two
  connections is then dropped, and the budget holds.
- `handshake` is separate from the dial and takes any stream. The pool tests use
  it over `TestIo`, so they run the production builder and driver.

Tests:

- `reuse_tests.rs`: the nine pairs and the early response with two clients,
  through the real server, the proxy and loopback sockets. The nine pairs passed
  before the fix. A probe around each body shows that the last data frame of a
  known length and the trailers are not followed by another poll.
- `client.rs`: abandonment and the next exchange over loopback; release of the
  lease, upgrade and checkout over `TestIo`.
- Ten faults were put into `client.rs` by hand, among them a tracker that waits
  for `None`, and each made at least one test fail. They are not in the suite.

Does the check at checkout cost reuse? In a throwaway release benchmark on 4
workers, 40,000 GETs from 1, 4, 16 and 64 clients dialled once per client, and
no connection was found not ready. That is one machine with a loopback backend.

The drain row of §5.2 is left to 4e and 4f. `serve.rs` already tests that an idle
keep-alive connection does not hold up the drain.

## 4c: HTTP/2 connections and UDP sessions

Product bugs found. Each has a test that failed before the fix:

1. An HTTP/2 connection to a target without requests stayed open until the
   backend closed it, and the target's entry in `Upstream::h2` stayed for ever.
2. A reset of one HTTP/2 stream, by the backend or because the client's upload
   failed, marked the shared connection as broken. Other streams went on, but the
   next request that would have used the connection dialled a new one.
3. The kernel reports an unreachable UDP backend once. If the send of the
   client's next datagram got that error, the reply pump never saw it: the
   datagram was lost, and the session stayed with the dead backend.

How it works now:

- The sweep that expires idle HTTP/1 connections also visits the HTTP/2 sets. It
  drops broken connections at once, and all that no stream uses once the target
  has had no request for 300 s (`H2_IDLE_TIMEOUT`), then forgets empty sets.
  The metric event is `h2_idle_expired`.
- This does not look at the config. A target that no config uses gets no
  requests, so its connections close 300 to 310 s after the last one. One that is
  still configured but quiet loses its connections too, and dials again.
- The timeout is per target, not per connection: requests rotate through 32
  connections, and a set that is not full dials for every request. So one per
  connection would make a quiet target dial all the time. 300 s is a judgement,
  not a measurement.
- A request only sets a flag. The sweep reads the clock.
- `Lease::send` is the part of `Upstream::send` after the lease, as §5.2 asks.
- A UDP send that fails with connection refused, host unreachable or network
  unreachable replaces the session and sends the datagram through the new one.
  Other errors, such as a datagram that is too large, keep the session.

Tests:

- `client.rs`, over `TestIo` with the production handshake and Rama's HTTP/2
  server as the peer: one of two streams is cancelled before the headers, during
  the upload or during the download, is reset, or its upload fails. The three
  cancellations passed before the fixes.
- `client.rs`, with paused time: unused connections close, streams keep theirs.
  The TLS test with ALPN also checks the close over loopback.
- `udp_proxy.rs`: one session slot, a reload and a backend that dies. This passed
  before the fix.

Open finding: a client that keeps sending to a UDP backend that vanished without
an ICMP error keeps its session, because its own datagrams count as activity.

## 4d: a time limit for TLS handshakes

Branch `claude/mip-0004-p4d-handshake-limit`, from `main`, independent of 4a to
4c.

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

## 4e: sessions take part in the drain

Product bugs found. The tests fail without the fix:

1. After `SIGTERM` the process exited as soon as the HTTP requests were done.
   TCP, `TLSRoute`, WebSocket and UDP sessions did not count, so they were cut,
   without any HTTP traffic at once.
2. The listener manager did not know about the drain. It went on accepting TCP
   and UDP clients, and binding ports, until the process exited.

How it works now:

- `Drain` in the core has a start signal and a count of holds. Accept loops, UDP
  loops, the listener manager and every accepted L4 connection own one. The hold
  of a connection is taken before its task is spawned, by the accept loop, which
  has one. The loops take theirs on first poll, before they have any session.
- `drain_listeners` in `rama/mod.rs` keeps Rama's shutdown guard until the last
  hold is gone. So all protocols share the one limit, `MINKGW_DRAIN_SECONDS`.
- An upgraded connection runs on the graceful executor. It is spawned while its
  HTTP connection still has the guard.
- At the start of the drain the TCP listeners close and nothing is bound any
  more, whatever config arrives. The UDP socket stays open for clients that have
  a working session, and closes after the last one. A dead session is not
  replaced during the drain. A client whose backend has no address
  has no traffic to finish, so it does not hold the drain.
- `run` is split: `serve_gateway` has everything that holds the guard, and the
  tests call it.

What operators will notice: a pod with a session that stays open takes the full
25 s and exits with status 1. That is always so with UDP clients at the default
idle timeout of 60 s, unless their last datagram was 35 s before `SIGTERM`.

Tests:

- `drain_tests.rs` in the core: `run_l4_proxy` with real sockets. The clock is
  paused only to skip ticks and the idle timeout, never while I/O is awaited.
- `rama/drain_tests.rs`: TCP, WebSocket and UDP each hold the guard and work
  during the drain, with the listener manager on its own thread; one session
  runs into the limit.
- Eleven faults were put into the code by hand, among them a plain spawn for
  upgrades and a listener manager that goes on, and each made a test fail. They
  are not in the suite.
- Test listeners take ports below the ephemeral range, each once per process.
  Ports that were merely free a moment ago collided between parallel tests.

`make perf-gate` counts about 4.6% more instructions for the idle listener manager
(limit 5%), because each pass also polls the drain signal.

Open findings:

- An HTTP or HTTPS connection that was accepted but not yet picked up by the
  stack when the drain starts is closed without an answer. This was so before.
  `preStopSeconds` makes it rare.
- WebSocket connections have no idle timeout. One whose client vanished holds
  the drain until the limit.

The subprocess tests, with exit status and a shorter HTTP request, are 4f.

## 4f: the drain of the real process

`crates/minkgw-dataplane/tests/drain.rs` starts the dataplane binary with a config
from a mock controller and sends it `SIGTERM`.

Product bug found. The test fails without the fix:

- The handler for `SIGTERM` was installed only after the first config. The
  dataplane is process 1 in its container, for which the kernel ignores a signal
  without a handler. So a pod that was deleted before its first config stayed until
  the first-config timeout or the end of the grace period.

How it works now: `StopSignal` in the core installs the handler before anything
else starts, and its one watcher serves both the startup and the drain, so no
signal is lost in between. Before the first config nothing is served, so the
process exits at once with status 0. A request to stop also comes before a
config that arrived at the same time, and before the first-config timeout.

Tests:


- TCP, WebSocket and UDP each run alone, and all together with an HTTP request
  that ends first. Each case runs once to status 0 and once with one session
  active until the limit, to status 1.
- During the drain, `/readyz` answers 503, TCP connections are refused, datagrams
  of new UDP clients are dropped, and every session exchanges data, also after the
  HTTP request has ended.
- The health and metrics ports are fixed, so the tests run one at a time, and fail
  if something else on the machine uses 8081 or 9090.
- Waits are for events, with a limit of 20 s. Two times must be long enough for a
  slow machine: the UDP idle timeout (3 s) between two datagrams, and the drain
  limit (2 s) for the steps before it. The process may exit up to 8 s after the
  limit, and an active session must have had a reply in the last second before it. The nine tests take 17 s, nearly all of it
  these two times.
- Eight faults were put into the code by hand, among them status 0 after the limit
  and new UDP clients during the drain, and each made a test fail. They are not in
  the suite.

Also here, for 4c: the test of a UDP send that finds its backend dead now injects
the error. Before, it relied on a closed port staying unused and on the error
arriving before the second send. The drain test of a dead session, from 4e, now
closes its backend only after the session exists, and waits for the error.

The subprocess test does not run the dataplane as process 1, which needs a PID
namespace and so privileges. Without the fix it sees death by signal instead of
status 0. Checked once by hand with `unshare --pid`: without the fix the process
still ran 5 s after `SIGTERM`, with it the process exits at once.

## 4g: every order of the worker steps, and the end of the phase

No product bug found. The two races of 4a and its other schedules now run in every
order, not only in the one that a test forces.

- `race::Stepped` in `minkgw-model-check` runs a worker thread from one checkpoint
  to the next. A step of the model is one such run, so production code decides
  what happens, on real threads, but only one runs at a time. The checkpoints are
  those of 4a. Each lies between a check and the update that relies on it.
- `dp_model/ejection.rs` in the core: workers report failures and select
  endpoints, the clock moves, and due timers run one at a time, possibly late. No
  pool may be without a ready endpoint, no selection may fail, each ejection lasts
  until its own timer runs, and one outage counts once across pools.
- Each timer reports to the model when it is registered, before the clock may
  move, and is held once it is due until its own step. So a worker can run between
  two timers of one tick, which a test checks in both orders.
- `rama/dp_model/budget.rs` in the adapter: workers return connections to a pool
  with 1,023 or 1,024 idle ones, with and without an expired one, while requests
  take some and the sweep runs. The places must cover the idle connections and
  never exceed 1,024. A return is dropped only if its target is full or it has
  lost its place twice.
- Eight faults are found with their exact trace. Among them are the races of
  §5.1, in four steps for ejections and four for the budget.

| World | States | Edges |
|---|---:|---:|
| ejections from one pool | 136 | 282 |
| ejections from two pools | 156 | 282 |
| ejections of three endpoints | 629 | 1,455 |
| returns to the last place | 48 | 69 |
| returns to a full pool, without and with an expired connection | 160, 231 | 275, 422 |
| three workers, one pool of 2 or 3 endpoints (deep) | 1,310, 4,159 | 3,988, 13,759 |
| three workers, two pools (deep) | 4,793 | 15,617 |
| three workers return connections, 4 variants (deep) | 2,351 to 7,920 | 6,313 to 26,543 |

The deep worlds add about 25 s to the core step of `dp-deep.yml` and 32 s to the
dataplane step on 4 cores, of the 20 minutes that the job has. Its filter picks
them up, so the workflow did not change. Fourth operations were tried and left
out: the search for two pools took 101 s when due timers still
ran together, that for returns over 4 minutes.

Bounds: a run between two checkpoints is one step, so orders within one, such as
an eviction that loses its target to another worker, are not covered. Nor are
memory orderings.

Also here: the drain test with an active session counted its silence from a time
before any exchange. It now needs a reply first.

Cumulative instructions with 4g since 96cf428, the last commit before Phase 4. Some
counts vary by about 1% between runs:

| Scenario | Difference |
|---|---:|
| `plan_request_exact` | 0.00% |
| `plan_request_prefix_scan` | +1.60% |
| `plan_request_no_match` | -1.88% |
| `apply_config_cold` | +0.30% |
| `apply_config_endpoint_update` | 0.00% |
| `frontend_tls_select` | 0.00% |
| `listener_manager_idle_100_ticks` | +4.64% |
| `compile_config` | +0.21% |

All are within the limit of 5%. The largest is the drain signal that the listener
manager polls in each pass since 4e. The HTTP/1 pool is not in the gate; 4a has a
benchmark of its contention.

## Known limits

Phase 4 is complete. These stay as they are until somebody takes them up:

| Limit | From |
|---|---|
| WebSocket connections have no idle timeout. One whose client vanished stays open, and holds the drain until its limit. Since [closed](mip-0004-followups-notes.md#websocket-idle-timeout) | 4e |
| A connection that was accepted but not yet picked up by the HTTP stack when the drain starts is closed without an answer. `preStopSeconds` makes it rare | 4e |
| A pod with a session that stays open, or with recent UDP clients at the default idle timeout, drains for the full 25 s and exits with status 1 | 4e |
| The TCP connect and TLS handshake to an HTTP backend have only the timeouts of the route | 4d |
| A client that keeps sending to a UDP backend that vanished without an ICMP error keeps its session | 4c |
| Two returns to one target with one place left can both evict, and one is then dropped. The budget holds | 4b |
| The run of 5xx responses is shared by all Services with the same endpoint address | 4a |
| The install, ACK, handshake and HTTP 500 checks of the grant section | Phase 2 |
