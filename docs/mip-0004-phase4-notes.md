# MIP-0004 Phase 4 Notes

Restart-survival notes for Phase 4 of `docs/mip-0004-dp-verification.md`.
Process rules (branches, reviews, toolchain) are in the Phase 1 notes.

## PR plan

| PR | Content |
|---|---|
| 4a, branch `claude/mip-0004-p4a-worker-races` | §5.1: ejection races, ejections per pool, the idle connection budget |
| 4b | §5.2, HTTP/1: split the dial from the handshake for `TestIo`; reuse only after the upload has finished too; `is_ready()` at checkout; abandonment and the next exchange; early response with two clients; the nine reuse pairs |
| 4c | §5.2, HTTP/2 and UDP: cancel one of two streams on a shared connection; UDP with one session slot, a reload and a dead peer; close HTTP/2 connections to targets that no config uses any more |
| 4d | A time limit for the TLS handshakes of `TLSRoute` Terminate. Check whether HTTPS listeners need one as well |
| 4e | §5.3, product change: TCP, `TLSRoute`, WebSocket and UDP sessions hold the shutdown guard; listeners and new UDP peers stop when the drain starts |
| 4f | §5.3, evidence: the subprocess tests for each protocol alone and for all together, with normal and timed-out drain |
| 4g | Deep tier: every order of the worker steps of 4a as a `dp_model`, and the phase-end comparison `make perf-gate PERF_BASE=<commit before Phase 4>` |

4c needs the handshake split of 4b, and 4f needs 4e. The others are independent,
but 4b and 4a both change `client.rs`, and 4d and 4e both change `l4_proxy.rs`.

## Where the items deferred to Phase 4 went

| Item | From | PR |
|---|---|---|
| A late timer lifts the next ejection | Phase 3 notes | 4a, done |
| Upload half of the reuse rule, `is_ready()` at checkout | Phase 3 notes | 4b |
| No time limit on `TLSRoute` Terminate handshakes | Phase 3 notes | 4d |
| HTTP/2 connections to unused targets stay open, with their entry in `Upstream::h2` | Phase 3 notes | 4c |
| A `dp-deep.yml` step for `minkgw-dataplane` with its first `dp_model` | Phase 1 and 2 notes | #97 (3e), done |

The install, ACK, handshake and HTTP 500 checks of the grant section, which 2a
deferred to "a dataplane PR", have no PR yet. They are not part of §5.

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
  target's connection first if the budget is full. This was so before 4a.
- The run of 5xx responses is shared by address, so responses to one Service count
  towards, or clear, the run of another Service with the same endpoint.
