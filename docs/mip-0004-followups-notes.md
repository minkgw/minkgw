# MIP-0004 Follow-ups Notes

Notes on the follow-ups in §9 of `docs/mip-0004-dp-verification.md` that were
done for release 0.8.0.

## WebSocket idle timeout

Branch `claude/websocket-idle-timeout`. An upgraded connection was joined with
`tokio::io::copy_bidirectional` and had no limit, so one whose client vanished
stayed open and held the drain.

How it works now:

- `copy_upgraded` in the core (`upgrade.rs`) runs the same Tokio copy under the
  `IdleDeadline` of the L4 sessions. Each read or write that moves bytes, in
  either direction, moves the deadline. A blocked write and a half-closed session
  time out too. Both streams are then dropped, without a WebSocket close frame,
  because the proxy does not parse frames.
- The setting goes from `dataplane.websocketIdleTimeoutSeconds` (chart) to
  `MINKGW_DATAPLANE_WEBSOCKET_IDLE_TIMEOUT_SECONDS` (controller) to
  `MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS` (dataplane pod). The default is 3600.
  With `0` the plain Tokio copy runs, as before.
- The L4 copy itself was not reused: its buffers are 16 KiB per direction, twice
  Tokio's, and WebSockets have no connection limit of their own.
- Cost: requests that are not upgraded only carry one more field in
  `ProxyService`. An upgraded session has one timer, which is reset only when it
  fires, and reads the clock once per wakeup and once per read or write of bytes.
  This was not measured: `make perf-gate` has no WebSocket scenario.

Tests, on the paused clock except the last:

- `upgrade_tests.rs` in the core, with the scripted ends of the L4 idle tests:
  the exact deadline, traffic in each direction, a blocked and a partial write, a
  half-closed session, a clean end, and no timeout.
- `upgrade_tests.rs` in `minkgw-dataplane`: a WebSocket through the HTTP server
  and the proxy over in-memory connections. The idle one is closed on both sides
  and ends the drain; without a timeout it stays open.
- `tests/drain.rs`, in real time: the process applies the environment variable.

`TCPRoute` and `TLSRoute` sessions do not have this gap. They already close after
`L4_IDLE_TIMEOUT_SECS` without bytes (3600 by default). Two differences remain,
and were left alone: the chart and the provisioner do not set that variable, so
every provisioned pod uses the default, and `0` means the default, not "off".

## Backend connect timeout

Branch `claude/backend-connect-timeout`, from `main`. Phase 4d left it open.

Every new backend connection goes through `ConnectLimit::run` (`connect.rs` in
the core). The TCP connect and the TLS handshake share one limit, 10 s by
default.

| Dial path | Before | Now |
|---|---|---|
| HTTP/1, HTTP/2 and WebSocket (`Upstream::connect`) | Route timeouts only | The limit |
| `TCPRoute`, `TLSRoute` passthrough | 5 s | The limit |
| `TLSRoute` Terminate | 5 s, then 10 s for the backend's handshake | The limit for both |
| Mirrors | 5 s with sending the head | The same, or the limit if it is shorter |
| `ExternalAuth` | `MINKGW_EXT_AUTHZ_TIMEOUT_MS`, 5 s, for the whole call | Unchanged |

The setting takes the path of the drain window: `dataplane.backendConnectTimeoutSeconds`,
`MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS` on the controller,
`MINKGW_BACKEND_CONNECT_TIMEOUT_SECONDS` on the dataplane. `0` disables it. With
`0`, only the kernel ends a TCP connect to an L4 backend, and nothing ends its
TLS handshake.

Decisions:

- **502, not 504.** Gateway API defines 504 for the timeouts of the route. The
  limit is not one of them, and a connect that the kernel gives up on, or that is
  refused, already answered 502. The request never reached the backend, so it is
  retried like those, for every method.
- **The route's timeout wins a tie.** `timeouts.request: 10s` ends together with
  the default limit. `ProxyService::attempt` reports a connect failure at or after
  the attempt's deadline as the route's timeout, so the client always gets 504.
- **A route timeout during the dial does not eject**, as before. It can be
  shorter than a healthy connect takes. So with a route timeout of at most the
  limit, an endpoint that never answers stays in rotation.
- L4 connect failures do not eject, as before.

Tests, on the paused clock. A backend with a full accept queue leaves the TCP
connect hanging, and a listener that nobody accepts from leaves the TLS handshake
hanging, so only a timer can end the wait:

- `rama/connect_timeout_tests.rs`: status, time, metric and ejection for HTTP/1,
  WebSocket, h2c and gRPC; retry on another endpoint; route timeouts that are
  shorter, equal and longer; `0`; a slow answer after the dial.
- `l4_proxy.rs`: `TCPRoute`, passthrough and Terminate. `l4_idle_tests.rs`: the
  connect and the handshake share the limit. `mirror.rs`: the shorter limit wins.
- `connect.rs`, the provisioner and the chart tests: the setting.

Known limit: the full accept queue relies on Linux dropping the SYN.
