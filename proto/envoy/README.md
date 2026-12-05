The Envoy `ext_authz` v3 protobuf subset, vendored as a minimal
self-contained schema from
[envoyproxy/data-plane-api@a132ef48](https://github.com/envoyproxy/data-plane-api/tree/a132ef48594d0b5242d5c0edb13e3c6ba7f42e2f/envoy/service/auth/v3)
(revision `a132ef48594d0b5242d5c0edb13e3c6ba7f42e2f`, Apache-2.0) along with
`google/rpc/status.proto` (Apache-2.0) and the Google Protobuf well-known
types `google/protobuf/{any,timestamp,wrappers}.proto` (BSD-3-Clause):
the data plane speaks `envoy.service.auth.v3.Authorization/Check` to
external authorization bridges.
