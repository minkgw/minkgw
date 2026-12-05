The Envoy `ext_authz` v3 protobuf subset, vendored as a minimal
self-contained schema from
[envoyproxy/envoy](https://github.com/envoyproxy/envoy) (Apache-2.0) along
with `google/rpc/status.proto` (Apache-2.0) and the Google Protobuf
well-known types `google/protobuf/{any,timestamp,wrappers}.proto`
(BSD-3-Clause): the data plane speaks `envoy.service.auth.v3.Authorization/Check`
to external authorization bridges.
