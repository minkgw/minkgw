# MIP-0004 Follow-up Notes

Follow-ups of `docs/mip-0004-dp-verification.md` §9 that were done after the
close-out.

## TLSRoute parents on ListenerSets

A `TLSRoute` can name a `ListenerSet` in `parentRefs` (§8).

- **Binding.** Only the listeners of the named parent are relevant, as Gateway
  API v1.7.1 (GEP-1713) requires. `allowedRoutes.namespaces.from: Same` means the
  ListenerSet's namespace. A ListenerSet that is not accepted rejects the route
  with its own reason, as for `HTTPRoute`.
- **Compilation.** An entry carries the Gateway that owns the ListenerSet, so
  `scope_config` puts it in that slice. The certificate needs a `ReferenceGrant`
  from `ListenerSet`; one from the Gateway does not count. Listener names are
  unique only within their parent, so attachments are told apart by parent.
- **Precedence.** Data planes merge the TLSRoute entries of one port and hostname
  and take the certificate of the first. A ListenerSet that has just lost a
  hostname stays accepted until it reconciles, so the compiler emits entries only
  for the parent with precedence: the Gateway, then the older ListenerSet.
- **Status.** `attachedRoutes` of a ListenerSet's TLS listeners counts TLSRoutes.
  The Gateway's count checks the parent's kind, because a ListenerSet may have the
  Gateway's name and namespace.

Tests:

- `tls_route_rotation_tests.rs` runs the rotation trace of §4.2 also with A in
  ListenerSet `apps/ls`, from the Secrets to the installed config. It replaces
  `a_tls_route_does_not_bind_to_a_healthy_listener_set`.
- The Secret event tests in `esr_model/scenarios.rs` attach real TLSRoutes in
  place of synthetic entries. `converges_tls_route_on_a_listener_set` deletes and
  creates the Gateway, the ListenerSet and the route in every interleaving.
- Unit tests cover binding, namespaces, scoping, precedence, revoked grants and
  the counts, and `conformance_tests.rs` the SNI decision per parent. The upstream
  suite has no test of a TLSRoute on a ListenerSet, and the cluster suite was not
  run.
