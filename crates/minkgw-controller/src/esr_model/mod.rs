//! Bounded model check of controller reconcile convergence (MIP-0003).
//!
//! Explores every interleaving of the real reconcile functions against a
//! modelled API server ([`api_server`]), `kube-runtime` scheduler
//! ([`scheduler`]), and bounded user actions, then checks termination,
//! resting-place stability, and convergence against a fresh controller started
//! on the cleaned cluster inputs ([`checker`]).

pub(crate) mod api_server;
pub(crate) mod checker;
pub(crate) mod election;
pub(crate) mod explorer;
pub(crate) mod identity;
mod identity_scenarios;
pub(crate) mod kinds;
pub(crate) mod properties;
mod request_scenarios;
pub(crate) mod scenarios;
pub(crate) mod scheduler;
pub(crate) mod world;

pub(crate) mod mutations {
    use std::cell::Cell;

    thread_local! {
        static OMIT_GATEWAY_DELETION_EVENT: Cell<bool> = const { Cell::new(false) };
        static IGNORE_GATEWAY_ATTACHED_ROUTES_CHANGE: Cell<bool> = const { Cell::new(false) };
        static SKIP_ROUTE_STATUS_CLEANUP: Cell<bool> = const { Cell::new(false) };
        static FORCE_GATEWAY_STATUS_REWRITE: Cell<bool> = const { Cell::new(false) };
        static RAW_PRUNE_REMOVAL: Cell<bool> = const { Cell::new(false) };
        static BLIND_SPEC_CHANGES: Cell<bool> = const { Cell::new(false) };
        static DROP_FOREIGN_STATUS_ENTRIES: Cell<bool> = const { Cell::new(false) };
        static RETAIN_DANGLING_ROUTE_PARENT: Cell<bool> = const { Cell::new(false) };
        static CORRUPT_COMPILED_CONFIG_ON_NON_FRESH: Cell<bool> = const { Cell::new(false) };
        static COMPILING_FRESH_ORACLE: Cell<bool> = const { Cell::new(false) };
        static ANCHOR_LEASE_AT_RESPONSE_TIME: Cell<bool> = const { Cell::new(false) };
        static RELEASE_LEASE_DESPITE_UNCONFIRMED_DRAIN: Cell<bool> = const { Cell::new(false) };
        static COMPARE_WALL_CLOCK_FOR_TAKEOVER: Cell<bool> = const { Cell::new(false) };
        static SKIP_PRESERVE_LAST_TRANSITION_TIMES: Cell<bool> = const { Cell::new(false) };
        static SKIP_GATEWAY_STATUS_RV: Cell<bool> = const { Cell::new(false) };
        static WITHDRAW_KEY_BEFORE_ROLLOUT: Cell<bool> = const { Cell::new(false) };
        static L4_COMPILE_IGNORES_LISTENER_NAMESPACES: Cell<bool> = const { Cell::new(false) };
        static L4_COMPILE_TRUSTS_RECONCILED_GRANTS: Cell<bool> = const { Cell::new(false) };
        static LISTENER_SELECTOR_IGNORES_EXPRESSIONS: Cell<bool> = const { Cell::new(false) };
        static POLICY_KEEPS_LAST_TARGET_ONLY: Cell<bool> = const { Cell::new(false) };
        static POLICY_WITH_PRECEDENCE_COUNTS_AS_VALID: Cell<bool> = const { Cell::new(false) };
        static POLICY_TARGET_GROUP_IGNORED: Cell<bool> = const { Cell::new(false) };
        static POLICY_EVENT_FOR_ONE_TARGET_ONLY: Cell<bool> = const { Cell::new(false) };
        static NAMED_TARGET_PORT_IS_THE_SERVICE_PORT: Cell<bool> = const { Cell::new(false) };
        static ONE_SLICE_PER_PORT_NAME: Cell<bool> = const { Cell::new(false) };
        static PORT_NAMES_CHANGE_SILENTLY: Cell<bool> = const { Cell::new(false) };
        static SLICES_STAND_FOR_THEIR_SERVICE: Cell<bool> = const { Cell::new(false) };
        static OVERLAPPING_HOSTNAMES_CONFLICT: Cell<bool> = const { Cell::new(false) };
        static REJECTED_LISTENERS_ARE_LEFT_OUT: Cell<bool> = const { Cell::new(false) };
        static UNREADABLE_OBJECT_FAILS_THE_WATCH: Cell<bool> = const { Cell::new(false) };
        static ROUTES_HAVE_NO_BUDGET: Cell<bool> = const { Cell::new(false) };
        static ROUTES_OVER_BUDGET_ARE_DROPPED: Cell<bool> = const { Cell::new(false) };
        static SMALL_BUDGETS: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) struct MutationGuard {
        slot: &'static std::thread::LocalKey<Cell<bool>>,
        prev: bool,
    }

    impl Drop for MutationGuard {
        fn drop(&mut self) {
            self.slot.with(|c| c.set(self.prev));
        }
    }

    fn set(slot: &'static std::thread::LocalKey<Cell<bool>>) -> MutationGuard {
        let prev = slot.with(|c| c.replace(true));
        MutationGuard { slot, prev }
    }

    pub(crate) fn omit_gateway_deletion_event() -> bool {
        OMIT_GATEWAY_DELETION_EVENT.with(Cell::get)
    }

    pub(crate) fn with_omit_gateway_deletion_event() -> MutationGuard {
        set(&OMIT_GATEWAY_DELETION_EVENT)
    }

    pub(crate) fn ignore_gateway_attached_routes_change() -> bool {
        IGNORE_GATEWAY_ATTACHED_ROUTES_CHANGE.with(Cell::get)
    }

    pub(crate) fn with_ignore_gateway_attached_routes_change() -> MutationGuard {
        set(&IGNORE_GATEWAY_ATTACHED_ROUTES_CHANGE)
    }

    pub(crate) fn skip_route_status_cleanup() -> bool {
        SKIP_ROUTE_STATUS_CLEANUP.with(Cell::get)
    }

    pub(crate) fn with_skip_route_status_cleanup() -> MutationGuard {
        set(&SKIP_ROUTE_STATUS_CLEANUP)
    }

    pub(crate) fn force_gateway_status_rewrite() -> bool {
        FORCE_GATEWAY_STATUS_REWRITE.with(Cell::get)
    }

    pub(crate) fn with_force_gateway_status_rewrite() -> MutationGuard {
        set(&FORCE_GATEWAY_STATUS_REWRITE)
    }

    pub(crate) fn raw_prune_removal() -> bool {
        RAW_PRUNE_REMOVAL.with(Cell::get)
    }

    pub(crate) fn with_raw_prune_removal() -> MutationGuard {
        set(&RAW_PRUNE_REMOVAL)
    }

    pub(crate) fn blind_spec_changes() -> bool {
        BLIND_SPEC_CHANGES.with(Cell::get)
    }

    pub(crate) fn with_blind_spec_changes() -> MutationGuard {
        set(&BLIND_SPEC_CHANGES)
    }

    pub(crate) fn drop_foreign_status_entries() -> bool {
        DROP_FOREIGN_STATUS_ENTRIES.with(Cell::get)
    }

    pub(crate) fn with_drop_foreign_status_entries() -> MutationGuard {
        set(&DROP_FOREIGN_STATUS_ENTRIES)
    }

    pub(crate) fn retain_dangling_route_parent() -> bool {
        RETAIN_DANGLING_ROUTE_PARENT.with(Cell::get)
    }

    pub(crate) fn with_retain_dangling_route_parent() -> MutationGuard {
        set(&RETAIN_DANGLING_ROUTE_PARENT)
    }

    pub(crate) fn corrupt_compiled_config_on_non_fresh() -> bool {
        CORRUPT_COMPILED_CONFIG_ON_NON_FRESH.with(Cell::get)
    }

    pub(crate) fn with_corrupt_compiled_config_on_non_fresh() -> MutationGuard {
        set(&CORRUPT_COMPILED_CONFIG_ON_NON_FRESH)
    }

    /// The TCP/UDP compile attaches a route to every listener that its
    /// parentRef addresses, whatever the listener's `allowedRoutes.namespaces`
    /// (as up to `0.8.0`).
    pub(crate) fn l4_compile_ignores_listener_namespaces() -> bool {
        L4_COMPILE_IGNORES_LISTENER_NAMESPACES.with(Cell::get)
    }

    pub(crate) fn with_l4_compile_ignores_listener_namespaces() -> MutationGuard {
        set(&L4_COMPILE_IGNORES_LISTENER_NAMESPACES)
    }

    /// The TCP/UDP/TLS compile uses every backend that the route's reconciler
    /// kept, without reading the ReferenceGrants again (as up to `0.8.0`).
    pub(crate) fn l4_compile_trusts_reconciled_grants() -> bool {
        L4_COMPILE_TRUSTS_RECONCILED_GRANTS.with(Cell::get)
    }

    pub(crate) fn with_l4_compile_trusts_reconciled_grants() -> MutationGuard {
        set(&L4_COMPILE_TRUSTS_RECONCILED_GRANTS)
    }

    /// A Gateway's `allowedListeners` selector is read without its
    /// `matchExpressions` (as up to `0.8.0`).
    pub(crate) fn listener_selector_ignores_expressions() -> bool {
        LISTENER_SELECTOR_IGNORES_EXPRESSIONS.with(Cell::get)
    }

    pub(crate) fn with_listener_selector_ignores_expressions() -> MutationGuard {
        set(&LISTENER_SELECTOR_IGNORES_EXPRESSIONS)
    }

    /// A `BackendTLSPolicy` is stored for the last of its `targetRefs` only (as
    /// up to `0.8.0`).
    pub(crate) fn policy_keeps_last_target_only() -> bool {
        POLICY_KEEPS_LAST_TARGET_ONLY.with(Cell::get)
    }

    pub(crate) fn with_policy_keeps_last_target_only() -> MutationGuard {
        set(&POLICY_KEEPS_LAST_TARGET_ONLY)
    }

    /// The compiler takes the `BackendTLSPolicy` that has a target for a valid
    /// one, whether or not its CA was found.
    pub(crate) fn policy_with_precedence_counts_as_valid() -> bool {
        POLICY_WITH_PRECEDENCE_COUNTS_AS_VALID.with(Cell::get)
    }

    pub(crate) fn with_policy_with_precedence_counts_as_valid() -> MutationGuard {
        set(&POLICY_WITH_PRECEDENCE_COUNTS_AS_VALID)
    }

    /// A policy's target in another API group that is named like a Service is
    /// taken for the Service (as up to `0.8.0`).
    pub(crate) fn policy_target_group_ignored() -> bool {
        POLICY_TARGET_GROUP_IGNORED.with(Cell::get)
    }

    pub(crate) fn with_policy_target_group_ignored() -> MutationGuard {
        set(&POLICY_TARGET_GROUP_IGNORED)
    }

    /// A changed policy wakes the siblings on one of its targets only.
    pub(crate) fn policy_event_for_one_target_only() -> bool {
        POLICY_EVENT_FOR_ONE_TARGET_ONLY.with(Cell::get)
    }

    pub(crate) fn with_policy_event_for_one_target_only() -> MutationGuard {
        set(&POLICY_EVENT_FOR_ONE_TARGET_ONLY)
    }

    /// A `targetPort` that is a name is taken for the number of the Service
    /// port, and the names of the slices' ports are not read (as up to `0.8.1`).
    pub(crate) fn named_target_port_is_the_service_port() -> bool {
        NAMED_TARGET_PORT_IS_THE_SERVICE_PORT.with(Cell::get)
    }

    pub(crate) fn with_named_target_port_is_the_service_port() -> MutationGuard {
        set(&NAMED_TARGET_PORT_IS_THE_SERVICE_PORT)
    }

    /// A port name has the endpoints of one slice only, whichever comes last.
    pub(crate) fn one_slice_per_port_name() -> bool {
        ONE_SLICE_PER_PORT_NAME.with(Cell::get)
    }

    pub(crate) fn with_one_slice_per_port_name() -> MutationGuard {
        set(&ONE_SLICE_PER_PORT_NAME)
    }

    /// The compiler is not woken when only the names of a slice's ports change.
    pub(crate) fn port_names_change_silently() -> bool {
        PORT_NAMES_CHANGE_SILENTLY.with(Cell::get)
    }

    pub(crate) fn with_port_names_change_silently() -> MutationGuard {
        set(&PORT_NAMES_CHANGE_SILENTLY)
    }

    /// A Service that the controller has not seen gets the endpoints of its
    /// slices, as up to `0.8.3`.
    pub(crate) fn slices_stand_for_their_service() -> bool {
        SLICES_STAND_FOR_THEIR_SERVICE.with(Cell::get)
    }

    pub(crate) fn with_slices_stand_for_their_service() -> MutationGuard {
        set(&SLICES_STAND_FOR_THEIR_SERVICE)
    }

    pub(crate) fn overlapping_hostnames_conflict() -> bool {
        OVERLAPPING_HOSTNAMES_CONFLICT.with(Cell::get)
    }

    pub(crate) fn with_overlapping_hostnames_conflict() -> MutationGuard {
        set(&OVERLAPPING_HOSTNAMES_CONFLICT)
    }

    pub(crate) fn rejected_listeners_are_left_out() -> bool {
        REJECTED_LISTENERS_ARE_LEFT_OUT.with(Cell::get)
    }

    pub(crate) fn with_rejected_listeners_are_left_out() -> MutationGuard {
        set(&REJECTED_LISTENERS_ARE_LEFT_OUT)
    }

    pub(crate) fn unreadable_object_fails_the_watch() -> bool {
        UNREADABLE_OBJECT_FAILS_THE_WATCH.with(Cell::get)
    }

    pub(crate) fn with_unreadable_object_fails_the_watch() -> MutationGuard {
        set(&UNREADABLE_OBJECT_FAILS_THE_WATCH)
    }

    pub(crate) fn routes_have_no_budget() -> bool {
        ROUTES_HAVE_NO_BUDGET.with(Cell::get)
    }

    pub(crate) fn with_routes_have_no_budget() -> MutationGuard {
        set(&ROUTES_HAVE_NO_BUDGET)
    }

    pub(crate) fn routes_over_budget_are_dropped() -> bool {
        ROUTES_OVER_BUDGET_ARE_DROPPED.with(Cell::get)
    }

    pub(crate) fn with_routes_over_budget_are_dropped() -> MutationGuard {
        set(&ROUTES_OVER_BUDGET_ARE_DROPPED)
    }

    pub(crate) fn small_budgets() -> bool {
        SMALL_BUDGETS.with(Cell::get)
    }

    /// Not a fault: a model reaches limits a thousand times smaller with few routes.
    pub(crate) fn with_small_budgets() -> MutationGuard {
        set(&SMALL_BUDGETS)
    }

    pub(crate) fn compiling_fresh_oracle() -> bool {
        COMPILING_FRESH_ORACLE.with(Cell::get)
    }

    pub(crate) fn with_compiling_fresh_oracle() -> MutationGuard {
        set(&COMPILING_FRESH_ORACLE)
    }

    pub(crate) fn anchor_lease_at_response_time() -> bool {
        ANCHOR_LEASE_AT_RESPONSE_TIME.with(Cell::get)
    }

    pub(crate) fn with_anchor_lease_at_response_time() -> MutationGuard {
        set(&ANCHOR_LEASE_AT_RESPONSE_TIME)
    }

    pub(crate) fn release_lease_despite_unconfirmed_drain() -> bool {
        RELEASE_LEASE_DESPITE_UNCONFIRMED_DRAIN.with(Cell::get)
    }

    pub(crate) fn with_release_lease_despite_unconfirmed_drain() -> MutationGuard {
        set(&RELEASE_LEASE_DESPITE_UNCONFIRMED_DRAIN)
    }

    pub(crate) fn compare_wall_clock_for_takeover() -> bool {
        COMPARE_WALL_CLOCK_FOR_TAKEOVER.with(Cell::get)
    }

    pub(crate) fn with_compare_wall_clock_for_takeover() -> MutationGuard {
        set(&COMPARE_WALL_CLOCK_FOR_TAKEOVER)
    }

    pub(crate) fn skip_preserve_last_transition_times() -> bool {
        SKIP_PRESERVE_LAST_TRANSITION_TIMES.with(Cell::get)
    }

    pub(crate) fn with_skip_preserve_last_transition_times() -> MutationGuard {
        set(&SKIP_PRESERVE_LAST_TRANSITION_TIMES)
    }

    pub(crate) fn withdraw_key_before_rollout() -> bool {
        WITHDRAW_KEY_BEFORE_ROLLOUT.with(Cell::get)
    }

    pub(crate) fn with_withdraw_key_before_rollout() -> MutationGuard {
        set(&WITHDRAW_KEY_BEFORE_ROLLOUT)
    }

    pub(crate) fn skip_gateway_status_rv() -> bool {
        SKIP_GATEWAY_STATUS_RV.with(Cell::get)
    }

    pub(crate) fn with_skip_gateway_status_rv() -> MutationGuard {
        set(&SKIP_GATEWAY_STATUS_RV)
    }
}
