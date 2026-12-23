# MIP-0004 Phase 1 Notes

Restart-survival notes for Phase 1 of `docs/mip-0004-dp-verification.md`.

## Process

- The coordinator drives all phases; Opus subagents write and pre-review code.
- PR branches are named `claude/<task-id>-<short-description>` (user
  instruction), with task ids `mip-0004-p<phase><letter>`, for example
  `claude/mip-0004-p1a-listener-retry`. Independent PRs may be open in parallel.
- Merge rule (user, 2026-12-23): squash-merge when the external review (Astra)
  and the internal Opus reviewer both say LGTM and CI is green. Claude reviews
  are not required.
- Toolchain in a fresh sandbox:
  `rustup toolchain install 1.100.1 --component clippy,rustfmt` and
  `apt-get install -y protobuf-compiler`; run cargo as `cargo +1.100.1`.

## PR plan

| PR (branch `claude/mip-0004-p<id>-…`) | Content | State |
|---|---|---|
| 1a | Extract one `run_l4_proxy` iteration, retry flag, regression tests (§2.2) | PR #78, in review |
| 1b | `crates/minkgw-model-check` extracted from the controller checker (§3) | PR #79, in review |
| 1c | Dataplane `dp_model` listener world, progress verdict, `dp-deep.yml` (§2.3, §3.2, §7) | implemented on top of #78 and #79; PR after both |

## Phase 1c results

- `crates/minkgw-dataplane-core/src/dp_model/`: `world.rs` drives the production
  `ListenerManager::tick` with scripted sockets, `verdict.rs` is the §3.2 check,
  `scenarios.rs` holds the worlds. States are reproduced by replaying their
  events, so the manager needs no `Clone`.
- The §2.1 counts match exactly once the state key is reduced to the fields that
  §2.1 lists:

  | Rule | States | Edges | Wrong steady states |
  |---|---:|---:|---:|
  | Faulty skip condition (`Mutation::IgnoreRetry`) | 148 | 344 | 12 |
  | Retry flag dropped from the key | 155 | 375 | 0 |
  | Production rule | 187 | 431 | 0 |

  The full key gives 207 states and 475 edges. It also separates "never applied
  a config" from "applied an older one" and keeps the ports whose bind failure
  was already logged. Merging both distinctions gives 187 again.
- §2.3: the faulty rule has five wrong steady states at each delay of one or two
  ticks and none with immediate release; the production rule has none.
- The §2.3 worlds are small enough for the fast tier. The deep tier repeats them
  with more publications and adds repeated and simultaneous faults. There, a
  dying task also releases its socket late, which §2.3 leaves open.
- `dp-deep.yml` covers only `minkgw-dataplane-core`. Add a step for
  `minkgw-dataplane` together with its first deep `dp_model` scenario.

## Status across phases (2026-12-23)

- Merged: #79 (model check library), #81 (backend certificate grant).
- Open: #78 (1a) and #80 (2a, #77) waiting on CI after merging main; #83 (2c,
  #76) needs main merged once #78 and #80 are in.
- Then open the PR for `claude/mip-0004-p1c-listener-model`.
- Benchmark gate (user request): `claude/mip-0004-p1d-bench-gate`, coding.
- Expect `CHANGELOG.md` conflicts. PR #82 is not part of this work.
- Phase 2 left: reserved ports; Secret validation and ListenerSet Secret events
  (include `certificateRefs[].group/kind` in the ListenerSet reconciler);
  malformed-certificate denial; schema 5 empty client CA list (replaces the
  omission stopgap in #83); receiver and startup-gate model.
- Phase 5 is optional (§8): skip unless a concrete private property needs it.
