# MIP-0004 Phase 1 Notes

Restart-survival notes for Phase 1 of `docs/mip-0004-dp-verification.md`.

## Process

- The coordinator drives all phases; Opus subagents write and pre-review code.
- PR branches are named `claude/<task-id>-<short-description>` (user
  instruction), with task ids `mip-0004-p<phase><letter>`, for example
  `claude/mip-0004-p1a-listener-retry`. Independent PRs may be open in parallel.
- External reviewers post on the PR ("Astra reviewed <sha>", "Claude reviewed
  <sha>"). Merge only when they say LGTM for the current head and CI is green.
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

## Later phases

- Phase 2 covers issues #76 (frontend client validation bypass) and #77
  (ungranted ListenerSet certificate). Split into several PRs.
- Phase 2a (`claude/mip-0004-p2a-cert-grant`, issue #77, controller only):
  coding.
- Phase 5 is optional (§8): skip unless a concrete private property needs it.
