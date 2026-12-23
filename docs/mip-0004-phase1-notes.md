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
| 1a | Extract one `run_l4_proxy` iteration, retry flag, regression tests (§2.2) | in review |
| 1b | `crates/minkgw-model-check` extracted from the controller checker (§3) | coding |
| 1c | Dataplane `dp_model` listener world, progress verdict, `dp-deep.yml` (§2.3, §3.2, §7) | not started |

## Later phases

- Phase 2 covers issues #76 (frontend client validation bypass) and #77
  (ungranted ListenerSet certificate). Split into several PRs.
- Phase 2a (`claude/mip-0004-p2a-cert-grant`, issue #77, controller only):
  coding.
- Phase 5 is optional (§8): skip unless a concrete private property needs it.
