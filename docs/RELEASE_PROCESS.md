# Contribution and release process

The [contribution guide](CONTRIBUTING.md) is the canonical PR policy. `main` is the default stable branch; `dev` integrates reviewed contributions. A branch's existence or a written policy does not mean a check or ruleset is enforced. Check live GitHub settings before relying on protection.

## Rollout

1. Review and merge the governance PR into `dev` first. Before promoting it, compare the complete `main...dev` diff. If it contains product work, prepare a separately reviewed governance-only bootstrap rather than bundling that work.
2. Review a governance-only `dev` to `main` PR. The PR template is discoverable from the default branch after this promotion. Until then, use the template on the governance branch or `dev`. Confirm workflow availability on both targets separately.
3. Observe the objective check on real PRs to `dev` and `main`, including a fork and a docs-only PR where available. Check the maintainer release path before activating staged rulesets. Preserve stronger existing protections and do not require self-approval from a solo maintainer.
4. Reassess PR #63 against its current `dev` base under the same review standard. Its author, line count and reported device run are not review exemptions. Record any exception and why it is warranted. Its product change can land only after the governance rollout is reviewed.

After the maintainer approves and merges #63 into `dev`, allow roughly two weeks for opt-in feedback before considering the first product release. This is a review window, not a deadline or automatic merge.

## Regular cadence

Integrate reviewed work on weekdays. On a weekend, freeze a candidate at an exact `dev` SHA and open a `dev` to `main` release PR using a **merge commit** so the branches retain shared history. The repository owner decides whether to release. Record the tested SHA, checks, skipped device or fixture work, unresolved limitations and the entries to move from [Unreleased](../CHANGELOG.md). Re-evaluate if the tip or PR base moves; defer when evidence is insufficient. No scheduled merge, tag or announcement follows from a green check alone.

If a check fails, fix the cause or defer the candidate. Do not waive an objective failure because of authorship. If a promoted release misbehaves, prepare a reviewed revert PR against `main`, run the same checks, and merge the revert without rewriting history. Reconcile the revert into `dev`, then update the changelog.

## Critical fix while `dev` has unrelated work

Prefer the normal reviewed path. For a critical fix that cannot wait for unrelated `dev` work, the owner explicitly authorizes a narrow PR into `main` and records the reason, exact change, checks, reviewers and any temporary ruleset change. Restore any temporary restriction immediately after the fix and carry the fix back into `dev`. There is no permanent hotfix branch-prefix bypass. If the normal objective source check blocks this exceptional PR, record and narrowly stage the temporary change before merging; do not silently bypass it.
