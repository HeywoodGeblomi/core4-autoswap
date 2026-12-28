# Core4 auto-swap design

## Conveyor belt

Core4 has exactly four active slots, numbered 1–4, and an ordered backlog.
`roster.toml` is the source of truth. `BOARD.md` is generated from it.
`history` records repositories that have left a slot.

1. The workflow runs every six hours, on manual dispatch, or when a
   `core4-release-published` repository dispatch arrives. Dispatch payloads
   are only wake-up signals; all evidence is read again from GitHub.
2. A read-only job collects evidence for each slot and evaluates it as
   `CLEAR`, `HOLD_IN_PROGRESS`, or `HUMAN_REVIEW`.
3. Clear slots are processed in slot order. Each takes the first eligible
   repository from the backlog. The outgoing repository moves to history and
   the incoming repository starts a new cycle as `in_progress`.
4. A separate write job opens one pull request in the tracking repository
   changing only `roster.toml` and `BOARD.md`. If any slot needs review, the
   pull request receives the `needs-human-review` label.
5. A human reviews and merges the pull request. The workflow never merges,
   and it never writes to a slot repository.
6. After merging, if `create_kickoff_issues = true`, the tracking repository
   gets one kickoff issue per swap. Later scheduled runs reconcile any missing
   kickoff issues. Hidden event markers prevent duplicates.

Only one automation pull request may be open at a time. Later runs leave an
open proposal unchanged. If a person closes a proposal without merging it, the
same plan is not reopened automatically. Branches are unique and are never
force-pushed.

The incoming slot's `entered_at` is the outgoing release's publication time.
This keeps plans deterministic. A reviewer should check that the incoming
repository did not merge unrelated work between that release and the swap;
if necessary, adjust `entered_at` in the proposal.

## Clean clearance

All of the following must hold for `CLEAR`.

| Gate | Requirement |
| --- | --- |
| Configuration | `roster.toml` passes strict validation before any network request. Unknown or missing fields, wrong types, invalid statuses, malformed tags, unsafe paths, and duplicate repositories across active slots and the queue are rejected. Repository comparison is case-insensitive. Historical repositories may return for a later cycle. |
| Repository | Default branch is `main`; the repository is not archived; visibility matches; `main` did not move during collection. |
| CI | Every configured required check, plus every check required by active rules on `main`, completed with `success` on the current `main` HEAD. Missing, skipped, neutral, cancelled, failed, and pending checks block clearance. Legacy commit statuses are also read. |
| Pull request | At least one pull request merged into `main` at or after `entered_at`, and its merge commit is reachable from HEAD. If `core4_pr_label` is set, the pull request must carry that label. Existing Core4 pull requests are generally unlabeled, so the initial roster does not require a label. |
| Release | The target tag is annotated and points directly to `main` HEAD. A final, published GitHub Release exists for the same tag and was published during this cycle. The target is newer than other existing version tags. |
| Rulesets | Every repository and inherited ruleset is `active`, and every ruleset ID listed in `required_rulesets` exists. This catches a paused ruleset such as sorry-detect's `29662826`. Repositories that have never had a ruleset are allowed unless the roster requires one. |
| Workflows | Every workflow has an explicit top-level `permissions` block. External actions and reusable workflows use full 40-character commit SHAs. Local actions are inspected recursively. Container images must use SHA-256 digests. |
| Artifacts | Configured spec files and discovered spec/export files are nonempty regular files. All release assets are nonempty and fully uploaded. Every discovered checksum manifest is verified against downloaded bytes. With `require_checksums = true`, each spec must be covered. Every release asset other than a checksum manifest must be covered by a release checksum manifest. |
| Provenance | If `require_attestation = true`, `gh attestation verify` cryptographically verifies SLSA provenance for each selected release asset, bound to the same repository, `main`, and HEAD. |

Supported tags are `vMAJOR.MINOR` and `vMAJOR.MINOR.PATCH`. The two-component
form exists because the recorded releases include `v0.2` and `v1.0`.
Prerelease and arbitrary suffix tags are rejected.

The workflow scanner is a conservative standard-library scanner, not a full
YAML parser. YAML features that could hide dependencies, such as merge keys
or escaped keys, route the slot to human review.

### Decision precedence

- If all gates pass: `CLEAR`.
- If the slot has not started to exit (no target tag or release, and status is
  `in_progress`): `HOLD_IN_PROGRESS`. Other findings remain in the decision
  details as advisories.
- Paused or missing required rulesets, unavailable evidence, repository
  mismatches, regressing target versions, and pending gated actions always
  produce `HUMAN_REVIEW`.
- Once a target tag or release exists, or the slot is recorded as cleared,
  any failed gate produces `HUMAN_REVIEW`.
- If the only missing item is a merged pull request and no other gate failed:
  `HOLD_IN_PROGRESS`.

A recorded status of `cleared` preserves the earlier board decision, but the
automation still rechecks live evidence before proposing a swap.

## Human-review gate

A blocked slot keeps its current repository and does not consume the queue.
Other slots that pass can still be included in the same proposal.

| Condition | Examples of reason codes |
| --- | --- |
| Ambiguous version or release | `UNRELEASED_COMMITS`, `RELEASE_MISSING`, `TAG_NOT_ANNOTATED`, `AMBIGUOUS_VERSION`, `VERSION_NOT_INCREASING` |
| Paused, disabled, or missing ruleset | `RULESET_INACTIVE`, `RULESET_MISSING` |
| Workflow hygiene | `UNPINNED_ACTION`, `UNPINNED_CONTAINER`, `WORKFLOW_PERMISSIONS` |
| Artifact integrity | `ARTIFACT_EMPTY`, `ARTIFACT_MISSING`, `CHECKSUM_MISMATCH`, `CHECKSUM_MISSING` |
| Provenance | `ATTESTATION_FAILED`, `ATTESTATION_MISSING` |
| Backlog | `QUEUE_EMPTY`, `INCOMING_ARCHIVED`, `INCOMING_VISIBILITY_MISMATCH`, `INCOMING_UNAVAILABLE` |
| Incomplete or changing evidence | `EVIDENCE_UNAVAILABLE`, `HEAD_CHANGED`, `STALE_DECISION` |
| README or upstream pull request | `GATED_ACTION_PENDING` |

The backlog is strictly first-in, first-out. If its first repository is
ineligible, the checker does not skip ahead to another one.

README changes and upstream pull requests always require Heywood's explicit
approval. Listing `readme` or `upstream_pr` in `pending_actions` blocks the
slot. The automation has no code path that performs either action. After
handling such an action separately, Heywood removes it from
`pending_actions` through a reviewed change.

## Idempotency

Decisions are bound to the slot, repository, cycle, and configuration digest.
Replaying a decision after a swap has no effect on the incoming repository.
Review codes are stored in the roster, so an unchanged review state does not
produce another pull request.

## Deployment

- Use a tracking repository whose default branch is `main` and whose visibility
  matches `roster.toml`.
- Add a fine-grained `CORE4_READ_TOKEN` secret with read access to the tracked
  repositories' contents, checks, commit statuses, pull requests, and
  administration (to see disabled rulesets), plus attestations where required.
  Without this secret, the workflow falls back to its own token, which has
  limited cross-repository visibility. Unreadable evidence fails closed.
- Enable the repository setting that allows GitHub Actions to create pull
  requests. Do not enable automatic merging.
- Protect the tracking repository's `main` branch with required reviews.
- Pull requests created by the default `GITHUB_TOKEN` do not normally trigger
  another workflow. Reviewers should run or approve CI on the proposal, for
  example by closing and reopening it or pushing a reviewed follow-up commit.
- Run the first workflow manually with `dry_run` enabled.

To send an immediate release notification, a slot repository can call the
tracking repository's dispatch endpoint with event type
`core4-release-published`. This scaffold does not modify slot repositories
to add that notification; the six-hour schedule works without it.

## Initial state and observations

The roster records the December 28, 2026 board. The original exit targets for
`qwe-lean` and `qwe-eg-lean` were `v0.1`, but those repositories already have
`v0.2.0` and `v1.0`, respectively. The original targets are retained and the
checker routes both conflicts to human review until Heywood selects new tags.

A read-only run against the initial roster found:

- Slot 1, `qwe-lean`: target version conflicts with the existing release;
  workflows also need action pins, permissions, and checksums.
- Slot 2, `claim-to-formal`: released, but its workflow uses floating action
  tags and its spec files have no checksum manifest.
- Slot 3, `sorry-detect-cli`: passes all clearance gates, but cannot rotate
  while the backlog is empty.
- Slot 4, `qwe-eg-lean`: target version conflicts with the existing release;
  workflows also need action pins, permissions, and checksums.

The committed initial board reflects the recorded roster before the first
automated evaluation.
