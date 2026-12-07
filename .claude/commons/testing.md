# NFR: Testing & Quality

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent. Thorough testing is a top priority — the time for it is
> always available.

## Tests are part of every change (author, 2026-11-15)

- **Writing tests is a fixed, permanent, unavoidable part of feature development
  and bug fixing** — of every kind the change needs (unit, integration,
  component, smoke, upgrade …). They are written **together with the change**,
  not later and not in a batch at the end. An in-session check by
  Claude is not a test; the tests live in the repo.
- A bug fix starts with a test that reproduces the bug (red), then the fix
  turns it green.
- **Without its tests a feature or fix is not complete**: it is not reported as
  done and **must not be rolled out** — no deploy (home-lab included), no
  `v<VERSION>` tag, no publish. Starting it locally to look at it is fine.
- **Before any rollout the full suite is green LOCALLY** — the new tests and
  all existing ones (regression). A red or skipped-without-reason test blocks
  the rollout; report it plainly.
- **Testing is primarily local.** Tests run on the author's machine via one
  documented command (e.g. `scripts/test`).
- **Remote testing (GitHub Actions or any other CI) is opt-in.** The agent
  never adds, enables or relies on a remote test run on its own. If it sees a
  reason for one (e.g. another OS/architecture, a long suite), it explains what
  would run where, why, and at what cost, and asks; only the author's yes for
  that project enables it. Remote test runs that already exist in a project
  count as approved and stay.
- The primary purpose is **regression safety**: new work must not silently break
  existing functionality. This is the #1 recurring pain point in these projects —
  treat "does this break anything that already worked?" as a first-class concern.

## What every test set covers

- **Happy path** — the expected functionality works as intended.
- **Expected error cases** — the known failure modes fail in the expected,
  handled way (not just "it throws something").

## Honest tests only

- **NEVER write self-congratulatory or vanity tests** — no assertions that
  cannot fail, no tests written to inflate a green count. A test must genuinely
  exercise behavior and be capable of failing when the behavior is wrong.
- When reporting test results, state plainly what passed, what failed, and what
  was skipped. Do not overstate coverage.
- **No silent green.** assume/skip conditions that trigger in a normal
  environment (e.g. running as root) fail loudly or show up as SKIP in the
  summary. Tests assert the **specific error message**, not only the exception
  type.
- **Concurrency and invariant tests must be able to fail.** "It took >= N ms" or
  "all threads finished" does not prove mutual exclusion: assert ordering or
  exclusion directly and propagate exceptions from worker threads. When
  writing such a test, spot-check it with mutations (remove the lock, invert
  the order) — the test must turn red.

## Test runtime: optimize runtime, never coverage

- **Budget: the full suite finishes in at most 60 seconds** on the author's Mac, so
  the fast path below holds. Above that is a test-speed defect to fix, never a
  reason to skip or drop tests.
- A speed-up may change *how* a test reaches its assertions, never *which* assertions it makes.
  Removing or merging a test needs proof it is a strict subset of another, plus the author's consent.
- Measure, do not estimate; run test classes in parallel by default (browser and other heavy
  tests capped at about 4 at a time); a test that cannot run in parallel is a defect. A race
  exposed by faster tests is a finding: fix the code, never add retries.
- Before working on test speed read `docs/test-runtime.md` in stroehmi-claude-commons (see
  `source=` in `.claude/commons/.manifest`).

## Fast path: from finished feature to running in 1–2 minutes (author, 2026-12-07)

The author builds hobby projects with real security requirements. Security comes
from the **technical rules** ([security.md](security.md),
[deployment.md](deployment.md)) and **deterministic checks**, not from agent
reviews on every push. Goal: **1–2 minutes from the finished feature (its
implementation commit) to running on `m3`, for testing or live.**

- **Always, for every change (cheap, deterministic):** the change's own tests;
  the pre-commit hook (formatter, linter, gitleaks, Semgrep on staged files, see
  [security.md](security.md)); every technical rule of security.md and
  deployment.md. If a secret would enter a diff, stop and warn.
- **Blocking path, in this order** — state the measured time:
  1. the **full suite** locally, in parallel (≤ 60 s, see above);
  2. `scripts/deploy` to `m3` (≤ 45 s, see "Fast deploy" in
     [deployment.md](deployment.md));
  3. the **smoke tests** against `m3` run automatically; red or an unhealthy
     container → automatic rollback (see deployment.md).
  Nothing else blocks: no test agent, no reviewer agent, no `/security-review`,
  no pentest, no governance documents.
- **After the deploy, in the background, non-blocking:** Trivy (dependencies and
  image), Lighthouse (mobile and desktop preset) and an OWASP ZAP baseline scan
  from the LAN against `m3`. The result is one line to the author. A new
  critical or high finding is fixed next; if it is exploitable right now, roll
  back first.
- **Push to GitHub** — still only when the author asks. Precondition: the suite
  is green and the pre-push hook (gitleaks) passes. No agent gate. A tag push is
  the same; the release pipeline is described in
  [git-workflow.md](git-workflow.md).

## Review gate: only on request or for a MAJOR release (author, 2026-12-07)

- **Triggers, and only these two:** the author asks for it ("review",
  "security review", "pentest", "dokumentiere …"), or a **MAJOR** release (which
  only the author announces, see [git-workflow.md](git-workflow.md)). **No
  automatic exceptions** — not for authentication, the edge or public apps;
  the author steers by the two triggers.
- **Content:** a separate **test agent** (checks the tests critically, adds
  missing cases), a separate **reviewer agent** (reviews the diff, including
  the UI rules of [ui-ux.md](ui-ux.md)) and `/security-review` with OWASP
  coverage. For a MAJOR release in a project with a security concept, also the
  release gate of [security-governance.md](security-governance.md). On request,
  only what the author asked for runs.
- **Scope:** all changes since the last review gate (or the last MAJOR tag).
- **Independence:** test and review agents are distinct from the implementer;
  an in-session "I checked it myself" is not a review.
- **Execution:** everything in parallel, in the background on a frozen snapshot
  in its own worktree — it never blocks work on the next feature. Agents get
  the diff and the tests it touches, not the repo; `model: sonnet` (stronger
  only for auth, crypto or edge changes); report at most 10 lines.
- **Findings** are fixed or explicitly deferred with the author's consent. For a
  MAJOR release a red gate blocks the tag; the author decides how to proceed.

## Test levels and smoke tests

- **Executable test levels.** Where the stack allows it, the standard set is
  **unit**, **integration**, **component**, and **smoke** tests — all committed
  to the repo, all runnable locally, all mandatory. Smoke tests must be runnable
  against a live endpoint so a deployment can be verified from the outside.
- **Smoke tests against `m3`** check two things separately: the app itself,
  directly on `shared-net` (e.g. `ssh root@m3 docker run --rm --network
  shared-net curlimages/curl …`), and the edge via the vhost — an
  unauthenticated request must be denied or redirected to Authentik. They never
  need the author's login.

## Security testing

- Test against the relevant OWASP classes for the feature, not only the
  functional behavior (see [security.md](security.md)).
