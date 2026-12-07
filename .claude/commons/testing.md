# NFR: Testing & Quality

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent. Thorough testing is a top priority — the time for it is
> always available.

## Tests are part of every change (author, 2026-11-15)

- **Writing tests is a fixed, permanent, unavoidable part of feature development
  and bug fixing** — of every kind the change needs (unit, integration,
  component, smoke, upgrade …). They are written **together with the change**,
  not later and not in a batch at the push gate. An in-session check by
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
  exclusion directly and propagate exceptions from worker threads. At the
  push gate, spot-check with mutations (remove the lock, invert the order) —
  the test must turn red.

## Test runtime: optimize runtime, never coverage

- A speed-up may change *how* a test reaches its assertions, never *which* assertions it makes.
  Removing or merging a test needs proof it is a strict subset of another, plus the author's consent.
- Measure, do not estimate; run test classes in parallel by default; a test that cannot run in
  parallel is a defect. A race exposed by faster tests is a finding: fix the code, never add retries.
- Before working on test speed read `docs/test-runtime.md` in stroehmi-claude-commons (see
  `source=` in `.claude/commons/.manifest`).

## When the gates apply: local is free, GitHub is gated (author, 2026-11-15)

The author is a private person who wants to test fast without giving up
security. The line is drawn at the remote: **everything local is ungated,
everything that reaches GitHub has passed the push gate.**

- **Local — no gate.** Local commits, local runs, and deployments **from the
  local repo** (locally or to a home-lab dev/test system) do not require the
  separate test agent, the reviewer agent or `/security-review`. Iterate freely.
  **Always required, also locally:** the change's own tests and a locally green
  full suite before any rollout (see "Tests are part of every change" above).
- **Security without the gate stays binding.** Every change follows
  [security.md](security.md) in full: no secrets in git (stop and warn if one
  would enter a diff), validation at trust boundaries, OWASP-aware design, no
  hand-rolled security, vetted dependencies. Locally only the *review step* is
  deferred, never the rules.
- **Push gate — mandatory before every push to GitHub** (any branch, any tag,
  so also every `v<VERSION>` tag and therefore every publish). Pushing still
  happens only when the author asks ("push", "baue ein neues Release"); the
  agent then runs the gate first. It covers **all changes not yet on GitHub**
  (`git diff origin/<branch>..HEAD`; for a new branch, from its merge-base with
  `origin/dev`). No marker is needed: what is on GitHub has passed the gate.
  1. the separate test agent checks the tests critically, adds what is missing
     and runs the **full** suite locally (all levels below, incl. the upgrade
     test from [deployment.md](deployment.md));
  2. the separate reviewer agent reviews that diff;
  3. `/security-review` with OWASP coverage (see [security.md](security.md));
     in projects with a security concept, the concept-based security review
     and residual risk check (see [security-governance.md](security-governance.md)).
  Findings are fixed (or explicitly deferred with the author's consent) and the
  suite is green before the push. A red gate blocks the push; the agent reports
  it and the author decides how to proceed.
- **A tag on an already pushed commit** needs no new gate — its changes have
  passed. "Baue ein neues Release" = push gate over what is not yet on GitHub
  (if anything), then tag and push. **In a project with a security concept**
  the release gate (concept delta → pentest → review → decision, see
  [security-governance.md](security-governance.md)) runs on the
  `release/v<VERSION>` branch before the tag is set.
- **The push gate never blocks work on the next feature.** It runs on a frozen
  snapshot of the commit to push, in its own worktree, as background work, while
  development on `dev` continues locally (see
  [agent-efficiency.md](agent-efficiency.md)). Gate fixes are committed on the
  snapshot, pushed with it and merged back into `dev`; new commits do not enter
  a push that is already being gated.

## Lean gate for small changes (author, 2026-11-06; tightened 2026-12-07)

- A push whose changes are only **bug fixes, cosmetic fixes or small adjustments** runs a lean
  gate: the full suite, the separate **test agent**, and **one** independent agent that does
  review **and** security review (OWASP) together. Reviewer and security reviewer are not separate
  agents there.
- **Parallel, not sequential.** As soon as the suite is green, the test agent and the
  review+security agent start **at the same time**; the gate waits for both.
- **Narrow scope.** Both agents get the diff under gate and the tests it touches, not the whole
  repo; `model: sonnet`; report at most 10 lines.
- **Hard time cap: 10 minutes** for the whole gate, measured from the implementation commit to the
  push. What is still open then goes into the report (or the extreq Rückmeldung) as a Low point and
  does not block; a red suite or a High/Medium finding still blocks. State the measured gate time.
- Pushes containing **new features**, a MINOR/MAJOR release, or any change to authentication,
  authorization, secrets, crypto or the edge keep the full gate with separate reviewer and
  security review.
- Rationale: the agents, not the tests, dominate the gate's wall-clock time; small fixes should be
  on GitHub in minutes, not an hour (author, 2026-12-07: a 25-35 minute lean gate is unacceptable).

## Independent test & review agents

Implementation and verification are **separated**. The agent that writes a
change must not be the only one that vouches for it — an in-session "I checked
it myself" by the implementing agent does **not** satisfy these rules.

- **The implementer writes the tests with the change** (see above). At the
  push gate a **separate test agent** — distinct from the implementing one —
  reviews those tests critically, adds missing cases and runs the full suite;
  it reports defects rather than papering over them.
- **Every change gets a separate review run by a reviewer agent** at the push
  gate, before it reaches GitHub. The reviewer is independent of the
  implementer, reviews the full diff, and its findings are addressed (or
  explicitly deferred with the author's consent) before the push.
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
