# NFR: Testing & Quality

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent. Thorough testing is a top priority — the time for it is
> always available.

## Regression tests are mandatory

- Every feature, bug fix, and change ships with **automated technical tests** —
  not just an in-session check by Claude. The tests live in the repo and run in
  CI and at the release gate.
- **Tests MUST pass before any release.** A red test blocks the release (see
  "When the gates apply" below).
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
  release gate, spot-check with mutations (remove the lock, invert the order) —
  the test must turn red.

## Test runtime: optimize runtime, never coverage

Fast tests keep the release gate cheap. (Reference: dc-cert2folder went from
6:28 min to 0:49 min with the same 515 tests and the same assertions.)

- **Coverage is fixed, runtime is not.** A speed-up may change *how* a test
  reaches its assertions, never *which* assertions it makes. Removing or merging
  a test requires proof that it is a strict subset of another, plus the author's
  consent.
- **Measure, do not estimate.** Take wall time from the build log and phase
  boundaries from real timestamps (report/artifact mtimes) — not from first/last
  log lines or summed test times. Find hot spots with a profiler (e.g. Java
  Flight Recorder), not by reading code. Every test > 1 s gets a measured cause
  before it is changed.
- **Run test classes in parallel processes by default** (Maven surefire:
  `forkCount=1C`, `reuseForks=true`; otherwise the stack's equivalent). This
  requires isolated tests: own temp dirs, ephemeral ports, no shared files in
  the home directory, no global state across classes. A test that cannot run in
  parallel is a defect to fix, not a reason to stay sequential.
- **Production-strength cost only where it is under test.** Deliberately slow
  security parameters (KDF iterations, RSA key generation) run for real only in
  the tests of that component. Elsewhere, inject a **fast but real** substitute
  through a constructor seam (e.g. AES-GCM with a single-hash key instead of
  PBKDF2 — still encrypts, still fails on a wrong password; not a no-op mock).
  Fixtures use cheap key types (EC P-256 instead of RSA-2048) unless the key type
  is the subject; keep one end-to-end test per supported key type.
- **Validate before expensive work — in production code too.** Check input
  before generating keys, opening connections, etc. Invalid input then fails
  fast in production, and rejection tests stop paying for the expensive step.
- **Check library defaults for expensive algorithms** and align them with the
  reference implementation. Example: Apache MINA SSHD prefers sntrup761
  (~100 ms CPU per handshake in Java); OpenSSH 10 prefers mlkem768x25519
  (~3 ms, equally post-quantum). Reordering sped up every SSH connection, in
  tests and in production.
- **Faster tests expose races — treat them as findings.** A concurrency test
  that starts failing after an optimization points to a real bug in production
  code. Fix the code; never "stabilize" the test with retries, sleeps or serial
  execution. After the fix, repeat the test (e.g. 10×) to show it is stable.
- **Do not stream bulk debug output through the test runner.** Redirect test
  output to per-class files (surefire `redirectTestOutputToFile`) to keep
  console and CI logs readable.

## When the gates apply: inner loop vs. release gate

The heavy, long-running checks are a **gated check-in before a release**, not a
toll on every iteration.

- **Inner loop — no gate.** Local deployments and deployments **from the local
  repo to a dev/test system in the home-lab** do NOT require the separate test
  agent, the reviewer agent, `/security-review`, or a full test run. Iterate and
  deploy freely. Cheap, fast checks (build succeeds, quick unit tests) are the
  agent's call and never block such a deploy.
- **Release gate — mandatory.** Before a release (i.e. before the `v<VERSION>`
  tag is pushed, see [git-workflow.md](git-workflow.md)) everything in this file
  applies in full, over **all changes since the last release**:
  1. the separate test agent writes the missing tests and runs the **full**
     suite (all levels below, incl. the upgrade test from
     [deployment.md](deployment.md));
  2. the separate reviewer agent reviews the full diff since the last release;
  3. `/security-review` with OWASP coverage (see [security.md](security.md)).
  Findings are fixed (or explicitly deferred with the author's consent) and the
  suite is green **before** the tag is pushed. A red gate blocks the release.
- Tests for each change must exist **by the release gate** at the latest; they
  may be written in a batch there instead of alongside every iteration.
- **A release gate never blocks work on the next feature.** The gate runs on a
  frozen snapshot — the `release/v<VERSION>` branch (see
  [git-workflow.md](git-workflow.md)) in its own worktree — as background work,
  while feature development on `dev` continues in parallel (see
  [agent-efficiency.md](agent-efficiency.md)). Gate fixes are committed on the
  release branch and merged back into `dev`; new features do not enter a
  release that is already being gated.

## Independent test & review agents

Implementation and verification are **separated**. The agent that writes a
change must not be the only one that vouches for it — an in-session "I checked
it myself" by the implementing agent does **not** satisfy these rules.

- **Tests are written and executed by a separate test agent** — a dedicated
  agent instance distinct from the one that implemented the change. It authors
  the test cases and runs them; it is critical of the implementation and
  reports defects rather than papering over them.
- **Every change gets a separate review run by a reviewer agent** at the release
  gate, before it is released. The reviewer is independent of the implementer, reviews the
  full diff, and its findings are addressed (or explicitly deferred with the
  author's consent) before the change lands.
- **Executable test levels.** Where the stack allows it, the standard set is
  **unit**, **integration**, **component**, and **smoke** tests — all committed
  to the repo, all runnable, all mandatory in CI. Smoke tests must be runnable
  against a live endpoint so a deployment can be verified from the outside.

## Security testing

- Test against the relevant OWASP classes for the feature, not only the
  functional behavior (see [security.md](security.md)).
