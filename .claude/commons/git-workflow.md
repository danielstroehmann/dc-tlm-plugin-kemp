# NFR: Git Workflow & Versioning

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent.

## Versioning (SemVer: MAJOR.MINOR.PATCH)

- **MAJOR** — only when the **author announces it**. Never bump the major version
  on your own.
- **MINOR** — incremented for **new features**.
- **PATCH** (third position) — incremented for **bug fixes**.

## Branching

- Keep branching **clean and disciplined**.
- **`dev`** — the development branch; all work happens here.
- Promotion flow: **`dev` → `main` → release**.
  - From `dev`, changes are promoted to **`main`**.
  - From `main`, a release is cut.
- **Release branches** are named **`release/v<VERSION>`** (e.g. `release/v1.4.0`).

## Commits & releases

- Commit and push only when asked. When work belongs on `dev`/a feature branch,
  do not commit directly to `main`.
- **Local commits are never gated** by reviews. **Every push to GitHub** —
  branch or tag, so also every `v<VERSION>` tag and publish — first passes the
  **push gate** (full local suite, independent test and review agents, security
  review) over all changes not yet on GitHub (see [testing.md](testing.md)).

## Release trigger: tag only

- **The full release machine fires ONLY when a version tag is pushed.** An
  ordinary push (to any branch) triggers **nothing** remotely by default — no
  test run, no build of publishable artifacts, no publish, no version bump.
  Tests run locally (see [testing.md](testing.md)).
- Pushing a tag **`v<VERSION>`** starts the release pipeline: it builds and
  publishes the artifacts (e.g. container images, CLI binaries) under that
  version. **The released version comes from the tag** — never auto-bumped on
  a normal push.
- **Remote test runs are opt-in per project:** a test job on push or in the tag
  pipeline exists only after the agent explained it (what, where, why, cost)
  and the author agreed. **Remote test jobs that already exist in a project
  count as approved** (author, 2026-11-15) — keep them, do not remove them.
- This keeps the everyday dev roundtrip fast; the expensive, full build runs
  only on a deliberate tag push.
