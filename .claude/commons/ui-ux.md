# NFR: UI & UX

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent. **Usability has absolute priority.**

## Target platforms

- Optimize for exactly two targets:
  1. **iPhone with Chrome** — mobile-optimized, primary touch target.
  2. **Mac with Chrome** — desktop.
- Design and test against these two; do not spend effort on platforms outside
  this set unless asked.
- **Chrome on iPhone is WebKit**, not Chromium (Apple requires WebKit for every
  iOS browser). Automated UI tests for the iPhone target therefore run in
  Playwright **`webkit`** with an iPhone device profile; the Mac target runs in
  `chromium`.

## Accessibility

- **WCAG 2.2 AA basics** on every UI: sufficient contrast, touch targets at
  least 44 × 44 px on the iPhone, a label on every control, full keyboard use on
  the Mac. The UI library provides most of it; measured with the Lighthouse
  **Accessibility** category (target 100, like Performance).

## Look & feel

- **Prefer light themes** over dark themes as the primary appearance.
- Keep interactions simple and obvious; usability wins over cleverness.
- **Build on proven design patterns and established UI libraries** for a standard
  layout — do not hand-roll layout systems or components that a well-rated library
  already provides (this is the [code-style.md](code-style.md) "no NIH" rule
  applied to the UI).

## Lean screens (no redundancy)

- **Say each thing once.** No label, heading or value appears twice on a screen: a section title does
  not repeat as a filter caption, a column whose value is fixed by the active filter is hidden, a
  count shown in a tile is not repeated in prose next to it.
- **No prose** where a label, a value or an icon does the job; no explanatory sentences under controls.
- **One frame level:** no card inside a card, no box around a box.
- **Clean alignment:** controls, tables and headings share the same left and right edges.
- **Shareable state:** filters, sorting and selections live in the URL query string, so a copied
  address shows a colleague the same view.
- The implementer checks every new UI against this list; a reviewer agent checks it only at the
  review gate (on request or for a MAJOR release, see [testing.md](testing.md)).

## Cross-project consistency

- The web apps share a **unified, recognizable look and feel across projects**,
  even when they are not content-wise or technically linked. A user moving between
  two unrelated apps should recognize them as part of the same family.
- Achieve this by reusing the **same base UI library, layout conventions,
  spacing, typography, and core components** project to project — consistency
  comes from shared standards, not from coupling the apps.

## Performance

- **Optimize load times** — treat fast first render and responsiveness as a
  feature, not an afterthought.
- **Every web-based UI must score 100 in the Performance category of Google
  PageSpeed Insights** (Lighthouse) — for both the **mobile and desktop**
  analysis. This applies to all web UIs without exception.
- Measured after every deploy, in the background (see the fast path in
  [testing.md](testing.md)); a score below 100 is a defect to fix next, not a
  value to accept. The apps are LAN-only behind Authentik, so the online
  PageSpeed Insights cannot reach them: measure with the **Lighthouse CLI
  locally** (same engine and categories), once with the mobile and once with
  the desktop preset, against a production build. Pick libraries, assets, and rendering strategy with this
  target in mind from the start.

## Language

- **All UI texts in German with correct umlauts** (`ä ö ü ß`). Logs and code stay
  English — see [code-style.md](code-style.md).
- UI texts live in one central, keyed resource file; UI feedback goes through
  the dev-build feedback overlay — see [dev-loop.md](dev-loop.md).
