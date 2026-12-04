---
"@mcpshield/ui": minor
"@mcpshield/control-plane": minor
"@mcpshield/config": patch
---

Design system 2A: the visual foundation the control-plane screens are rebuilt on.

`@mcpshield/ui` closes its palette on violet-on-white (`page`, `surface`, `line`, five `ink` steps
that all pass AA, `violet-50…900`, `accent`, four semantic sets, the cosmos panel set; the beige
theme and the ad hoc shades are gone) and closes its type scale on nine steps from `hero` to `label`
behind `--text-*: initial`, so an arbitrary size or a Tailwind default is a build error. Ten shared
primitives join the package: `Button`, `Field`/`Input`/`Textarea`/`Select`, `Alert`, `Badge` (the one
pill geometry, with `StatusPill`, `RoleChip` and `SourceBadge` on top), `Tabs`, `Tooltip`,
`CopyButton`, `TableScroll`, `Section` and `Facts`; every interactive one carries a focus ring and a
40 px hit target. `focusRing` and the scale-aware `cn` live in `lib/utils`.

The control-plane moves every screen onto the tokens, the scale and the primitives; the shell gets
a skip link, a single navigation landmark at every width with a drawer below `lg`, breadcrumbs and
padding down to 360 px; `loading` (on `/activity`), `error`, `not-found` and a real 403 through
`forbidden()` appear; the three auth pages share one layout over the cosmos photo; and data sources
are labelled: an unavailable backend names its reason, demo and sample data wear a badge. A guard
test fails the gate on any retired colour, arbitrary size, bare table or home-made pill.

`@mcpshield/config` allows a default export in `forbidden.tsx`, the file Next renders on
`forbidden()`.
