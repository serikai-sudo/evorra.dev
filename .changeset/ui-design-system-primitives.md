---
"@mcpshield/ui": minor
---

Design tokens, three self-hosted type families and the first component primitives.

The palette gains a beige base, a violet accent, a cosmos panel set and semantic state colors. The
palette is closed (`--color-*: initial` drops Tailwind's own), so a color that is not a token cannot
be used by a class name, and every new shade had to be declared. The first design's palette stays
until the four screens that use it are rewritten: removing it now would not fail any build, it would
just leave those screens colorless.

Space Grotesk joins Inter and JetBrains Mono, all three from `@fontsource` and pinned through the
catalog. Nothing is fetched at runtime, which is the point in a closed network.

Nine primitives ship with the package: `Card`, `CosmosPanel`, `StarField`, `StatusPill`, `RoleChip`,
`MonoLabel`, `MetricTile`, `DomainTile` and `VerifySlab`. The sidebar and the top bar are not here,
because they need the router and this package must not depend on Next.

A new test holds two rules that nothing checked before: no stylesheet reaches the network, and every
color and font family the screens name is actually declared and actually loaded.
