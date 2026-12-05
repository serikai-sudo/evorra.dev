---
"@mcpshield/control-plane": patch
---

Public documentation at `/docs`, and the landing's missing sections.

`/docs` moves out of the authenticated group to a public route with the landing's header and
footer. It was linked from the public landing, so a visitor who clicked it was bounced to sign in —
a broken promise on the one page with nobody behind it. A signed-in operator gets a link back to
the console instead. Five short sections: architecture at a glance, the compile pipeline, the four
signed artifacts with their domain prefixes, the 25-domain coverage, and honest status. Internal
links only.

The landing gains the agents section the design had — the eight tenant-isolated tables are in
place, the loop is next — a working nav whose Platform/Evidence/Agents items are anchors to
sections on the page rather than links to protected routes, and a closing call to action.
