import { describe, expect, it } from "vitest";

import { attributes, render } from "../test-support/render";
import { isTabNavigationKey, nextTabKey, tabIds, TabPanel, Tabs } from "./tabs";

const KEYS = ["plain", "engineers", "cedar"] as const;

describe("nextTabKey", () => {
  it("moves one step and wraps at both ends", () => {
    expect(nextTabKey(KEYS, "plain", "ArrowRight")).toBe("engineers");
    expect(nextTabKey(KEYS, "cedar", "ArrowRight")).toBe("plain");
    expect(nextTabKey(KEYS, "plain", "ArrowLeft")).toBe("cedar");
    expect(nextTabKey(KEYS, "engineers", "ArrowLeft")).toBe("plain");
  });

  it("jumps to the ends", () => {
    expect(nextTabKey(KEYS, "engineers", "Home")).toBe("plain");
    expect(nextTabKey(KEYS, "engineers", "End")).toBe("cedar");
  });

  it("recovers from a current key that is not in the list, and from an empty list", () => {
    expect(nextTabKey(KEYS, "gone" as (typeof KEYS)[number], "ArrowRight")).toBe("plain");
    expect(nextTabKey(KEYS, "gone" as (typeof KEYS)[number], "ArrowLeft")).toBe("cedar");
    expect(nextTabKey([] as readonly string[], "x", "ArrowRight")).toBe("x");
  });

  it("names exactly the four navigation keys", () => {
    for (const key of ["ArrowLeft", "ArrowRight", "Home", "End"]) {
      expect(isTabNavigationKey(key)).toBe(true);
    }
    for (const key of ["ArrowUp", "Tab", "Enter", " "]) {
      expect(isTabNavigationKey(key)).toBe(false);
    }
  });
});

describe("Tabs", () => {
  const items = [
    { key: "plain", label: "Plain English" },
    { key: "engineers", label: "For engineers" },
  ] as const;

  it("renders a named tab list with one tab stop", () => {
    const markup = render(
      <Tabs
        id="rules"
        label="How to read the rule"
        items={items}
        value="plain"
        onChange={() => undefined}
      />,
    );
    expect(markup).toContain('role="tablist"');
    expect(markup).toContain('aria-label="How to read the rule"');
    expect(attributes(markup, "role").filter((role) => role === "tab")).toHaveLength(2);
    expect(attributes(markup, "aria-selected")).toEqual(["true", "false"]);
    expect(attributes(markup, "tabindex")).toEqual(["0", "-1"]);
    expect(markup).toContain("focus-visible:ring-accent-ring");
  });

  it("links each tab to its panel in both directions", () => {
    const list = render(
      <Tabs id="rules" label="L" items={items} value="engineers" onChange={() => undefined} />,
    );
    const panel = render(
      <TabPanel tabsId="rules" tabKey="engineers" active>
        body
      </TabPanel>,
    );
    const ids = tabIds("rules", "engineers");
    expect(list).toContain(`id="${ids.tab}"`);
    expect(list).toContain(`aria-controls="${ids.panel}"`);
    expect(panel).toContain(`id="${ids.panel}"`);
    expect(panel).toContain(`aria-labelledby="${ids.tab}"`);
    expect(panel).toContain('role="tabpanel"');
    expect(panel).not.toContain(" hidden");
    expect(
      render(
        <TabPanel tabsId="rules" tabKey="plain" active={false}>
          body
        </TabPanel>,
      ),
    ).toContain(" hidden");
  });

  it("keeps a disabled tab out of reach", () => {
    const markup = render(
      <Tabs
        id="rules"
        label="L"
        items={[{ key: "plain", label: "P", disabled: true }, items[1]]}
        value="engineers"
        onChange={() => undefined}
      />,
    );
    expect(markup).toMatch(/<button[^>]*role="tab"[^>]*disabled/u);
  });
});
