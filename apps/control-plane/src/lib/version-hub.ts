import { notFound } from "next/navigation";
import { cache } from "react";

import { getBackend, type UnavailableReason } from "@/lib/backend";
import { getLiveServerSnapshot } from "@/lib/mcp-server";
import { bareIrHash, LIVE_SERVER_ID, parseVersionNumber, type PolicyDetail } from "@/lib/policies";

/**
 * One version of the register, read once per request for the layout and the tab under it.
 *
 * `/policies/[versionNumber]` is a hub: a layout draws the header and the tab bar, and each tab is
 * a page of its own. Both need the same row, and a layout and its page render in parallel, so the
 * read is wrapped in React's `cache`: the key is the function and the number, the memoised value is
 * the promise, and the cache lives for one server render. Two components asking in the same
 * request share one query; a later request reads again.
 *
 * The decision stays in data (`unavailable` / `missing` / `found`) and the framework calls stay
 * with the callers, so the loader can be exercised without a router.
 */

export type VersionParams = Promise<{ readonly versionNumber: string }>;

export type VersionHub =
  /** The register is configured and gave nothing; the layout says so, the tabs render nothing. */
  | { readonly kind: "unavailable"; readonly reason: UnavailableReason }
  /** The register answered and holds no such version: a 404, like an unknown server id. */
  | { readonly kind: "missing" }
  | {
      readonly kind: "found";
      readonly policy: PolicyDetail;
      /**
       * Whether this process has built the live composition. Before anything has called
       * `/api/mcp` the screen does not know that a version is not enforced: it only has nothing
       * to compare against, and reading that as "on another policy" would be a claim.
       */
      readonly endpointStarted: boolean;
    };

export type FoundVersion = Extract<VersionHub, { readonly kind: "found" }>;

export const readVersionHub: (versionNumber: number) => Promise<VersionHub> = cache(
  async (versionNumber: number): Promise<VersionHub> => {
    const live = getLiveServerSnapshot();
    const irHash = bareIrHash(live?.irId);
    const loaded = await getBackend().policy(
      versionNumber,
      irHash === undefined ? undefined : { irHash, serverLabel: LIVE_SERVER_ID },
    );
    if (loaded.source === "unavailable") {
      return { kind: "unavailable", reason: loaded.reason };
    }
    if (loaded.data === undefined) {
      return { kind: "missing" };
    }
    return { kind: "found", policy: loaded.data, endpointStarted: live !== undefined };
  },
);

/** The version in the address, or a 404 for anything that is not a version number. */
export async function versionNumberOf(params: VersionParams): Promise<number> {
  const versionNumber = parseVersionNumber((await params).versionNumber);
  if (versionNumber === undefined) {
    notFound();
  }
  return versionNumber;
}

/**
 * What a tab page needs: the version, or nothing.
 *
 * `undefined` means the register is unavailable and the layout has already said so in the one
 * place it is said; the page then renders nothing rather than a second copy of the message. A
 * version that does not exist is a 404 from the page as well as from the layout, so the status
 * holds whichever of the two the framework settles first.
 */
export async function loadVersionTab(params: VersionParams): Promise<FoundVersion | undefined> {
  const hub = await readVersionHub(await versionNumberOf(params));
  if (hub.kind === "missing") {
    notFound();
  }
  return hub.kind === "found" ? hub : undefined;
}
