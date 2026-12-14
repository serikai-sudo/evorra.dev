import {
  KZ_BVU_REGISTRY,
  KZ_BVU_SNAPSHOT_DATE,
  OFAC_SDN_ENTRY_COUNT,
  OFAC_SDN_SNAPSHOT_DATE,
} from "@mcpshield/admission";
import { Alert } from "@mcpshield/ui/components/alert";
import { Card } from "@mcpshield/ui/components/card";
import type { Metadata } from "next";
import { forbidden } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { AdmissionsQueue } from "@/components/admissions-queue";
import { AdmissionDetail } from "@/components/admissions-tabs";
import { Unavailable } from "@/components/unavailable";
import { readAdmissionPlatformId } from "@/env";
import {
  ADMISSION_POLICY_ID,
  admissionEngine,
  admissionRequest,
  reevaluate,
} from "@/lib/admission-engine";
import { isAdmissionAdmin, isAdmissionReviewer, reviewerAllowlist } from "@/lib/admissions";
import {
  entityAttrsOf,
  parseApplicationId,
  parseFilter,
  parseSearch,
  parseTab,
  routingOf,
  type AdmissionRow,
  type PdpView,
  type SignalRow,
} from "@/lib/admissions-view";
import { ADMISSIONS_LIMIT, getBackend, type Sourced } from "@/lib/backend";
import { readSession } from "@/lib/session";
import { workspacePage } from "@/lib/workspace-request";

export const metadata: Metadata = { title: "Admissions" };

/** Live reads, a session and the clock; nothing here may be built ahead of a request. */
export const dynamic = "force-dynamic";

/**
 * Companies asking to become a tenant of this deployment, and what was decided about them.
 *
 * Gated twice before a single loader runs: operator or above, and a place on the admissions
 * reviewer list (`@/lib/admissions` says why a role is not enough). An empty list is a 403 for
 * everybody. **No `loading.tsx` and no Suspense on this segment**: a fallback would stream a 200
 * before the gate decided.
 */
async function AdmissionsPage({
  searchParams,
}: {
  readonly searchParams: Promise<{
    readonly id?: string;
    readonly tab?: string;
    readonly filter?: string;
    readonly q?: string;
  }>;
}): Promise<JSX.Element> {
  const state = await readSession();
  const allowlist = reviewerAllowlist();
  const session = state.kind === "signed_in" ? state.session : undefined;
  if (session === undefined || !isAdmissionReviewer(session, allowlist)) {
    forbidden();
  }
  const {
    filter,
    tab,
    search,
    selected,
    now,
    platform,
    rows,
    application,
    signals,
    pdp,
    engineVersion,
  } = await readScreen(await searchParams);

  return (
    <>
      <ScreenHeader
        title="Admissions"
        subtitle="Companies asking to become a tenant, the readings taken about them, and the policy's answer."
        mono="ADMISSION · FOUR-EYES · EVIDENCE"
      />
      {platform.kind !== "present" ? (
        <div className="px-5 pt-5 sm:px-8 lg:px-10">
          <Alert tone="err" data-testid="admission-platform-invalid">
            The admission platform id of this deployment is set but not valid, so the pipeline
            cannot run here.
          </Alert>
        </div>
      ) : null}
      <div className="flex flex-col lg:flex-row">
        <AdmissionsQueue
          rows={rows}
          filter={filter}
          search={search}
          selected={selected}
          now={now}
          limit={ADMISSIONS_LIMIT}
        />
        <Detail
          selected={selected}
          application={application}
          signals={signals}
          pdp={pdp}
          tab={tab}
          filter={filter}
          search={search}
          now={now}
          mayDecide={isAdmissionAdmin(session, allowlist)}
        />
      </div>
      <footer
        data-testid="admissions-status"
        className="flex flex-wrap gap-x-6 gap-y-1 border-t border-line px-5 py-3 font-mono text-sm text-ink-muted sm:px-8 lg:px-10"
      >
        <span>pdp cedar-wasm {engineVersion ?? "not loaded"}</span>
        <span>
          bvu snapshot {KZ_BVU_SNAPSHOT_DATE} · {String(KZ_BVU_REGISTRY.size)} banks
        </span>
        <span>
          ofac snapshot {OFAC_SDN_SNAPSHOT_DATE} · {String(OFAC_SDN_ENTRY_COUNT)} entries
        </span>
        <span>policy {ADMISSION_POLICY_ID}</span>
      </footer>
    </>
  );
}

/** Everything the screen shows, read once per request. */
async function readScreen(params: {
  readonly id?: string;
  readonly tab?: string;
  readonly filter?: string;
  readonly q?: string;
}) {
  const filter = parseFilter(params.filter);
  const tab = parseTab(params.tab);
  const search = parseSearch(params.q);
  const selected = parseApplicationId(params.id);
  const now = Date.now();
  const platform = readAdmissionPlatformId(process.env);

  const backend = getBackend();
  const [rows, application, signals] = await Promise.all([
    backend.admissions(filter, search),
    selected === undefined ? Promise.resolve(undefined) : backend.admission(selected),
    selected === undefined ? Promise.resolve(undefined) : backend.admissionSignals(selected),
  ]);

  let engineVersion: string | undefined;
  let pdp: PdpView = { kind: "no_signals" };
  if (application?.source === "live" && application.data !== undefined) {
    const result = await evaluate(application.data, signals, platform, now);
    pdp = result.pdp;
    engineVersion = result.engineVersion;
  }
  return {
    filter,
    tab,
    search,
    selected,
    now,
    platform,
    rows,
    application,
    signals,
    pdp,
    engineVersion,
  };
}

/** The PDP tab's answer, asked now; and the engine build that gave it, for the status strip. */
async function evaluate(
  application: AdmissionRow,
  signals: Sourced<readonly SignalRow[]> | undefined,
  platform: ReturnType<typeof readAdmissionPlatformId>,
  now: number,
): Promise<{ readonly pdp: PdpView; readonly engineVersion: string | undefined }> {
  let engine;
  try {
    engine = await admissionEngine();
  } catch {
    return { pdp: { kind: "engine_unavailable" }, engineVersion: undefined };
  }
  const engineVersion = engine.info.backendVersion;
  if (signals?.source !== "live" || platform.kind !== "present") {
    return { pdp: { kind: "no_signals" }, engineVersion };
  }
  const attrs = entityAttrsOf(application, signals.data, now);
  if (attrs === undefined) {
    return { pdp: { kind: "no_signals" }, engineVersion };
  }
  const decision = reevaluate(engine, application.id, platform.value, attrs, now);
  return {
    pdp: {
      kind: "evaluated",
      attrs,
      request: admissionRequest(application.id, platform.value, now),
      decision,
      routing: routingOf(decision, attrs.ofacOutcome),
    },
    engineVersion,
  };
}

function Detail({
  selected,
  application,
  signals,
  pdp,
  tab,
  filter,
  search,
  now,
  mayDecide,
}: {
  readonly selected: string | undefined;
  readonly application: Sourced<AdmissionRow | undefined> | undefined;
  readonly signals: Sourced<readonly SignalRow[]> | undefined;
  readonly pdp: PdpView;
  readonly tab: ReturnType<typeof parseTab>;
  readonly filter: ReturnType<typeof parseFilter>;
  readonly search: string | undefined;
  readonly now: number;
  readonly mayDecide: boolean;
}): JSX.Element {
  const frame = "min-w-0 flex-1 px-5 py-6 sm:px-8";
  if (selected === undefined || application === undefined || signals === undefined) {
    return (
      <div className={frame}>
        <Card>
          <p data-testid="admission-none" className="text-body text-ink-muted">
            Choose an application on the left to see its readings and the policy&apos;s answer.
          </p>
        </Card>
      </div>
    );
  }
  if (application.source !== "live") {
    return (
      <div className={frame}>
        <Unavailable
          title="The application is unavailable"
          reason={application.source === "unavailable" ? application.reason : "not_configured"}
        />
      </div>
    );
  }
  if (application.data === undefined) {
    return (
      <div className={frame}>
        <Card>
          <p data-testid="admission-missing" className="text-body text-ink-muted">
            There is no such application.
          </p>
        </Card>
      </div>
    );
  }
  return (
    <AdmissionDetail
      application={application.data}
      signals={signals}
      pdp={pdp}
      tab={tab}
      filter={filter}
      search={search}
      now={now}
      mayDecide={mayDecide}
    />
  );
}

export default workspacePage(AdmissionsPage);
