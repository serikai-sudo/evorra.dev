import { createEnforcementPdp, type EnforcementPdp, type PepConfig } from "@mcpshield/pep";
import type { McpServer } from "@modelcontextprotocol/server";

import { createPolicyEnforcedMcpServer, ServerFactoryError } from "./factory";
import type { PolicyEnforcedServerConfig } from "./types";

/**
 * The hardened composition: the policy-enforced MCP server with its PDP served by the worker
 * thread of `@mcpshield/pep`, so a Cedar trap, hang or crash costs one deny and a worker
 * respawn, never the server; plus the factory's own port deadlines and admission bound. This
 * lives on its own entry (`@mcpshield/server-factory/hardened`): the package index stays free of
 * worker code so a bundler of the control plane never meets the worker's `import.meta.url`.
 */

/** Worker options; the bundle is the server's. */
export type HardenedWorkerOptions = Omit<PepConfig, "bundle">;

export type HardenedServerConfig = Omit<PolicyEnforcedServerConfig, "pdp"> & {
  readonly worker?: HardenedWorkerOptions;
};

export type HardenedMcpServer = {
  readonly server: McpServer;
  /** Observe (`status`, `whenReady`) and stop (`close`) the worker PDP behind the server. */
  readonly pdp: EnforcementPdp;
};

/**
 * Starts the worker PDP on `config.bundle` and builds the server over it. Throws `PepError` when
 * the worker cannot start or rejects the bundle, `ServerFactoryError` when the factory rejects
 * the config (the worker is closed first). The worker starts before the factory validates the
 * rest of the config, so a config the factory rejects costs one worker start. The caller owns
 * two lifecycles: closing the MCP server does not close the worker, and `pdp.close()` while the
 * server serves turns every call into an audited deny until the server is rebuilt.
 */
export async function createHardenedMcpServer(
  config: HardenedServerConfig,
): Promise<HardenedMcpServer> {
  const raw: unknown = config;
  if (typeof raw !== "object" || raw === null) {
    throw new ServerFactoryError("config");
  }
  const { worker, ...serverConfig } = config;
  const workerOptions: unknown = worker;
  if (
    workerOptions !== undefined &&
    (typeof workerOptions !== "object" || workerOptions === null)
  ) {
    throw new ServerFactoryError("worker");
  }
  const pdp = await createEnforcementPdp({ ...(worker ?? {}), bundle: serverConfig.bundle });
  try {
    const server = createPolicyEnforcedMcpServer({ ...serverConfig, pdp });
    return Object.freeze({ server, pdp });
  } catch (error: unknown) {
    await pdp.close();
    throw error;
  }
}
