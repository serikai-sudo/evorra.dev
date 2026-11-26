import type {
  CompileProposal,
  CompilerContext,
  LanguageModel,
  PolicyIntent,
} from "@mcpshield/policy-compiler";
import type {
  ArgumentValue,
  AuthzRequest,
  Entity,
  ToolArgumentsSpec,
} from "@mcpshield/policy-engine";

import type { IRVocabulary, NetworkBindings, StorageBindings } from "./lift";
import type { IRRequest } from "./semantics";
import type { DatabasePolicySpec, DataClassId, DbCommand, DbPredicate, SessionFact } from "./types";

/**
 * Test fixtures (not exported by the package): the north-star world with storage bindings, the
 * golden-equivalence corpus, a scripted model, a deterministic request matrix and a database
 * emulator that evaluates a DatabasePolicySpec the way Postgres grants and RLS would.
 */

export const DATA_CLASSES: readonly DataClassId[] = [
  "public",
  "internal",
  "pii",
  "banking_secrecy",
];

// --- North star -------------------------------------------------------------------------------

export const NORTH_STAR_REQUIREMENT =
  "Кредитный офицер может вызывать инструмент чтения кредитного досье только своего филиала " +
  "и только в рабочие часы; банковская тайна недоступна никому.";

export const NORTH_STAR_CONTEXT: CompilerContext = {
  tools: [
    { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
    {
      id: "transfer-funds",
      arguments: {
        amount: { type: "long" },
        currency: { type: "string" },
        recipients: { type: "set<string>" },
      },
    },
  ],
  agentLabels: ["credit_officer", "support"],
  userRoles: ["credit_officer"],
  branches: ["almaty", "astana"],
};

export const NORTH_STAR_STORAGE: StorageBindings = {
  datasets: [
    {
      id: "credit_dossiers",
      columns: [
        { name: "client_id", dataClass: "pii" },
        { name: "client_name", dataClass: "pii" },
        { name: "credit_score", dataClass: "internal" },
        { name: "secrecy_notes", dataClass: "banking_secrecy" },
        { name: "data_class" },
        { name: "branch" },
      ],
      dataClassColumn: "data_class",
      branchColumn: "branch",
    },
    {
      id: "payments",
      columns: [
        { name: "payment_id", dataClass: "pii" },
        { name: "amount", dataClass: "internal" },
        { name: "data_class" },
        { name: "branch" },
      ],
      dataClassColumn: "data_class",
      branchColumn: "branch",
    },
  ],
  toolEffects: [
    {
      tool: "credit-dossier-read",
      dataset: "credit_dossiers",
      operation: "read",
      columns: ["client_id", "client_name", "credit_score", "secrecy_notes"],
    },
    {
      tool: "transfer-funds",
      dataset: "payments",
      operation: "write",
      columns: ["amount", "payment_id"],
    },
  ],
};

export const NORTH_STAR_VOCABULARY: IRVocabulary = {
  ...NORTH_STAR_CONTEXT,
  storage: NORTH_STAR_STORAGE,
};

/** Both upstreams live inside the perimeter. */
export const NORTH_STAR_NETWORK: NetworkBindings = {
  endpoints: [
    {
      tool: "credit-dossier-read",
      id: "core-banking",
      host: "core-banking.internal",
      port: 443,
      protocol: "https",
      zone: "internal",
    },
    {
      tool: "transfer-funds",
      id: "payments-api",
      host: "payments.internal",
      port: 443,
      protocol: "https",
      zone: "internal",
    },
  ],
};

/** The north star with storage and network bindings: the input of the four-layer checks. */
export const NORTH_STAR_FULL_VOCABULARY: IRVocabulary = {
  ...NORTH_STAR_VOCABULARY,
  network: NORTH_STAR_NETWORK,
};

/** An external destination declared for the dossier tool, which reads banking secrecy. */
export const BUREAU_ENDPOINT = {
  tool: "credit-dossier-read",
  id: "bureau",
  host: "bureau.example.com",
  port: 443,
  protocol: "https",
  zone: "external",
} as const;

/** The north star where the dossier upstream also has an external destination. */
export const NORTH_STAR_VOCABULARY_WITH_EXTERNAL: IRVocabulary = {
  ...NORTH_STAR_VOCABULARY,
  network: { endpoints: [...NORTH_STAR_NETWORK.endpoints, BUREAU_ENDPOINT] },
};

/** A third tool that reads nothing governed and talks to an external rates service. */
export const RATES_VOCABULARY: IRVocabulary = {
  ...NORTH_STAR_CONTEXT,
  tools: [...NORTH_STAR_CONTEXT.tools, { id: "fx-rates", arguments: {} }],
  storage: NORTH_STAR_STORAGE,
  network: {
    endpoints: [
      ...NORTH_STAR_NETWORK.endpoints,
      {
        tool: "fx-rates",
        id: "rates",
        host: "rates.example.com",
        port: 443,
        protocol: "https",
        zone: "external",
      },
      {
        tool: "fx-rates",
        id: "cache",
        host: "127.0.0.1",
        port: 6379,
        protocol: "redis",
        zone: "loopback",
      },
    ],
  },
};

export const NORTH_STAR_RULES: readonly PolicyIntent[] = [
  {
    effect: "permit",
    principalLabels: ["credit_officer"],
    actions: ["invokeTool"],
    resource: { tool: "credit-dossier-read" },
    conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
  },
  {
    effect: "forbid",
    actions: ["readData", "writeData"],
    resource: { dataClass: "banking_secrecy" },
  },
  {
    effect: "forbid",
    actions: ["invokeTool"],
    resource: { anyTool: true },
    conditions: { dataClassIn: ["banking_secrecy"] },
  },
];

export const NORTH_STAR_PROPOSAL: CompileProposal = { kind: "policies", rules: NORTH_STAR_RULES };

/** The north star plus an unconditional permit for support agents on the rates tool. */
export const RATES_RULES: readonly PolicyIntent[] = [
  ...NORTH_STAR_RULES,
  {
    effect: "permit",
    principalLabels: ["support"],
    actions: ["invokeTool"],
    resource: { tool: "fx-rates" },
  },
];

export const RATES_PROPOSAL: CompileProposal = { kind: "policies", rules: RATES_RULES };

/**
 * A deny by hour only, overlapping the allow's window: no data class is restricted anywhere, so
 * every class stays reachable (after noon).
 */
export const HOURS_ONLY_PROPOSAL: CompileProposal = {
  kind: "policies",
  rules: [
    ...NORTH_STAR_RULES.slice(0, 1),
    {
      effect: "forbid",
      actions: ["invokeTool"],
      resource: { tool: "credit-dossier-read" },
      conditions: { hourRange: { from: 0, to: 12 } },
    },
  ],
};

/** policy-compiler's output for the north star (security-gate keeps the same texts). */
export const NORTH_STAR_POLICIES: Readonly<Record<string, string>> = {
  "forbid-0001": `forbid (
  principal is Agent,
  action == Action::"invokeTool",
  resource is Tool
)
when {
  ["banking_secrecy"].contains(context.dataClass)
};`,
  "forbid-0002": `forbid (
  principal is Agent,
  action in [Action::"readData", Action::"writeData"],
  resource is DataResource
)
when {
  resource.dataClass == "banking_secrecy"
};`,
  "permit-0001": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"credit-dossier-read"
)
when {
  principal.labels.contains("credit_officer") &&
  context has onBehalfOf &&
  context.onBehalfOf.branch == context.branch &&
  context.hour >= 9 &&
  context.hour < 18
};`,
};

export function scriptedModel(proposal: unknown): LanguageModel {
  return { propose: () => Promise.resolve(proposal as CompileProposal) };
}

// --- Golden-equivalence corpus ----------------------------------------------------------------

export type EquivalenceCase = {
  readonly name: string;
  readonly context: CompilerContext;
  readonly proposal: CompileProposal;
};

const TRANSFER_CONTEXT: CompilerContext = {
  tools: [
    {
      id: "transfer-funds",
      arguments: {
        amount: { type: "long", required: true },
        currency: { type: "string" },
        recipients: { type: "set<string>" },
      },
    },
    { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
  ],
  agentLabels: ["payments", "support"],
  userRoles: ["teller"],
  branches: ["almaty", "astana"],
};

/** The north star shuffled, with a duplicate and a re-ordered, duplicated action list. */
const PERMUTED_RULES: readonly PolicyIntent[] = [
  ...NORTH_STAR_RULES.slice(2),
  ...NORTH_STAR_RULES.slice(0, 1),
  {
    effect: "forbid",
    actions: ["writeData", "readData", "readData"],
    resource: { dataClass: "banking_secrecy" },
  },
  ...NORTH_STAR_RULES.slice(0, 1),
];

export const CORPUS: readonly EquivalenceCase[] = [
  { name: "north star", context: NORTH_STAR_CONTEXT, proposal: NORTH_STAR_PROPOSAL },
  {
    name: "argument constraints and absence semantics",
    context: TRANSFER_CONTEXT,
    proposal: {
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ["payments"],
          actions: ["invokeTool"],
          resource: { tool: "transfer-funds" },
          conditions: {
            argumentConstraints: [
              { name: "amount", op: "lte", value: 1_000 },
              { name: "currency", op: "in", value: ["USD", "KZT"] },
            ],
          },
        },
        {
          effect: "forbid",
          actions: ["invokeTool"],
          resource: { tool: "transfer-funds" },
          conditions: { argumentConstraints: [{ name: "amount", op: "gte", value: 1_000_000 }] },
        },
        {
          effect: "forbid",
          actions: ["invokeTool"],
          resource: { tool: "transfer-funds" },
          conditions: { argumentConstraints: [{ name: "currency", op: "eq", value: "RUB" }] },
        },
      ],
    },
  },
  {
    name: "an argument every tool requires needs no guard",
    context: {
      tools: [
        { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
        {
          id: "client-notes",
          arguments: { clientId: { type: "string", required: true }, note: { type: "string" } },
        },
      ],
      agentLabels: ["credit_officer"],
      userRoles: [],
    },
    proposal: {
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ["credit_officer"],
          actions: ["invokeTool"],
          resource: { tool: "credit-dossier-read" },
          conditions: { argumentConstraints: [{ name: "clientId", op: "eq", value: "c-001" }] },
        },
        {
          effect: "permit",
          principalLabels: ["credit_officer"],
          actions: ["invokeTool"],
          resource: { tool: "client-notes" },
        },
        {
          effect: "forbid",
          actions: ["invokeTool"],
          resource: { tool: "client-notes" },
          conditions: { argumentConstraints: [{ name: "note", op: "eq", value: "secret" }] },
        },
      ],
    },
  },
  {
    name: "data resources",
    context: NORTH_STAR_CONTEXT,
    proposal: {
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ["support"],
          actions: ["readData"],
          resource: { anyData: true },
          conditions: { dataClassIn: ["public", "internal"], branchIn: ["almaty"] },
        },
        { effect: "forbid", actions: ["writeData"], resource: { dataClass: "pii" } },
        {
          effect: "permit",
          principalLabels: ["credit_officer"],
          actions: ["writeData", "readData"],
          resource: { dataClass: "public" },
        },
      ],
    },
  },
  {
    name: "roles, branch set and hours on every tool; duplicated labels",
    context: NORTH_STAR_CONTEXT,
    proposal: {
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ["support", "credit_officer", "support"],
          actions: ["invokeTool"],
          resource: { anyTool: true },
          conditions: {
            onBehalfOfRoles: ["credit_officer"],
            branchIn: ["astana", "almaty", "astana"],
            hourRange: { from: 8, to: 20 },
          },
        },
        {
          effect: "forbid",
          actions: ["invokeTool"],
          resource: { anyTool: true },
          conditions: { hourRange: { from: 0, to: 6 } },
        },
      ],
    },
  },
  {
    name: "permuted and duplicated rules",
    context: NORTH_STAR_CONTEXT,
    proposal: { kind: "policies", rules: PERMUTED_RULES },
  },
  {
    name: "escaping of quotes and backslashes",
    context: {
      tools: [{ id: 'report"x\\y', arguments: { title: { type: "string" } } }],
      agentLabels: ['analyst"q'],
      userRoles: [],
    },
    proposal: {
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ['analyst"q'],
          actions: ["invokeTool"],
          resource: { tool: 'report"x\\y' },
          conditions: { argumentConstraints: [{ name: "title", op: "eq", value: 'a"b\\c' }] },
        },
      ],
    },
  },
  {
    name: "numeric in, boolean eq and bounds",
    context: {
      tools: [
        {
          id: "limits",
          arguments: {
            count: { type: "long", required: true },
            flag: { type: "boolean" },
            code: { type: "long" },
          },
        },
      ],
      agentLabels: ["ops"],
      userRoles: [],
    },
    proposal: {
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ["ops"],
          actions: ["invokeTool"],
          resource: { tool: "limits" },
          conditions: {
            argumentConstraints: [
              { name: "count", op: "in", value: [3, 1, 2, 2] },
              { name: "flag", op: "eq", value: true },
              { name: "code", op: "gte", value: 10 },
              { name: "code", op: "lte", value: 20 },
            ],
          },
        },
      ],
    },
  },
];

// --- Request matrix ---------------------------------------------------------------------------

export type MatrixRequest = {
  readonly authz: AuthzRequest;
  readonly entities: readonly Entity[];
  readonly ir: IRRequest;
};

type ActorVariant = { readonly roles: readonly string[]; readonly branch: string } | undefined;

function boundaryHours(proposal: CompileProposal): number[] {
  const hours = new Set([0, 10, 23]);
  if (proposal.kind === "policies") {
    for (const rule of proposal.rules) {
      const range = rule.conditions?.hourRange;
      if (range !== undefined) {
        for (const hour of [range.from - 1, range.from, range.to - 1, range.to]) {
          if (hour >= 0 && hour <= 23) {
            hours.add(hour);
          }
        }
      }
    }
  }
  return [...hours].sort((a, b) => a - b);
}

/** Boundary values of every constrained argument, plus a value of every declared argument. */
function argumentVariants(
  tool: string,
  spec: ToolArgumentsSpec,
  merged: ToolArgumentsSpec,
  proposal: CompileProposal,
): Record<string, ArgumentValue>[] {
  const base: Record<string, ArgumentValue> = {};
  const sample = (type: string): ArgumentValue =>
    type === "long" ? 5 : type === "boolean" ? false : type.startsWith("set<") ? [] : "v";
  for (const [name, declared] of Object.entries(merged)) {
    if (declared.required === true) {
      base[name] = sample(declared.type);
    }
  }
  const variants: Record<string, ArgumentValue>[] = [{ ...base }];
  const constrained = new Map<string, ArgumentValue[]>();
  if (proposal.kind === "policies") {
    for (const rule of proposal.rules) {
      if (!("tool" in rule.resource) || rule.resource.tool !== tool) {
        continue;
      }
      for (const constraint of rule.conditions?.argumentConstraints ?? []) {
        const values = constrained.get(constraint.name) ?? [];
        if (constraint.op === "eq") {
          values.push(constraint.value);
          values.push(
            typeof constraint.value === "boolean"
              ? !constraint.value
              : typeof constraint.value === "number"
                ? constraint.value + 1
                : `${constraint.value}-other`,
          );
        } else if (constraint.op === "in") {
          const [first] = constraint.value;
          if (first !== undefined) {
            values.push(first);
          }
          values.push(typeof first === "number" ? 99 : "not-in-set");
        } else {
          values.push(constraint.value - 1, constraint.value, constraint.value + 1);
        }
        constrained.set(constraint.name, values);
      }
    }
  }
  for (const [name, declared] of Object.entries(spec)) {
    const values = constrained.get(name) ?? [sample(declared.type)];
    for (const value of values) {
      variants.push({ ...base, [name]: value });
    }
  }
  // For every rule on this tool: all its constrained arguments at once, each with a value that
  // satisfies all of the rule's tests on it, so the rule (typically a permit) can match.
  if (proposal.kind === "policies") {
    for (const rule of proposal.rules) {
      if (!("tool" in rule.resource) || rule.resource.tool !== tool) {
        continue;
      }
      const witness: Record<string, ArgumentValue> = { ...base };
      const constraints = rule.conditions?.argumentConstraints ?? [];
      for (const name of new Set(constraints.map((constraint) => constraint.name))) {
        const own = constraints.filter((constraint) => constraint.name === name);
        const value = (constrained.get(name) ?? []).find((candidate) =>
          own.every((constraint) => satisfies(constraint, candidate)),
        );
        if (value !== undefined) {
          witness[name] = value;
        }
      }
      variants.push(witness);
    }
  }
  const unique = new Map(variants.map((variant) => [JSON.stringify(variant), variant]));
  return [...unique.values()];
}

function satisfies(
  constraint: NonNullable<
    NonNullable<
      Extract<CompileProposal, { kind: "policies" }>["rules"][number]["conditions"]
    >["argumentConstraints"]
  >[number],
  value: ArgumentValue,
): boolean {
  switch (constraint.op) {
    case "eq":
      return value === constraint.value;
    case "in":
      return (constraint.value as readonly (string | number)[]).some((item) => item === value);
    case "gte":
      return typeof value === "number" && value >= constraint.value;
    case "lte":
      return typeof value === "number" && value <= constraint.value;
  }
}

/**
 * A deterministic request matrix: all targets and argument variants, crossed with a strided,
 * deterministic sample of principals × actors × branches × hours × data classes.
 */
export function requestMatrix(
  context: CompilerContext,
  merged: ToolArgumentsSpec,
  proposal: CompileProposal,
  contextsPerTarget: number,
): MatrixRequest[] {
  const labelSets: string[][] = [
    [],
    ...context.agentLabels.map((label) => [label]),
    [...context.agentLabels],
  ];
  const branches = [...(context.branches ?? []), "elsewhere"].slice(0, 3);
  const [home = "elsewhere", other = "elsewhere"] = branches;
  const actors: ActorVariant[] = [
    undefined,
    { roles: context.userRoles, branch: home },
    { roles: [], branch: home },
    { roles: context.userRoles, branch: other },
  ];
  const hours = boundaryHours(proposal);
  const radix = [
    labelSets.length,
    actors.length,
    branches.length,
    hours.length,
    DATA_CLASSES.length,
  ];
  const hourIndex = Math.max(0, hours.indexOf(10));
  const classIndex = (dataClass: DataClassId) => DATA_CLASSES.indexOf(dataClass);
  // Anchors: the most privileged legitimate context, a hostile one, and a public-data one.
  // Around each, every dimension is varied alone (so every boundary is crossed next to an
  // allow); a deterministic strided sample adds mixed combinations.
  const anchors: number[][] = [
    [labelSets.length - 1, 1, 0, hourIndex, classIndex("pii")],
    [0, 0, 1, 0, classIndex("banking_secrecy")],
    [labelSets.length - 1, 1, 0, hourIndex, classIndex("public")],
  ];
  const tuples = new Map<string, number[]>();
  for (const anchor of anchors) {
    tuples.set(anchor.join(","), anchor);
    radix.forEach((size, dimension) => {
      for (let value = 0; value < size; value += 1) {
        const tuple = [...anchor];
        tuple[dimension] = value;
        tuples.set(tuple.join(","), tuple);
      }
    });
  }
  const total = radix.reduce((product, size) => product * size, 1);
  const stride = coprimeStride(total);
  for (let i = 0; i < Math.min(contextsPerTarget, total); i += 1) {
    let index = (i * stride) % total;
    const tuple = radix.map((size) => {
      const digit = index % size;
      index = Math.floor(index / size);
      return digit;
    });
    tuples.set(tuple.join(","), tuple);
  }
  const contexts = [...tuples.values()];

  type Target =
    | { kind: "tool"; tool: string; args: Record<string, ArgumentValue> }
    | { kind: "data"; action: "readData" | "writeData"; dataClass: DataClassId };
  const targets: Target[] = [];
  for (const tool of context.tools) {
    for (const args of argumentVariants(tool.id, tool.arguments, merged, proposal)) {
      targets.push({ kind: "tool", tool: tool.id, args });
    }
  }
  for (const action of ["readData", "writeData"] as const) {
    for (const dataClass of DATA_CLASSES) {
      targets.push({ kind: "data", action, dataClass });
    }
  }

  const requests: MatrixRequest[] = [];
  const rules = proposal.kind === "policies" ? proposal.rules : [];
  const relevant = (target: Target): boolean =>
    rules.some((rule) =>
      target.kind === "tool"
        ? ("tool" in rule.resource && rule.resource.tool === target.tool) ||
          "anyTool" in rule.resource
        : "dataClass" in rule.resource || "anyData" in rule.resource,
    );
  for (const target of targets) {
    for (const digits of relevant(target) ? contexts : anchors) {
      const [l = 0, a = 0, b = 0, h = 0, c = 0] = digits;
      const labels = labelSets[l] ?? [];
      const actor = actors[a];
      const branch = branches[b] ?? "elsewhere";
      const hour = hours[h] ?? 10;
      const contextClass = DATA_CLASSES[c] ?? "public";
      const entities: Entity[] = [
        { uid: { type: "Agent", id: "agent" }, attrs: { labels } },
        ...context.tools.map((tool): Entity => ({
          uid: { type: "Tool", id: tool.id },
          attrs: { server: "core", sensitivity: "high" },
        })),
        ...DATA_CLASSES.map((dataClass): Entity => ({
          uid: { type: "DataResource", id: `dr-${dataClass}` },
          attrs: { dataClass, branch },
        })),
        ...(actor === undefined
          ? []
          : [
              {
                uid: { type: "User", id: "user" },
                attrs: { roles: actor.roles, branch: actor.branch },
              } as const,
            ]),
      ];
      const args = target.kind === "tool" ? target.args : baseArguments(merged);
      const authzContext = {
        ...(actor === undefined ? {} : { onBehalfOf: { type: "User", id: "user" } as const }),
        branch,
        hour,
        dataClass: contextClass,
        arguments: args,
      };
      const authz: AuthzRequest =
        target.kind === "tool"
          ? {
              principal: { type: "Agent", id: "agent" },
              action: "invokeTool",
              resource: { type: "Tool", id: target.tool },
              context: authzContext,
            }
          : {
              principal: { type: "Agent", id: "agent" },
              action: target.action,
              resource: { type: "DataResource", id: `dr-${target.dataClass}` },
              context: authzContext,
            };
      const ir: IRRequest = {
        agentLabels: labels,
        ...(actor === undefined ? {} : { actor }),
        action: target.kind === "tool" ? "invoke" : target.action === "readData" ? "read" : "write",
        target: target.kind === "tool" ? { kind: "tool", tool: target.tool } : { kind: "data" },
        facts: {
          targetBranch: branch,
          targetDataClass: target.kind === "tool" ? contextClass : target.dataClass,
          hour,
        },
        arguments: args,
      };
      requests.push({ authz, entities, ir });
    }
  }
  return requests;
}

function baseArguments(merged: ToolArgumentsSpec): Record<string, ArgumentValue> {
  const args: Record<string, ArgumentValue> = {};
  for (const [name, declared] of Object.entries(merged)) {
    if (declared.required === true) {
      args[name] = declared.type === "long" ? 5 : declared.type === "boolean" ? false : "v";
    }
  }
  return args;
}

function gcd(a: number, b: number): number {
  return b === 0 ? a : gcd(b, a % b);
}

function coprimeStride(total: number): number {
  let stride = Math.max(1, Math.floor(total * 0.618));
  while (gcd(stride, total) !== 1) {
    stride += 1;
  }
  return stride;
}

// --- Database emulator ------------------------------------------------------------------------

export type DbSession = {
  /** Roles the session holds (PEP contract: every role whose labels ⊆ the agent's labels). */
  readonly roles: ReadonlySet<string>;
  readonly facts: Partial<Record<SessionFact, string | number | readonly string[]>>;
};

export type DbAccessRequest = {
  readonly table: string;
  readonly command: DbCommand;
  readonly columns: readonly string[];
  readonly row: Readonly<Record<string, string>>;
};

export function membershipsFor(
  spec: DatabasePolicySpec,
  agentLabels: readonly string[],
): Set<string> {
  return new Set(
    spec.roles
      .filter((role) => role.agentLabels.every((label) => agentLabels.includes(label)))
      .map((role) => role.id),
  );
}

function evaluatePredicate(
  predicate: DbPredicate,
  session: DbSession,
  row: Readonly<Record<string, string>>,
): boolean {
  switch (predicate.op) {
    case "and":
      return predicate.args.every((arg) => evaluatePredicate(arg, session, row));
    case "or":
      return predicate.args.some((arg) => evaluatePredicate(arg, session, row));
    case "not":
      return !evaluatePredicate(predicate.arg, session, row);
    case "true":
      return true;
    case "false":
      return false;
    case "column_in":
      return predicate.values.includes(row[predicate.column] ?? "\u0000");
    case "column_eq_fact": {
      const value = session.facts[predicate.fact];
      return typeof value === "string" && row[predicate.column] === value;
    }
    case "fact_present":
      return session.facts[predicate.fact] !== undefined;
    case "fact_contains_all": {
      const value = session.facts[predicate.fact];
      return (
        Array.isArray(value) &&
        predicate.values.every((item) => (value as readonly string[]).includes(item))
      );
    }
    case "fact_int_range": {
      const value = session.facts[predicate.fact];
      return typeof value === "number" && value >= predicate.from && value < predicate.to;
    }
  }
}

/** Would Postgres let this session do this, under the spec's grants and row-level security? */
export function simulateDatabase(
  spec: DatabasePolicySpec,
  session: DbSession,
  access: DbAccessRequest,
): boolean {
  const holds = (grantee: string) => grantee === "PUBLIC" || session.roles.has(grantee);
  const table = spec.tables.find((candidate) => candidate.name === access.table);
  const columnScoped = access.command !== "DELETE";
  const privileged = spec.grants.some(
    (grant) =>
      holds(grant.grantee) &&
      grant.table === access.table &&
      grant.privilege === access.command &&
      (!columnScoped ||
        grant.columns === undefined ||
        access.columns.every((column) => grant.columns?.includes(column) === true)),
  );
  if (!privileged) {
    return false;
  }
  if (table === undefined || !table.rowLevelSecurity.enabled) {
    return true;
  }
  const applicable = spec.rowPolicies.filter(
    (policy) =>
      policy.table === access.table && policy.command === access.command && holds(policy.appliesTo),
  );
  const clause = (policy: (typeof applicable)[number]) =>
    (access.command === "INSERT" ? policy.withCheck : policy.using) ?? { op: "true" as const };
  const permitted = applicable
    .filter((policy) => policy.mode === "permissive")
    .some((policy) => evaluatePredicate(clause(policy), session, access.row));
  const restricted = applicable
    .filter((policy) => policy.mode === "restrictive")
    .every((policy) => evaluatePredicate(clause(policy), session, access.row));
  return permitted && restricted;
}
