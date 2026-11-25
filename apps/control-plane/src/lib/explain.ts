import type { DataClass } from "@mcpshield/policy-engine";
import { z } from "zod";

import type { RichText, Vocabulary } from "./fixtures";

/**
 * Plain-English description of a compiled rule set, derived deterministically from the
 * proposal the compiler ACCEPTED (it has already been checked against the vocabulary and
 * validated by the policy engine). Only a known subset of the intent grammar has a template;
 * anything else is reported as `unsupported` and the screen points to the Cedar text instead.
 * Nothing is guessed.
 */

export type PlainRule =
  | {
      readonly effect: "allow" | "block";
      readonly kind: "described";
      readonly lead: RichText;
      readonly bullets: readonly RichText[];
    }
  | { readonly effect: "allow" | "block"; readonly kind: "unsupported" };

const dataClassSchema = z.enum(["public", "internal", "pii", "banking_secrecy"]);
const actionSchema = z.enum(["invokeTool", "readData", "writeData"]);
const nameSchema = z.string().min(1).max(256);

/** The subset with templates. Unknown keys fail the strict parse: no silent omissions. */
const describedRuleSchema = z.strictObject({
  effect: z.enum(["permit", "forbid"]),
  principalLabels: z.array(nameSchema).max(16).optional(),
  actions: z.array(actionSchema).min(1).max(3),
  resource: z.union([
    z.strictObject({ tool: nameSchema }),
    z.strictObject({ anyTool: z.literal(true) }),
    z.strictObject({ dataClass: dataClassSchema }),
  ]),
  conditions: z
    .strictObject({
      branchMatchesOnBehalfOf: z.literal(true).optional(),
      hourRange: z
        .strictObject({
          from: z.number().int().min(0).max(23),
          to: z.number().int().min(1).max(24),
        })
        .optional(),
      dataClassIn: z.array(dataClassSchema).min(1).max(4).optional(),
    })
    .optional(),
});

type DescribedRule = z.output<typeof describedRuleSchema>;

const anyRuleSchema = z.object({ effect: z.enum(["permit", "forbid"]) });
const proposalSchema = z.object({
  kind: z.literal("policies"),
  rules: z.array(z.unknown()).min(1).max(200),
});

function dataClassLabel(vocabulary: Vocabulary, id: DataClass): string {
  return vocabulary.dataClasses.find((entry) => entry.id === id)?.label.toLowerCase() ?? id;
}

function joinWithOr(parts: readonly string[]): string {
  return parts.length <= 1
    ? parts.join("")
    : `${parts.slice(0, -1).join(", ")} or ${parts.at(-1) ?? ""}`;
}

function article(word: string): string {
  return /^[AEIOU]/i.test(word) ? "An" : "A";
}

function hour(value: number): string {
  return `${String(value)}:00`;
}

function describePermit(rule: DescribedRule, vocabulary: Vocabulary): PlainRule {
  const unsupported: PlainRule = { effect: "allow", kind: "unsupported" };
  if (rule.actions.length !== 1 || rule.actions[0] !== "invokeTool") {
    return unsupported;
  }
  if (rule.conditions?.dataClassIn !== undefined) {
    return unsupported;
  }
  const roleLabels = (rule.principalLabels ?? []).map(
    (label) => vocabulary.roles.find((role) => role.id === label)?.label ?? label,
  );
  let doing: string;
  if ("tool" in rule.resource) {
    const toolId = rule.resource.tool;
    const tool = vocabulary.actions.find((entry) => entry.id === toolId);
    if (tool === undefined) {
      return unsupported;
    }
    doing = tool.rulePhrase;
  } else if ("anyTool" in rule.resource) {
    doing = "use every action";
  } else {
    return unsupported;
  }

  const who: RichText =
    roleLabels.length === 0
      ? ["Any agent"]
      : [`${article(roleLabels[0] ?? "")} `, { strong: roleLabels.join(" and "), tone: "accent" }];
  const conditions: RichText[] = [];
  if (rule.conditions?.branchMatchesOnBehalfOf === true) {
    conditions.push(["they are acting on behalf of a known bank user"]);
    conditions.push(["that user's home branch matches the branch of the request"]);
  }
  const range = rule.conditions?.hourRange;
  if (range !== undefined) {
    conditions.push([
      "the request comes in between ",
      { strong: `${hour(range.from)} and ${hour(range.to)}` },
    ]);
  }
  if (conditions.length === 0) {
    return {
      effect: "allow",
      kind: "described",
      lead: [...who, " may ", { strong: doing }, "."],
      bullets: [],
    };
  }
  const bullets = conditions.map((condition, index): RichText => {
    const last = index === conditions.length - 1;
    const prefix = last && conditions.length > 1 ? ["and "] : [];
    return [...prefix, ...condition, last ? "." : ","];
  });
  return {
    effect: "allow",
    kind: "described",
    lead: [...who, " may ", { strong: doing }, " when:"],
    bullets,
  };
}

function describeForbid(rule: DescribedRule, vocabulary: Vocabulary): PlainRule {
  const unsupported: PlainRule = { effect: "block", kind: "unsupported" };
  const conditions = rule.conditions ?? {};
  if ((rule.principalLabels ?? []).length > 0 || conditions.branchMatchesOnBehalfOf === true) {
    return unsupported;
  }
  if (conditions.hourRange !== undefined) {
    return unsupported;
  }
  const actions = [...new Set(rule.actions)].sort();

  // A request-level tag: every tool call whose context carries one of these data classes.
  if (
    actions.length === 1 &&
    actions[0] === "invokeTool" &&
    "anyTool" in rule.resource &&
    conditions.dataClassIn !== undefined
  ) {
    const classes = joinWithOr(conditions.dataClassIn.map((id) => dataClassLabel(vocabulary, id)));
    return {
      effect: "block",
      kind: "described",
      lead: [
        "Any request where the context is tagged ",
        { strong: classes, tone: "danger" },
        " is denied, no matter who the user is or what they're trying to do.",
      ],
      bullets: [],
    };
  }

  // A record-level mark: the data resource itself carries the class.
  if (
    "dataClass" in rule.resource &&
    conditions.dataClassIn === undefined &&
    actions.every((action) => action === "readData" || action === "writeData")
  ) {
    const verb =
      actions.length === 2
        ? "Reading or writing"
        : actions[0] === "readData"
          ? "Reading"
          : "Writing";
    return {
      effect: "block",
      kind: "described",
      lead: [
        `${verb} any record that is itself marked `,
        { strong: dataClassLabel(vocabulary, rule.resource.dataClass), tone: "danger" },
        " is denied — this catches the record even if the request didn't flag it.",
      ],
      bullets: [],
    };
  }
  return unsupported;
}

/** Allow rules first, then block rules; within an effect, by their action list. */
function orderKey(rule: { effect: string; actions?: readonly string[] }): string {
  const actions = [...(rule.actions ?? [])].sort().join(",");
  return `${rule.effect === "permit" ? "0" : "1"}|${actions}`;
}

/**
 * `undefined` when the proposal is not a rule list (the caller then shows no plain-English view).
 */
export function explainProposal(
  proposal: unknown,
  vocabulary: Vocabulary,
): readonly PlainRule[] | undefined {
  const parsed = proposalSchema.safeParse(proposal);
  if (!parsed.success) {
    return undefined;
  }
  const rules = parsed.data.rules.map((raw) => {
    const described = describedRuleSchema.safeParse(raw);
    if (described.success) {
      const rule = described.data;
      return {
        key: orderKey(rule),
        plain:
          rule.effect === "permit"
            ? describePermit(rule, vocabulary)
            : describeForbid(rule, vocabulary),
      };
    }
    const effect = anyRuleSchema.safeParse(raw);
    if (!effect.success) {
      return undefined;
    }
    const actions = z.object({ actions: z.array(z.string()) }).safeParse(raw);
    return {
      key: orderKey({
        effect: effect.data.effect,
        ...(actions.success ? { actions: actions.data.actions } : {}),
      }),
      plain: {
        effect: effect.data.effect === "permit" ? "allow" : "block",
        kind: "unsupported",
      } satisfies PlainRule,
    };
  });
  if (rules.some((rule) => rule === undefined)) {
    return undefined;
  }
  return rules
    .filter((rule) => rule !== undefined)
    .sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0))
    .map((rule) => rule.plain);
}
