import type { PolicySet } from "@mcpshield/policy-engine";

/**
 * `tools/list` visibility from `permit` policies: the scope (head) by a strict grammar, plus the
 * labels a `when` clause requires. When the body of a `when` clause is a top-level conjunction
 * (no `||` at depth 0), its atoms `principal.labels.contains("L")` and
 * `principal.labels.containsAll(["L", …])` are required labels: without them that permit can
 * never apply, so hiding the tool is sound. Every other atom, every `unless` clause and every
 * top-level disjunction is ignored (over-approximation): a listed tool may still be denied on
 * `tools/call`, where the PDP decides. Listing grants nothing: it is not a security boundary.
 * Anything the grammar does not recognise, in the head or in a condition body, counts as
 * "no permit" (the tool is hidden).
 *
 *   policy    := annotation* effect "(" principal "," action "," resource ")" …
 *   annotation:= "@" IDENT [ "(" STRING ")" ]
 *   principal := "principal" [ "is" "Agent" | "==" "Agent" "::" STRING ]
 *   action    := "action" [ "==" ACTION | "in" "[" ACTION { "," ACTION } "]" ]
 *   resource  := "resource" [ "is" "Tool" | "==" "Tool" "::" STRING ]
 *   ACTION    := "Action" "::" STRING
 *
 * Strings accept only the `\"` and `\\` escapes; whitespace and `//` comments are skipped.
 *
 *   conditions:= { ("when" | "unless") "{" BALANCED "}" } ";"
 */

type Token =
  | { readonly kind: "ident"; readonly value: string }
  | { readonly kind: "string"; readonly value: string }
  | { readonly kind: "punct"; readonly value: "(" | ")" | "," | "[" | "]" | "@" | "::" | "==" };

type Grant = {
  /** `undefined`: every agent. */
  readonly agentId: string | undefined;
  /** `undefined`: every tool of the vocabulary. */
  readonly toolName: string | undefined;
  /** Labels the agent must carry for this permit to be able to apply. */
  readonly requiredLabels: readonly string[];
};

const IDENT_START = /[A-Za-z_]/;
const IDENT_PART = /[A-Za-z0-9_]/;
const WHITESPACE = /\s/;

/** Pull tokenizer: stops at the end of the head, so condition syntax is never read. */
class HeadLexer {
  private position = 0;

  public constructor(private readonly source: string) {}

  /** Offset just after the last token returned. */
  public get offset(): number {
    return this.position;
  }

  /** `undefined`: end of input or a character outside the head grammar. */
  public next(): Token | undefined {
    this.skipTrivia();
    const char = this.source[this.position];
    if (char === undefined) {
      return undefined;
    }
    if (char === '"') {
      return this.readString();
    }
    if (IDENT_START.test(char)) {
      const start = this.position;
      while (IDENT_PART.test(this.source[this.position] ?? "")) {
        this.position += 1;
      }
      return { kind: "ident", value: this.source.slice(start, this.position) };
    }
    const pair = this.source.slice(this.position, this.position + 2);
    if (pair === "::" || pair === "==") {
      this.position += 2;
      return { kind: "punct", value: pair };
    }
    if (
      char === "(" ||
      char === ")" ||
      char === "," ||
      char === "[" ||
      char === "]" ||
      char === "@"
    ) {
      this.position += 1;
      return { kind: "punct", value: char };
    }
    return undefined;
  }

  private skipTrivia(): void {
    for (;;) {
      const char = this.source[this.position];
      if (char !== undefined && WHITESPACE.test(char)) {
        this.position += 1;
      } else if (this.source.startsWith("//", this.position)) {
        const end = this.source.indexOf("\n", this.position);
        this.position = end === -1 ? this.source.length : end + 1;
      } else {
        return;
      }
    }
  }

  private readString(): Token | undefined {
    let value = "";
    this.position += 1;
    for (;;) {
      const char = this.source[this.position];
      if (char === undefined) {
        return undefined;
      }
      this.position += 1;
      if (char === '"') {
        return { kind: "string", value };
      }
      if (char === "\\") {
        const escaped = this.source[this.position];
        if (escaped !== '"' && escaped !== "\\") {
          return undefined;
        }
        value += escaped;
        this.position += 1;
      } else {
        value += char;
      }
    }
  }
}

class HeadParser {
  private lookahead: Token | undefined;

  public constructor(private readonly lexer: HeadLexer) {
    this.lookahead = lexer.next();
  }

  /** The grant of a `permit … invokeTool …` head; `undefined` for anything else. */
  public parseGrant(): Omit<Grant, "requiredLabels"> | undefined {
    while (this.isPunct("@")) {
      this.advance();
      if (this.ident() === undefined) {
        return undefined;
      }
      if (this.isPunct("(")) {
        this.advance();
        if (this.string() === undefined || !this.expectPunct(")")) {
          return undefined;
        }
      }
    }
    if (!this.expectIdent("permit") || !this.expectPunct("(")) {
      return undefined;
    }
    const principal = this.parseScope("principal", "Agent");
    if (principal === undefined || !this.expectPunct(",")) {
      return undefined;
    }
    if (!this.parseInvokeToolAction() || !this.expectPunct(",")) {
      return undefined;
    }
    const resource = this.parseScope("resource", "Tool");
    if (resource === undefined || !this.isPunct(")")) {
      return undefined;
    }
    return { agentId: principal.id, toolName: resource.id };
  }

  /** `variable [is Type | == Type::"id"]`; `{ id: undefined }` means unconstrained. */
  private parseScope(
    variable: "principal" | "resource",
    entityType: "Agent" | "Tool",
  ): { readonly id: string | undefined } | undefined {
    if (!this.expectIdent(variable)) {
      return undefined;
    }
    if (this.isIdent("is")) {
      this.advance();
      return this.expectIdent(entityType) ? { id: undefined } : undefined;
    }
    if (this.isPunct("==")) {
      this.advance();
      const id = this.entityId(entityType);
      return id === undefined ? undefined : { id };
    }
    return { id: undefined };
  }

  private parseInvokeToolAction(): boolean {
    if (!this.expectIdent("action")) {
      return false;
    }
    if (this.isPunct("==")) {
      this.advance();
      return this.entityId("Action") === "invokeTool";
    }
    if (this.isIdent("in")) {
      this.advance();
      if (!this.expectPunct("[")) {
        return false;
      }
      let matches = false;
      for (;;) {
        const id = this.entityId("Action");
        if (id === undefined) {
          return false;
        }
        matches ||= id === "invokeTool";
        if (this.isPunct("]")) {
          this.advance();
          return matches;
        }
        if (!this.expectPunct(",")) {
          return false;
        }
      }
    }
    return true;
  }

  private entityId(entityType: string): string | undefined {
    if (!this.expectIdent(entityType) || !this.expectPunct("::")) {
      return undefined;
    }
    return this.string();
  }

  private advance(): void {
    this.lookahead = this.lexer.next();
  }

  private isPunct(value: string): boolean {
    return this.lookahead?.kind === "punct" && this.lookahead.value === value;
  }

  private isIdent(value: string): boolean {
    return this.lookahead?.kind === "ident" && this.lookahead.value === value;
  }

  private expectPunct(value: string): boolean {
    const matches = this.isPunct(value);
    if (matches) {
      this.advance();
    }
    return matches;
  }

  private expectIdent(value: string): boolean {
    const matches = this.isIdent(value);
    if (matches) {
      this.advance();
    }
    return matches;
  }

  private ident(): string | undefined {
    const token = this.lookahead;
    if (token?.kind !== "ident") {
      return undefined;
    }
    this.advance();
    return token.value;
  }

  private string(): string | undefined {
    const token = this.lookahead;
    if (token?.kind !== "string") {
      return undefined;
    }
    this.advance();
    return token.value;
  }
}

// --- Conditions ---------------------------------------------------------------------------

type BodyToken =
  | { readonly kind: "ident"; readonly value: string }
  | { readonly kind: "string"; readonly value: string | undefined }
  | { readonly kind: "punct"; readonly value: string };

const TWO_CHAR_PUNCT = new Set(["&&", "||", "==", "!=", "<=", ">=", "::"]);
const OPENERS: Readonly<Record<string, string>> = { "(": ")", "[": "]", "{": "}" };

/**
 * Tokens of one condition body, from `start` (just after its `{`) to the matching `}`.
 * `string` values are `undefined` when they use escapes other than `\"` and `\\`.
 */
function scanBody(
  source: string,
  start: number,
): { readonly tokens: BodyToken[]; readonly depths: number[]; readonly end: number } | undefined {
  const tokens: BodyToken[] = [];
  const depths: number[] = [];
  const stack: string[] = [];
  let position = start;
  while (position < source.length) {
    const char = source.charAt(position);
    if (WHITESPACE.test(char)) {
      position += 1;
      continue;
    }
    if (source.startsWith("//", position)) {
      const end = source.indexOf("\n", position);
      position = end === -1 ? source.length : end + 1;
      continue;
    }
    if (char === '"') {
      let value: string | undefined = "";
      position += 1;
      for (;;) {
        const current = source.charAt(position);
        if (current === "") {
          return undefined;
        }
        position += 1;
        if (current === '"') {
          break;
        }
        if (current === "\\") {
          const escaped = source.charAt(position);
          if (escaped === "") {
            return undefined;
          }
          position += 1;
          value =
            value !== undefined && (escaped === '"' || escaped === "\\")
              ? `${value}${escaped}`
              : undefined;
          continue;
        }
        value = value === undefined ? undefined : `${value}${current}`;
      }
      tokens.push({ kind: "string", value });
      depths.push(stack.length);
      continue;
    }
    if (IDENT_START.test(char)) {
      let end = position;
      while (IDENT_PART.test(source.charAt(end))) {
        end += 1;
      }
      tokens.push({ kind: "ident", value: source.slice(position, end) });
      depths.push(stack.length);
      position = end;
      continue;
    }
    if (char === "}" && stack.length === 0) {
      return { tokens, depths, end: position + 1 };
    }
    const closer = OPENERS[char];
    if (closer !== undefined) {
      tokens.push({ kind: "punct", value: char });
      depths.push(stack.length);
      stack.push(closer);
      position += 1;
      continue;
    }
    if (char === ")" || char === "]" || char === "}") {
      if (stack.pop() !== char) {
        return undefined;
      }
      tokens.push({ kind: "punct", value: char });
      depths.push(stack.length);
      position += 1;
      continue;
    }
    const pair = source.slice(position, position + 2);
    const value = TWO_CHAR_PUNCT.has(pair) ? pair : char;
    tokens.push({ kind: "punct", value });
    depths.push(stack.length);
    position += value.length;
  }
  return undefined;
}

function isIdentToken(token: BodyToken | undefined, value: string): boolean {
  return token?.kind === "ident" && token.value === value;
}

function isPunctToken(token: BodyToken | undefined, value: string): boolean {
  return token?.kind === "punct" && token.value === value;
}

/** `principal.labels.contains("L")` -> ["L"]; `….containsAll(["L", …])` -> [...]; else []. */
function labelAtom(atom: readonly BodyToken[]): readonly string[] {
  if (
    !isIdentToken(atom[0], "principal") ||
    !isPunctToken(atom[1], ".") ||
    !isIdentToken(atom[2], "labels") ||
    !isPunctToken(atom[3], ".") ||
    !isPunctToken(atom[5], "(") ||
    !isPunctToken(atom.at(-1), ")")
  ) {
    return [];
  }
  const inner = atom.slice(6, -1);
  const stringValue = (token: BodyToken | undefined): string | undefined =>
    token?.kind === "string" ? token.value : undefined;
  if (isIdentToken(atom[4], "contains") && inner.length === 1) {
    const label = stringValue(inner[0]);
    return label === undefined ? [] : [label];
  }
  if (
    isIdentToken(atom[4], "containsAll") &&
    isPunctToken(inner[0], "[") &&
    isPunctToken(inner.at(-1), "]")
  ) {
    const items = inner.slice(1, -1);
    const labels: string[] = [];
    for (let index = 0; index < items.length; index += 1) {
      if (index % 2 === 1) {
        if (!isPunctToken(items[index], ",")) {
          return [];
        }
        continue;
      }
      const label = stringValue(items[index]);
      if (label === undefined) {
        return [];
      }
      labels.push(label);
    }
    return labels;
  }
  return [];
}

/**
 * Labels required by one `when` body; none unless it is a plain top-level conjunction. `||`
 * splits it, and `if … then … else` binds looser than `&&` in Cedar, so an `&&` at depth 0 may
 * belong to one branch only: both disable label extraction.
 */
function requiredLabelsOf(tokens: readonly BodyToken[], depths: readonly number[]): string[] {
  const loosening = (token: BodyToken) =>
    isPunctToken(token, "||") ||
    isIdentToken(token, "if") ||
    isIdentToken(token, "then") ||
    isIdentToken(token, "else");
  if (tokens.some((token, index) => depths[index] === 0 && loosening(token))) {
    return [];
  }
  const labels: string[] = [];
  let atom: BodyToken[] = [];
  const flush = () => {
    labels.push(...labelAtom(atom));
    atom = [];
  };
  tokens.forEach((token, index) => {
    if (depths[index] === 0 && isPunctToken(token, "&&")) {
      flush();
    } else {
      atom.push(token);
    }
  });
  flush();
  return labels;
}

/** Condition clauses after the head; `undefined` if they cannot be parsed. */
/** Skips whitespace and `//` comments. */
function skipTrivia(source: string, start: number): number {
  let position = start;
  for (;;) {
    if (source.startsWith("//", position)) {
      const end = source.indexOf("\n", position);
      position = end === -1 ? source.length : end + 1;
    } else if (WHITESPACE.test(source.charAt(position))) {
      position += 1;
    } else {
      return position;
    }
  }
}

function scanConditions(source: string, start: number): readonly string[] | undefined {
  const labels: string[] = [];
  let position = start;
  for (;;) {
    position = skipTrivia(source, position);
    if (source.charAt(position) === ";") {
      return labels;
    }
    const keyword = /^(when|unless)(?![A-Za-z0-9_])/.exec(source.slice(position));
    if (keyword === null) {
      return undefined;
    }
    position = skipTrivia(source, position + keyword[0].length);
    if (source.charAt(position) !== "{") {
      return undefined;
    }
    const body = scanBody(source, position + 1);
    if (body === undefined) {
      return undefined;
    }
    if (keyword[1] === "when") {
      labels.push(...requiredLabelsOf(body.tokens, body.depths));
    }
    position = body.end;
  }
}

function parsePermit(source: string): Grant | undefined {
  const lexer = new HeadLexer(source);
  const head = new HeadParser(lexer).parseGrant();
  if (head === undefined) {
    return undefined;
  }
  const requiredLabels = scanConditions(source, lexer.offset);
  return requiredLabels === undefined ? undefined : { ...head, requiredLabels };
}

function compareCodeUnits(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

/**
 * Precomputes, from a fixed policy set, which vocabulary tools each agent may see.
 * Pure: the result depends only on the arguments.
 */
export function buildToolVisibility(
  policies: PolicySet,
  toolNames: readonly string[],
): (agent: { readonly id: string; readonly labels: readonly string[] }) => readonly string[] {
  const grants: Grant[] = [];
  for (const source of Object.values(policies)) {
    const grant = parsePermit(source);
    if (grant !== undefined) {
      grants.push(grant);
    }
  }
  const sorted = [...new Set(toolNames)].sort(compareCodeUnits);
  return (agent) => {
    const labels = new Set(agent.labels);
    return sorted.filter((name) =>
      grants.some(
        (grant) =>
          (grant.agentId === undefined || grant.agentId === agent.id) &&
          (grant.toolName === undefined || grant.toolName === name) &&
          grant.requiredLabels.every((label) => labels.has(label)),
      ),
    );
  };
}
