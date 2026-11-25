import type { PolicySet } from "@mcpshield/policy-engine";

/**
 * `tools/list` visibility from the scope (head) of `permit` policies. Only the head is parsed,
 * by a strict grammar; `when`/`unless` conditions are ignored, so a listed tool may still be
 * denied on `tools/call`, where the PDP decides. Listing grants nothing: it is not a security
 * boundary. Anything the grammar does not recognise counts as "no permit" (the tool is hidden).
 *
 *   policy    := annotation* effect "(" principal "," action "," resource ")" …
 *   annotation:= "@" IDENT [ "(" STRING ")" ]
 *   principal := "principal" [ "is" "Agent" | "==" "Agent" "::" STRING ]
 *   action    := "action" [ "==" ACTION | "in" "[" ACTION { "," ACTION } "]" ]
 *   resource  := "resource" [ "is" "Tool" | "==" "Tool" "::" STRING ]
 *   ACTION    := "Action" "::" STRING
 *
 * Strings accept only the `\"` and `\\` escapes; whitespace and `//` comments are skipped.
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
};

const IDENT_START = /[A-Za-z_]/;
const IDENT_PART = /[A-Za-z0-9_]/;
const WHITESPACE = /\s/;

/** Pull tokenizer: stops at the end of the head, so condition syntax is never read. */
class HeadLexer {
  private position = 0;

  public constructor(private readonly source: string) {}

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
  public parseGrant(): Grant | undefined {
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
): (agentId: string) => readonly string[] {
  const grants: Grant[] = [];
  for (const source of Object.values(policies)) {
    const grant = new HeadParser(new HeadLexer(source)).parseGrant();
    if (grant !== undefined) {
      grants.push(grant);
    }
  }
  const sorted = [...new Set(toolNames)].sort(compareCodeUnits);
  return (agentId) =>
    sorted.filter((name) =>
      grants.some(
        (grant) =>
          (grant.agentId === undefined || grant.agentId === agentId) &&
          (grant.toolName === undefined || grant.toolName === name),
      ),
    );
}
