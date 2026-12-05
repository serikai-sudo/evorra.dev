import { highestRole, ROLE_ORDER, type OperatorRoleName } from "@mcpshield/ui/components/role-chip";

// Type-only, and it has to stay that way: the shell imports `operatorInitials` into the browser
// bundle, and `./operator-accounts` reads the register.
import type { AccountProvider } from "./operator-accounts";

/**
 * Shaping a row of `operator_accounts` into the line the governance screen shows.
 *
 * Pure, and free of anything server-only, because the shell imports the initials for its own
 * footer: one address produces one set of letters wherever it appears.
 *
 * The register stores no display name. Everything readable here is derived from the address, which
 * is the identity every audit record names, so what the screen shows and what the trail records
 * cannot drift apart.
 */

export type OperatorSummary = {
  readonly sub: string;
  /** The local part, title cased. A label, never an identity: `sub` is the identity. */
  readonly displayName: string;
  readonly initials: string;
  /** The strongest role held, which is the one that decides what this operator may do. */
  readonly role: OperatorRoleName;
  readonly roles: readonly OperatorRoleName[];
  /** How the row signs in. The team screen shows it: a Google row holds no second factor. */
  readonly provider: AccountProvider;
  readonly active: boolean;
  readonly createdAt: string;
};

/** One row of `operator_accounts`, as the list query returns it. */
export type OperatorAccountRow = {
  readonly sub: string;
  readonly email: string;
  readonly roles: unknown;
  readonly provider: string;
  readonly active: boolean;
  readonly createdAt: Date;
};

/** Format and control characters would hide or reorder what an operator reads. */
const INVISIBLE = /[\p{Cf}\p{Cc}]/gu;
const PARTS = /[._-]+/u;

/** Two letters from the address, because the register stores no display name. */
export function operatorInitials(address: string): string {
  const local = address.split("@")[0] ?? address;
  const parts = local.split(PARTS).filter((part) => part.length > 0);
  const letters = parts.length >= 2 ? `${parts[0] ?? ""}${parts[1] ?? ""}` : local;
  return letters.slice(0, 2).toUpperCase();
}

/**
 * The local part as a name: `a.serik@bank.example` reads "A Serik".
 *
 * The address is already lower case and NFC composed, enforced by a CHECK and by the token schema,
 * so there is one spelling to title case. An address whose local part is empty keeps the whole
 * address, because showing nothing where a person belongs is worse than showing their address.
 */
export function operatorDisplayName(address: string): string {
  const local = (address.split("@")[0] ?? "").replace(INVISIBLE, "");
  const words = local
    .split(PARTS)
    .filter((part) => part.length > 0)
    .map((part) => `${part.slice(0, 1).toUpperCase()}${part.slice(1)}`);
  return words.length === 0 ? address : words.join(" ");
}

/**
 * A row the screen can render, or `undefined`.
 *
 * `undefined` for a row whose roles this process does not recognise. The column's CHECK keeps it a
 * non-empty subset of the three known roles, so such a row means the database holds a role this
 * build does not know, and guessing a weaker one would be the console deciding what somebody may
 * do. The screen counts what it left out instead.
 */
export function toOperatorSummary(row: OperatorAccountRow): OperatorSummary | undefined {
  const names = Array.isArray(row.roles)
    ? row.roles.filter((role): role is string => typeof role === "string")
    : [];
  const role = highestRole(names);
  if (role === undefined) {
    return undefined;
  }
  const known = names.filter((name): name is OperatorRoleName =>
    (ROLE_ORDER as readonly string[]).includes(name),
  );
  return Object.freeze({
    sub: row.sub,
    displayName: operatorDisplayName(row.email),
    initials: operatorInitials(row.email),
    role,
    roles: Object.freeze(known),
    // Anything but the Google marker reads as a password row, the same stricter reading
    // `findOperatorAccount` makes: a password row has to present a scrypt record, and such a row
    // could not.
    provider: row.provider === "google" ? "google" : "password",
    active: row.active,
    createdAt: row.createdAt.toISOString(),
  });
}

export type OperatorsRead = {
  readonly operators: readonly OperatorSummary[];
  /** Rows whose roles this build does not recognise; named rather than dropped in silence. */
  readonly unreadable: number;
};

export function readOperators(rows: readonly OperatorAccountRow[]): OperatorsRead {
  const operators: OperatorSummary[] = [];
  let unreadable = 0;
  for (const row of rows) {
    const summary = toOperatorSummary(row);
    if (summary === undefined) {
      unreadable += 1;
    } else {
      operators.push(summary);
    }
  }
  return { operators: Object.freeze(operators), unreadable };
}
