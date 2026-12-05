/**
 * What the public pages say about getting an account.
 *
 * Production runs in operator mode: `AUTH_PUBLIC_SIGNUP` is unset, `/signin/signup` is a 404 and
 * the sign-in page says "Operator accounts only. There is no self service here." That is true, and
 * on its own it is a dead end: it tells somebody they cannot sign up and not what to do instead.
 * The mechanism it points at exists end to end already, in `invite-link.ts` and the claim page, and
 * until now it was written down nowhere a visitor could read.
 *
 * The copy lives here rather than inline because two pages render it and those two pages share no
 * component at all: `/` and `/docs` carry their own header, their own footer and their own copy of
 * `TEXT_LINK`. Same reason as `invite-view.ts` and `claim-view.ts`, which hold the words for the
 * screens that do this work from the inside.
 */

export type AccessStep = {
  readonly n: string;
  /** The action, as the heading of a card. */
  readonly title: string;
  /** What that action involves. */
  readonly body: string;
};

export type AccessQuestion = { readonly q: string; readonly a: string };

export const ACCESS_HEADING = "Getting access";

export const ACCESS_LEAD =
  "There is no self sign-up. Every operator is vouched for by an admin, so the people who change " +
  "a bank's access policy are always known.";

/**
 * Four steps, in the order they happen to the person reading them. The title of each is its own
 * first sentence, so nothing here is a paraphrase; `access-view.test.ts` reassembles each pair and
 * checks it against the sentence it was split from.
 */
export const ACCESS_STEPS: readonly AccessStep[] = Object.freeze([
  Object.freeze({
    n: "01",
    title: "An admin invites you",
    body:
      "An admin enters your work email and a role, and gives you a one-time link. They never see " +
      "your password or your authenticator.",
  }),
  Object.freeze({
    n: "02",
    title: "Claim your link",
    body:
      "Open the link, choose your own password, and scan the code into an authenticator app on " +
      "your phone.",
  }),
  Object.freeze({
    n: "03",
    title: "Sign in",
    body:
      "Email, your password, and the six-digit code from the app. That is the second factor, and " +
      "you are in.",
  }),
  Object.freeze({
    n: "04",
    title: "Start working",
    body:
      "Write a rule, watch it compile and get attacked, and open the signed evidence your " +
      "regulator can verify.",
  }),
]);

export const ACCESS_FAQ: readonly AccessQuestion[] = Object.freeze([
  Object.freeze({
    q: "How do I create an account?",
    a:
      "You do not create one yourself. Accounts are invite-only, so ask an admin on your team to " +
      "send you a one-time link.",
  }),
  Object.freeze({
    q: "What is the six-digit code?",
    a:
      "A time-based code from an authenticator app such as Google Authenticator or 1Password. It " +
      "changes every 30 seconds and is your second factor.",
  }),
  Object.freeze({
    q: "I lost my invite link.",
    a:
      "A link is one-time and is never shown twice. Ask an admin to withdraw the old invitation " +
      "and send a fresh one.",
  }),
  Object.freeze({
    q: "Who can make me an admin?",
    a:
      "No single person. One admin proposes it and a second approves, so admin always needs four " +
      "eyes, and the change is written to the signed audit chain.",
  }),
  Object.freeze({
    q: "What roles are there?",
    a:
      "Reviewer reads the register and the reports. Operator proposes and approves policy " +
      "versions. Admin manages the team.",
  }),
  Object.freeze({
    q: "Are my secrets safe during setup?",
    a:
      "Yes. Your password and authenticator seed are never visible to the admin who invites you. " +
      "You set them yourself, from your own device.",
  }),
]);

export const ADMIN_HEADING = "For admins: how to invite someone";

export const ADMIN_LEAD =
  "evorra does not send email. There is no mail server inside an air-gapped bank, so you hand the " +
  "link over yourself, through a channel you already trust.";

export const ADMIN_STEPS: readonly AccessStep[] = Object.freeze([
  Object.freeze({
    n: "01",
    title: "Open the invite form",
    body:
      "On the Team screen, enter the person's work email and pick a role, reviewer or operator. " +
      "Admin is never invited this way, it is granted later by two admins.",
  }),
  Object.freeze({
    n: "02",
    title: "Copy the one-time link",
    body:
      "evorra generates it and shows it once, on your screen. It is never stored in readable form " +
      "and never shown again.",
  }),
  Object.freeze({
    n: "03",
    title: "Hand it over yourself",
    body:
      "Send the link to the person through your own trusted channel: an internal messenger, in " +
      "person, or corporate mail outside the contour. They claim it, set their own password and " +
      "authenticator, and the account appears in the register.",
  }),
]);

export const FIRST_ADMIN_HEADING = "Where the first admin comes from";

/**
 * The one thing the four steps above presuppose and never state: who the first admin is.
 *
 * Every path in this block begins "ask an admin", which leaves the chain without a first link, and
 * the question a reader has next is which service they register with. The answer is none, and that
 * is worth saying rather than implying. How the account is actually made at install time belongs in
 * `DEPLOY.md`, where somebody running an install is already looking; a public page naming a command
 * or an environment variable would be speaking to the wrong person, which is the rule
 * `e2e/public.spec.ts` states for the auth pages.
 */
export const FIRST_ADMIN_BODY: readonly string[] = Object.freeze([
  "Nobody registers with anything. There is no sign-up server and no outside identity provider: " +
    "evorra runs inside your own network, and the operator register is a table in your own " +
    "database. The first admin account is created on the server when the platform is installed, " +
    "by whoever deploys it, and that person sets their own password and authenticator at the same " +
    "time. Every account after it descends from that one by invitation.",
  "The six-digit code is computed on your phone from a key and the clock, with no network. That is " +
    "what lets a second factor work inside an air-gapped bank.",
]);

export const ADMIN_FAQ: readonly AccessQuestion[] = Object.freeze([
  Object.freeze({
    q: "Does evorra email the invitation?",
    a:
      "No. The platform runs air-gapped, with no mail server, so it never sends anything out. The " +
      "admin copies the one-time link from the screen and delivers it personally.",
  }),
  Object.freeze({
    q: "Where do I get my invite link?",
    a:
      "From the admin who invited you, over whatever channel your team uses. If you did not " +
      "receive one, ask them to generate it on the Team screen.",
  }),
]);
