/**
 * Shared Prettier config. Referenced from the root package.json ("prettier" key).
 * Prettier consumes the module's default export, so this file is a documented
 * exception to the no-default-export rule.
 */
const config = {
  printWidth: 100,
  semi: true,
  singleQuote: false,
  trailingComma: "all",
  arrowParens: "always",
  endOfLine: "lf",
};

export default config;
