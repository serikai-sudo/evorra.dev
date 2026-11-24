// Root ESLint flat config. Applies to every workspace without its own
// eslint.config.js (ESLint 9 resolves the config upwards from cwd).
// The only source of rules is @mcpshield/config.
import { baseConfig } from "@mcpshield/config/eslint";

export default baseConfig;
