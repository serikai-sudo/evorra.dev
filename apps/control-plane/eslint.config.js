import { baseConfig } from "@mcpshield/config/eslint";
import nextPlugin from "@next/eslint-plugin-next";
import reactHooks from "eslint-plugin-react-hooks";
import { defineConfig } from "eslint/config";

export default defineConfig(
  baseConfig,
  reactHooks.configs.flat.recommended,
  {
    plugins: { "@next/next": nextPlugin },
    rules: {
      ...nextPlugin.configs.recommended.rules,
      ...nextPlugin.configs["core-web-vitals"].rules,
    },
  },
  {
    // App Router folders follow the framework's naming: dynamic segments (`[id]`), route groups
    // and private folders. Everything else in `src` and `e2e` stays kebab-case.
    rules: {
      "check-file/folder-naming-convention": [
        "error",
        {
          "src/app/**/": "NEXT_JS_APP_ROUTER_CASE",
          "src/!(app)/**/": "KEBAB_CASE",
          "e2e/**/": "KEBAB_CASE",
        },
      ],
    },
  },
);
