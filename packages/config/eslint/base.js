import js from "@eslint/js";
import { defineConfig } from "eslint/config";
import prettier from "eslint-config-prettier";
import checkFile from "eslint-plugin-check-file";
import globals from "globals";
import tseslint from "typescript-eslint";

const DEFAULT_EXPORT_MESSAGE =
  "Use named exports. Default exports are allowed only where a framework requires them (see CLAUDE.md).";

/**
 * Files where a framework or tool requires a default export.
 * Keep this list minimal; every entry must be justified in CLAUDE.md.
 */
export const frameworkDefaultExportFiles = [
  "**/eslint.config.js",
  "**/*.config.{js,mjs,cjs,ts,mts}",
  "**/prettier/index.js",
  // `forbidden` is the file Next renders for `forbidden()` (behind `experimental.authInterrupts`).
  "**/src/app/**/{page,layout,loading,error,not-found,forbidden,template,default,global-error}.tsx",
  // Playwright loads `globalSetup` by path and calls its default export.
  "**/e2e/global-setup.ts",
];

export const ignoredPaths = [
  "**/node_modules/**",
  "**/dist/**",
  "**/.next/**",
  "**/.turbo/**",
  "**/coverage/**",
  "**/playwright-report/**",
  "**/test-results/**",
  "**/migrations/**",
  "**/next-env.d.ts",
];

export const baseConfig = defineConfig(
  { ignores: ignoredPaths },
  js.configs.recommended,
  tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "module",
      globals: { ...globals.node },
      parserOptions: {
        projectService: true,
        tsconfigRootDir: process.cwd(),
      },
    },
    linterOptions: {
      reportUnusedDisableDirectives: "error",
    },
    plugins: {
      "check-file": checkFile,
    },
    rules: {
      // Type safety: `any` is banned everywhere, including via unsafe flows.
      "@typescript-eslint/no-explicit-any": [
        "error",
        { fixToUnknown: false, ignoreRestArgs: false },
      ],
      "@typescript-eslint/no-unsafe-argument": "error",
      "@typescript-eslint/no-unsafe-assignment": "error",
      "@typescript-eslint/no-unsafe-call": "error",
      "@typescript-eslint/no-unsafe-member-access": "error",
      "@typescript-eslint/no-unsafe-return": "error",
      // NestJS modules are empty classes carrying a decorator.
      "@typescript-eslint/no-extraneous-class": ["error", { allowWithDecorator: true }],

      // Production code logs through structured loggers only.
      "no-console": "error",
      eqeqeq: ["error", "always"],

      // Named exports only.
      "no-restricted-syntax": [
        "error",
        { selector: "ExportDefaultDeclaration", message: DEFAULT_EXPORT_MESSAGE },
        {
          selector: "ExportNamedDeclaration > ExportSpecifier[exported.name='default']",
          message: DEFAULT_EXPORT_MESSAGE,
        },
      ],

      // kebab-case file and folder names.
      "check-file/filename-naming-convention": [
        "error",
        { "**/*.{js,mjs,cjs,ts,mts,cts,tsx,jsx}": "KEBAB_CASE" },
        { ignoreMiddleExtensions: true },
      ],
      "check-file/folder-naming-convention": [
        "error",
        { "{src,e2e,eslint,prettier}/**/": "KEBAB_CASE" },
      ],
    },
  },
  {
    files: ["**/*.{js,mjs,cjs}"],
    extends: [tseslint.configs.disableTypeChecked],
  },
  {
    files: frameworkDefaultExportFiles,
    rules: { "no-restricted-syntax": "off" },
  },
  prettier,
);
