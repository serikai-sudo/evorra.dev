import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // Workspace packages ship TypeScript source (step 0); Next compiles them.
  transpilePackages: [
    "@mcpshield/audit",
    "@mcpshield/config",
    "@mcpshield/db",
    "@mcpshield/evidence",
    "@mcpshield/identity",
    "@mcpshield/pep",
    "@mcpshield/policy-compiler",
    "@mcpshield/policy-engine",
    "@mcpshield/security-gate",
    "@mcpshield/security-ir",
    "@mcpshield/server-factory",
    "@mcpshield/ui",
  ],
  // Loaded by Node at runtime, not bundled: the Cedar `nodejs` build reads its .wasm next to
  // itself (`__dirname`), and pg has optional native bindings. Both are direct dependencies of
  // this app so Node can resolve them from the build output.
  serverExternalPackages: ["@cedar-policy/cedar-wasm", "pg"],
  // Lint is a dedicated turbo task (`pnpm lint`); do not run it twice.
  eslint: { ignoreDuringBuilds: true },
};

export default nextConfig;
