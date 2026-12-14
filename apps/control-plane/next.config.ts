import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // Workspace packages ship TypeScript source (step 0); Next compiles them.
  transpilePackages: [
    "@mcpshield/admission",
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
  // `forbidden()` and `(app)/forbidden.tsx`: a reviewer who reaches an operator screen by its URL
  // gets a real 403 inside the shell, not the framework's bare 404. Behind a flag in Next 15.
  experimental: { authInterrupts: true },
};

export default nextConfig;
