import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // Workspace packages ship TypeScript source (step 0); Next compiles them.
  transpilePackages: ["@mcpshield/config", "@mcpshield/ui"],
  // Lint is a dedicated turbo task (`pnpm lint`); do not run it twice.
  eslint: { ignoreDuringBuilds: true },
};

export default nextConfig;
