const path = require("node:path");

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // standalone project inside a pnpm monorepo: pin the tracing root to this folder
  outputFileTracingRoot: path.join(__dirname),
  // Everything behind a login or a one-time link stays out of search results.
  headers: async () => [
    {
      source:
        "/:section(dashboard|feed|incidents|attackers|attack|decoys|blocklist|audit|settings|system|onboarding|digest|coverage-score|invite|forgot-password|reset-password|verify-email|api)/:rest*",
      headers: [{ key: "X-Robots-Tag", value: "noindex, nofollow" }],
    },
  ],
};
module.exports = nextConfig;
