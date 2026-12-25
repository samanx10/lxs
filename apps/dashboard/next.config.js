const path = require("node:path");

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // images/dashboard.Dockerfile sets this; `npm start` keeps using the normal build.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,
  // standalone project inside a pnpm monorepo: pin the tracing root to this folder
  outputFileTracingRoot: path.join(__dirname),
  headers: async () => [
    {
      source: "/:path*",
      headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        {
          key: "Content-Security-Policy",
          value: "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'",
        },
        { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
        { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
      ],
    },
    // Everything behind a login or a one-time link stays out of search results.
    {
      source:
        "/:section(dashboard|feed|incidents|attackers|attack|decoys|blocklist|audit|settings|system|onboarding|digest|coverage-score|invite|forgot-password|reset-password|verify-email|api)/:rest*",
      headers: [{ key: "X-Robots-Tag", value: "noindex, nofollow" }],
    },
  ],
};
module.exports = nextConfig;
