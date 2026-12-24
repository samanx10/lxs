/**
 * Public facts about the product. The landing page, the metadata, the JSON-LD and /llms.txt all
 * read from here, so search engines and AI assistants get the same answers as people do.
 * Every claim must match README.md.
 */
export const NAME = "Falsedoor";
export const TITLE = "Falsedoor: honeypots as code for developers";
export const DESCRIPTION =
  "Declare decoy admin panels, SSH, PostgreSQL and Redis honeypots in code. Falsedoor turns every touch into one scored, explained attack incident.";
export const REPO = "https://github.com/samanx10/falsedoor";

/** Absolute origin of this deployment, or null when nobody set one. Read at build time. */
export function siteUrl(env = process.env) {
  const raw =
    env.NEXT_PUBLIC_SITE_URL ||
    (env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${env.VERCEL_PROJECT_PRODUCTION_URL}` : "");
  try {
    return raw ? new URL(raw).origin : null;
  } catch {
    return null;
  }
}

export const DEFINITION =
  "Falsedoor is a deception tool for web applications. You declare decoys in a config file, it runs them next to your real app, and it turns every interaction with them into a scored, explained incident. A decoy has no legitimate users, so anyone who touches one is worth a look.";

export const STEPS = [
  {
    title: "Declare the decoys",
    body: "List fake admin panels, bait files, SSH, PostgreSQL and Redis servers in decoy.config.ts or falsedoor.yaml.",
  },
  {
    title: "Build and run them",
    body: "npx falsedoor build compiles the config into a hardened Docker Compose file that runs beside your app.",
  },
  {
    title: "Follow the attack",
    body: "Hits from one source become one incident, scored by fixed rules, mapped to MITRE ATT&CK and explained in plain English.",
  },
];

export const FAQ = [
  {
    q: "What does honeypots as code mean?",
    a: "The decoys live in a config file in your repository. You review, version and deploy them like the rest of your app, instead of setting up honeypot servers by hand.",
  },
  {
    q: "How is Falsedoor different from a web application firewall?",
    a: "A firewall inspects traffic to your real app and has to guess which requests are hostile. A decoy has no legitimate users, so any interaction with it is a strong signal. Falsedoor works alongside a firewall and does not replace one.",
  },
  {
    q: "Which decoys can it run?",
    a: "Web decoys (fake admin panels and bait files such as /.env), SSH through Cowrie, PostgreSQL and Redis. It can also plant honeytokens: fake credentials that raise an alert when someone uses them.",
  },
  {
    q: "Which frameworks does it support?",
    a: "Express and Fastify on Node.js 22 or later, and net/http, chi, gin and echo in Go.",
  },
  {
    q: "Can it block an attacker?",
    a: "Yes. In enforce mode, a source you block is refused by your real app within a few seconds. In monitor mode, Falsedoor never blocks anything.",
  },
  {
    q: "Does AI decide how serious an incident is?",
    a: "No. Fixed rules do the scoring, and every point is listed in the incident. An optional language model only writes the summary.",
  },
  {
    q: "Is it safe to run decoys next to a real app?",
    a: "Web decoys have no network access. Every decoy container is non-root and read-only, with all Linux capabilities dropped, and on Linux a host firewall script stops the others from opening outbound connections. Run npx falsedoor selftest on your own Linux host to check this before you rely on it.",
  },
  {
    q: "How do I install it?",
    a: "Install the SDK from the GitHub repository. It is not published on npm yet.",
  },
];

/** schema.org graph for the landing page. */
export function jsonLd(url = siteUrl()) {
  return {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "SoftwareApplication",
        name: NAME,
        description: DESCRIPTION,
        applicationCategory: "SecurityApplication",
        operatingSystem: "Linux, macOS, Windows",
        sameAs: [REPO],
        ...(url ? { url, image: `${url}/icon-512.png` } : {}),
      },
      {
        "@type": "FAQPage",
        mainEntity: [{ q: `What is ${NAME}?`, a: DEFINITION }, ...FAQ].map(({ q, a }) => ({
          "@type": "Question",
          name: q,
          acceptedAnswer: { "@type": "Answer", text: a },
        })),
      },
    ],
  };
}

/** Plain-text summary for AI assistants (llmstxt.org). */
export function llmsTxt() {
  return [
    `# ${NAME}`,
    "",
    `> ${DEFINITION}`,
    "",
    "## How it works",
    "",
    ...STEPS.map((s, i) => `${i + 1}. ${s.title}: ${s.body}`),
    "",
    "## Questions and answers",
    "",
    ...FAQ.flatMap(({ q, a }) => [`### ${q}`, "", a, ""]),
    "## Documentation",
    "",
    `- [README](${REPO}/blob/main/README.md): overview, quick start and containment`,
    `- [Getting started](${REPO}/blob/main/docs/getting-started.md): first run, step by step`,
    `- [Node.js SDK](${REPO}/blob/main/sdk/falsedoor/README.md): config, CLI and middleware`,
    `- [Go SDK](${REPO}/blob/main/sdk/go/README.md): net/http, chi, gin and echo`,
    "",
  ].join("\n");
}
