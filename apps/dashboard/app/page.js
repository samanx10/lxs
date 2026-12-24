import { PublicShell } from "@/components/AuthForm";
import { LandingCtas, LandingNav } from "@/components/landing-actions";
import { DEFINITION, FAQ, jsonLd, REPO, STEPS, siteUrl } from "@/lib/site";

export const metadata = siteUrl() ? { alternates: { canonical: "/" } } : {};

const h2 = "m-0 text-xl font-semibold tracking-[-0.01em] text-balance";
const body = "m-0 text-base text-pretty text-muted-foreground";

export default function LandingPage() {
  return (
    <PublicShell
      nav={<LandingNav />}
      footer={
        <a className="underline-offset-4 hover:text-foreground hover:underline" href={REPO}>
          Falsedoor on GitHub
        </a>
      }
    >
      <script
        type="application/ld+json"
        // biome-ignore lint/security/noDangerouslySetInnerHtml: our own constants, with "<" escaped
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd()).replace(/</g, "\\u003c") }}
      />
      <section className="flex flex-col items-start gap-4 py-16 lg:py-24">
        <p className="m-0 text-sm font-medium text-primary">Honeypots as code</p>
        <h1 className="m-0 max-w-[20ch] text-3xl font-semibold lg:text-4xl tracking-[-0.01em] text-balance">
          Catch intruders at a door that isn’t real.
        </h1>
        <p className="m-0 max-w-[60ch] text-lg text-pretty text-muted-foreground">
          Put believable decoys beside your app. Anyone who tries one shows up on your dashboard as
          a single, explained incident.
        </p>
        <LandingCtas />
      </section>

      <section className="flex flex-col gap-3 border-t border-border py-12">
        <h2 className={h2}>What is Falsedoor?</h2>
        <p className={`${body} max-w-[65ch]`}>{DEFINITION}</p>
      </section>

      <section className="flex flex-col gap-6 border-t border-border py-12">
        <h2 className={h2}>How it works</h2>
        <ol className="m-0 grid list-none gap-8 p-0 md:grid-cols-3">
          {STEPS.map((s, i) => (
            <li key={s.title} className="flex flex-col gap-2">
              <h3 className="m-0 text-base font-medium">
                <span className="mr-2 text-primary tabular-nums">{i + 1}</span>
                {s.title}
              </h3>
              <p className={body}>{s.body}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="flex flex-col gap-6 border-t border-border py-12">
        <h2 className={h2}>Questions</h2>
        <div className="grid gap-x-12 gap-y-8 md:grid-cols-2">
          {FAQ.map((f) => (
            <div key={f.q} className="flex flex-col gap-2">
              <h3 className="m-0 text-base font-medium text-balance">{f.q}</h3>
              <p className={body}>{f.a}</p>
            </div>
          ))}
        </div>
      </section>
    </PublicShell>
  );
}
