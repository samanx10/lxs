import { PublicShell } from "@/components/AuthForm";
import { LandingCtas, LandingNav } from "@/components/landing-actions";

export default function LandingPage() {
  return (
    <PublicShell nav={<LandingNav />} footer="A focused workspace for your security signals.">
      <section className="flex flex-col items-start gap-4 py-16 sm:my-auto lg:py-24">
        <h1 className="m-0 max-w-[20ch] text-3xl font-semibold lg:text-4xl tracking-[-0.01em] text-balance">
          See threats before they reach what matters.
        </h1>
        <p className="m-0 max-w-[60ch] text-lg text-pretty text-muted-foreground">
          Deploy believable decoys, detect targeted activity, and investigate it from one clear
          dashboard.
        </p>
        <LandingCtas />
      </section>
    </PublicShell>
  );
}
