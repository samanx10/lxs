import Link from "next/link";
import { FalsedoorMark } from "@/components/brand";
import { Button } from "@/components/ui/button";

export const metadata = { title: "Page not found", robots: { index: false } };

export default function NotFound() {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-[420px] flex-col items-start justify-center gap-4 px-6">
      <FalsedoorMark className="size-8 text-primary" />
      <h1 className="m-0 text-2xl font-semibold tracking-[-0.01em]">Page not found</h1>
      <p className="m-0 text-base text-muted-foreground">
        The link may be old, or the address has a typo.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button render={<Link href="/dashboard" />} nativeButton={false}>
          Open the dashboard
        </Button>
        <Button variant="outline" render={<Link href="/" />} nativeButton={false}>
          Go to the home page
        </Button>
      </div>
    </main>
  );
}
