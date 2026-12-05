"use client";
import { ArrowRight } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { Button } from "@/components/ui/button";
import { useMe } from "@/lib/identity";

/**
 * The landing page is for visitors. A signed-in user who opens `/` goes straight to the
 * dashboard (as Linear, Vercel and GitHub do); while that redirect is in flight the page
 * already offers "Open dashboard" instead of "Log in", so it never asks them to sign in again.
 */
function useSignedInRedirect() {
  const user = useMe();
  const router = useRouter();
  useEffect(() => {
    if (user) router.replace("/dashboard");
  }, [user, router]);
  return user;
}

export function LandingNav() {
  const user = useMe();
  return user ? (
    <Button variant="ghost" render={<Link href="/dashboard" />} nativeButton={false}>
      Open dashboard
    </Button>
  ) : (
    <Button variant="ghost" render={<Link href="/login" />} nativeButton={false}>
      Log in
    </Button>
  );
}

export function LandingCtas() {
  const user = useSignedInRedirect();
  if (user)
    return (
      <div className="mt-4 flex flex-wrap gap-3">
        <Button size="lg" className="h-10" render={<Link href="/dashboard" />} nativeButton={false}>
          Open dashboard <ArrowRight aria-hidden />
        </Button>
      </div>
    );
  return (
    <div className="mt-4 flex flex-wrap gap-3">
      <Button size="lg" className="h-10" render={<Link href="/signup" />} nativeButton={false}>
        Create account <ArrowRight aria-hidden />
      </Button>
      <Button
        variant="outline"
        size="lg"
        className="h-10"
        render={<Link href="/login" />}
        nativeButton={false}
      >
        Log in
      </Button>
    </div>
  );
}
