"use client";
import { useEffect } from "react";
import { PageError } from "@/components/ui";

/** A page that throws while rendering: the shell stays, the page can be retried. */
export default function RouteError({ error, reset }) {
  useEffect(() => {
    console.error(error);
  }, [error]);
  return <PageError error="Something broke while showing this page." onRetry={reset} />;
}
