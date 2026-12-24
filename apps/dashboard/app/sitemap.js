import { siteUrl } from "@/lib/site";

/** Sitemaps need absolute URLs, so this stays empty until NEXT_PUBLIC_SITE_URL is set. */
export default function sitemap() {
  const url = siteUrl();
  return url ? ["/", "/signup", "/login"].map((p) => ({ url: `${url}${p}` })) : [];
}
