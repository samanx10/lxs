import { siteUrl } from "@/lib/site";

// The signed-in app is kept out of search by the X-Robots-Tag header in next.config.js. It is not
// disallowed here: a crawler has to be able to fetch a page to see that it must not index it.
export default function robots() {
  const url = siteUrl();
  return {
    rules: { userAgent: "*", allow: "/", disallow: "/api/" },
    ...(url ? { sitemap: `${url}/sitemap.xml` } : {}),
  };
}
