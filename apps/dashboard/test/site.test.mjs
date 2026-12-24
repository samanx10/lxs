import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFINITION, DESCRIPTION, FAQ, jsonLd, llmsTxt, siteUrl, TITLE } from "../lib/site.js";

test("the site URL is an origin, or null when unset or invalid", () => {
  assert.equal(siteUrl({}), null);
  assert.equal(siteUrl({ NEXT_PUBLIC_SITE_URL: "not a url" }), null);
  assert.equal(siteUrl({ NEXT_PUBLIC_SITE_URL: "https://a.example/x/" }), "https://a.example");
  assert.equal(siteUrl({ VERCEL_PROJECT_PRODUCTION_URL: "b.example" }), "https://b.example");
});

test("title and description fit a search result", () => {
  assert.ok(TITLE.length <= 60, `${TITLE.length}`);
  assert.ok(DESCRIPTION.length <= 160, `${DESCRIPTION.length}`);
});

test("structured data and llms.txt carry every answer, and no invented URL", () => {
  const faq = jsonLd(null)["@graph"][1].mainEntity;
  assert.equal(faq.length, FAQ.length + 1);
  const txt = llmsTxt();
  for (const s of [DEFINITION, ...FAQ.map((f) => f.a)]) assert.ok(txt.includes(s));
  assert.equal(jsonLd(null)["@graph"][0].url, undefined);
  assert.equal(jsonLd("https://a.example")["@graph"][0].url, "https://a.example");
});
