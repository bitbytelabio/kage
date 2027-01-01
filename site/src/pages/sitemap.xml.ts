import type { APIRoute } from "astro";
import { BASE_PATH, GUIDE_ORDER, SITE_URL } from "../lib/guide";

export const GET: APIRoute = () => {
  const urls = [`${SITE_URL}${BASE_PATH}/`, ...GUIDE_ORDER.map((g) => `${SITE_URL}${g.href}`)];
  const body = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `  <url><loc>${u}</loc></url>`).join("\n")}
</urlset>
`;
  return new Response(body, {
    headers: { "Content-Type": "application/xml; charset=utf-8" },
  });
};
