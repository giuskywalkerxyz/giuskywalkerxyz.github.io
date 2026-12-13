import type { APIContext } from 'astro';
import { getCollection } from 'astro:content';

export const prerender = true;

// Static top-level pages (mirrored under /pt-br/).
const STATIC = ['', 'pentest/', 'writeups/', 'ai/', 'articles/', 'certs/', 'about/', 'cves/'];

function iso(d?: Date) {
  return (d ? new Date(d) : new Date()).toISOString().split('T')[0];
}

export async function GET(context: APIContext) {
  const site = (context.site ?? new URL('https://giullianoamaral.com')).origin;

  type Row = { path: string; lastmod: string };
  const rows: Row[] = [];
  const add = (path: string, lastmod: string) => rows.push({ path, lastmod });

  // Static pages — both languages.
  const today = iso();
  for (const p of STATIC) {
    add(p, today);
    add('pt-br/' + p, today);
  }

  // Content collections — one URL per language, lastmod from the entry date.
  const push = async (name: 'writeups' | 'protectedWriteups' | 'ai' | 'articles' | 'cves', base: string) => {
    const entries = await getCollection(name as any, (e: any) => !e.data.draft);
    for (const e of entries) {
      const lm = iso((e as any).data.date);
      add(`${base}/${e.id}/`, lm);
      add(`pt-br/${base}/${e.id}/`, lm);
    }
  };
  await push('writeups', 'writeups');
  await push('protectedWriteups', 'writeups');
  await push('ai', 'ai');
  await push('articles', 'articles');
  await push('cves', 'cves');

  const seen = new Set<string>();
  const urls = rows
    .filter((r) => (seen.has(r.path) ? false : (seen.add(r.path), true)))
    .map(
      (r) =>
        `  <url>\n    <loc>${site}/${r.path}</loc>\n    <lastmod>${r.lastmod}</lastmod>\n  </url>`
    )
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;

  return new Response(xml, {
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
}
