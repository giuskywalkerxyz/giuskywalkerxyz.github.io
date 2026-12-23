import type { APIContext } from 'astro';
import { getCollection } from 'astro:content';

export const prerender = true;

// Static top-level pages (mirrored under /pt-br/).
const STATIC = ['', 'pentest/', 'writeups/', 'articles/', 'certs/', 'about/', 'cves/'];

function iso(d?: Date) {
  return (d ? new Date(d) : new Date()).toISOString().split('T')[0];
}

export async function GET(context: APIContext) {
  const site = (context.site ?? new URL('https://giullianoamaral.com')).origin;

  type Row = { path: string; lastmod: string };
  const rows: Row[] = [];
  const add = (path: string, lastmod: string) => rows.push({ path, lastmod });

  // Content collections — one URL per language, lastmod from the entry's own date
  // (a real date lets Google trust lastmod and crawl new pages first).
  // Index pages get the newest date of the collections they list.
  const newest: Record<string, string> = {};
  const push = async (name: 'writeups' | 'protectedWriteups' | 'ai' | 'articles' | 'cves', base: string) => {
    const entries = await getCollection(name as any, (e: any) => !e.data.draft);
    for (const e of entries) {
      const lm = iso(e.data.date);
      add(`${base}/${e.id}/`, lm);
      add(`pt-br/${base}/${e.id}/`, lm);
      if (!newest[base] || lm > newest[base]) newest[base] = lm;
    }
  };
  await push('writeups', 'writeups');
  await push('protectedWriteups', 'writeups');
  await push('ai', 'ai');
  await push('articles', 'articles');
  await push('cves', 'cves');

  // Static pages — both languages, placed first in the file.
  const latest = Object.values(newest).sort().pop() ?? iso();
  const staticRows: Row[] = [];
  for (const p of STATIC) {
    const lm = newest[p.replace(/\/$/, '')] ?? latest;
    staticRows.push({ path: p, lastmod: lm }, { path: 'pt-br/' + p, lastmod: lm });
  }
  rows.unshift(...staticRows);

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
