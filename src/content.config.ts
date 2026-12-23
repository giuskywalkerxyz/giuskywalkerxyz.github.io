import { defineCollection, z } from 'astro:content';
import { glob } from 'astro/loaders';

const writeups = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/writeups' }),
  schema: z.object({
    title: z.string(),
    machine: z.string(),
    platform: z.string().default('HackTheBox'),
    kind: z.enum(['machine', 'sherlock', 'challenge']).default('machine'),
    difficulty: z.enum(['Very Easy', 'Easy', 'Medium', 'Hard', 'Insane']),
    os: z.string(),
    season: z.string().optional(),
    points: z.number().optional(),
    date: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    summary: z.string(),
    image: z.string().optional(),   // HTB machine avatar, e.g. /machines/<slug>.png
    repo: z.string().url().optional(),
    // Public retired-machine downloads: plain ZIPs hosted under public/.
    downloads: z.array(z.object({
      label: z.string(),
      description: z.string().default(''),
      filename: z.string(),
      url: z.string(),
      size: z.number().optional(),
      files: z.array(z.string()).default([]),
    })).default([]),
    draft: z.boolean().default(false),
  }),
});

// Active-season machines: public metadata + an encrypted body (sealed with the root flag).
// Only ciphertext lives here; plaintext stays in protected-src/ (gitignored).
const protectedWriteups = defineCollection({
  loader: glob({ pattern: '**/*.json', base: './src/content/protected' }),
  schema: z.object({
    title: z.string(),
    machine: z.string(),
    platform: z.string().default('HackTheBox'),
    kind: z.enum(['machine', 'sherlock', 'challenge']).default('machine'),
    difficulty: z.enum(['Very Easy', 'Easy', 'Medium', 'Hard', 'Insane']),
    os: z.string(),
    season: z.string().optional(),
    points: z.number().optional(),
    date: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    summary: z.string(),
    image: z.string().optional(),   // HTB machine avatar, e.g. /machines/<slug>.png
    // Subscriber-only downloads: encrypted archive(s) decrypted in the browser with the
    // same shared password after the writeup unlocks. Public metadata lists labels/files
    // only; ciphertext lives under public/ (AES-256-GCM, PBKDF2-SHA256).
    downloads: z.array(z.object({
      label: z.string(),
      description: z.string().default(''),
      filename: z.string(),
      url: z.string(),
      size: z.number().optional(),
      files: z.array(z.string()).default([]),
    })).default([]),
    cert: z.string().optional(),    // optional proof-of-completion image shown right before the gate
    // Public, non-spoiler preview paragraphs rendered as static HTML above the
    // unlock gate. Indexable by search engines so sealed pages can still rank;
    // must NOT contain the solution for an active machine.
    preview: z.array(z.string()).default([]),
    draft: z.boolean().default(false),
    payload: z.object({
      v: z.number(),
      kdf: z.string(),
      iter: z.number(),
      cipher: z.string(),
      salt: z.string(),
      iv: z.string(),
      ct: z.string(),
    }),
  }),
});

// AI / LLM security CTF writeups (agent exploitation) — separate from HTB boxes.
const ai = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/ai' }),
  schema: z.object({
    title: z.string(),
    platform: z.string().default('Arkx'),
    track: z.string(),            // Advanced | Expert | ...
    level: z.string(),            // e.g. "Level 7"
    vuln: z.string(),             // vulnerability class
    severity: z.enum(['Low', 'Medium', 'High', 'Critical']),
    flag: z.string().optional(),
    owasp: z.array(z.string()).default([]),
    atlas: z.array(z.string()).default([]),
    image: z.string().optional(),
    order: z.number().default(99),
    date: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    summary: z.string(),
    repo: z.string().url().optional(),
    draft: z.boolean().default(false),
  }),
});

const articles = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/articles' }),
  schema: z.object({
    title: z.string(),
    date: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    summary: z.string(),
    draft: z.boolean().default(false),
  }),
});

// Disclosed CVEs / security advisories (own research). Public only once the
// upstream advisory is published; drafts stay draft:true until then.
const cves = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/cves' }),
  schema: z.object({
    title: z.string(),
    cve: z.string().default('CVE-pending'),
    ghsa: z.string().optional(),
    vendor: z.string(),
    product: z.string(),
    cwe: z.array(z.string()).default([]),
    cvss: z.string().optional(),
    cvssVector: z.string().optional(),
    severity: z.enum(['Low', 'Medium', 'High', 'Critical']),
    status: z.enum(['reported', 'credited', 'published']).default('reported'),
    date: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    summary: z.string(),
    advisoryUrl: z.string().url().optional(),
    credited: z.boolean().default(false),
    draft: z.boolean().default(false),
  }),
});

const certifications = defineCollection({
  loader: glob({ pattern: '**/*.json', base: './src/content/certifications' }),
  schema: z.object({
    code: z.string(),
    name: z.string(),
    issuer: z.string(),
    track: z.string(),
    status: z.enum(['earned', 'in-progress']).default('earned'),
    issued: z.coerce.date().optional(),
    expires: z.coerce.date().optional(),
    credentialId: z.string().optional(),
    verifyUrl: z.string().url().optional(),
    skills: z.array(z.string()).default([]),
    summary: z.string(),
    summaryPt: z.string().optional(),
    order: z.number().default(99),
  }),
});

export const collections = { writeups, protectedWriteups, articles, cves, certifications, ai };
