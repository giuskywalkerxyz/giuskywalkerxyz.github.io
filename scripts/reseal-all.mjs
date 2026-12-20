#!/usr/bin/env node
/**
 * reseal-all.mjs — rotate the shared unlock password for ALL sealed writeups at once.
 *
 * Anti-piracy model: sealed writeups are AES-256-GCM encrypted with ONE shared password,
 * delivered to paying subscribers. Rotating that password re-encrypts every sealed writeup
 * so any leaked/shared password stops working at the next rotation. After running this,
 * commit + push (redeploy), then email the new password to active subscribers.
 *
 * Each src/content/protected/<slug>.json must have its plaintext body at
 * protected-src/<slug>.md (gitignored). This re-encrypts every pair with the new password.
 * Subscriber download archives (meta.downloads[]) are also rotated: plaintext at
 * protected-src/<filename> → ciphertext at public/<url>.
 *
 * Usage:
 *   WRITEUP_PASSWORD='new-shared-password' node scripts/reseal-all.mjs
 *   # or omit the env var to be prompted (hidden input, stays out of shell history)
 *
 * Then:
 *   git commit -am "rotate sealed-writeup password" && git push
 *   # and send the new password to subscribers (see docs/paywall.md)
 */
import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';
import { createInterface } from 'node:readline';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ITER = 210000;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PROTECTED_DIR = join(ROOT, 'src/content/protected');
const BODY_DIR = join(ROOT, 'protected-src');

function promptHidden(question) {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    const onData = (char) => {
      const c = char + '';
      if (c === '\n' || c === '\r' || c === '\u0004') process.stdin.removeListener('data', onData);
      else process.stdout.write('\x1b[2K\x1b[200D' + question);
    };
    process.stdout.write(question);
    process.stdin.on('data', onData);
    rl.question('', (value) => { rl.close(); process.stdout.write('\n'); resolve(value); });
  });
}

function seal(body, password) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = pbkdf2Sync(password, salt, ITER, 32, 'sha256');
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const input = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  const ct = Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]);
  return {
    v: 1,
    kdf: 'PBKDF2-SHA256',
    iter: ITER,
    cipher: 'AES-256-GCM',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    ct: ct.toString('base64'),
  };
}

const password = process.env.WRITEUP_PASSWORD || (await promptHidden('New shared password: '));
if (!password) { console.error('No password provided.'); process.exit(1); }

const jsons = readdirSync(PROTECTED_DIR).filter((f) => f.endsWith('.json'));
if (!jsons.length) { console.error('No sealed writeups found in', PROTECTED_DIR); process.exit(1); }

let resealed = 0;
let downloadsResealed = 0;
const missing = [];
const missingDownloads = [];
for (const file of jsons) {
  const slug = file.replace(/\.json$/, '');
  const jsonPath = join(PROTECTED_DIR, file);
  const meta = JSON.parse(readFileSync(jsonPath, 'utf8'));
  const bodyPath = join(BODY_DIR, `${slug}.md`);
  if (existsSync(bodyPath)) {
    meta.payload = seal(readFileSync(bodyPath, 'utf8'), password);
    writeFileSync(jsonPath, JSON.stringify(meta, null, 2) + '\n');
    console.log(`  ✓ ${slug}`);
    resealed++;
  } else {
    missing.push(slug);
  }

  // Subscriber downloads: plaintext archive lives at protected-src/<filename>;
  // encrypted envelope is overwritten at public/<download.url>.
  for (const dl of meta.downloads || []) {
    const archivePath = join(BODY_DIR, dl.filename);
    if (!existsSync(archivePath)) { missingDownloads.push(`${slug}: ${dl.filename}`); continue; }
    const encPath = join(ROOT, 'public', dl.url.replace(/^\/+/, ''));
    writeFileSync(encPath, JSON.stringify(seal(readFileSync(archivePath), password), null, 2) + '\n');
    console.log(`  ✓ ${slug} → ${dl.url}`);
    downloadsResealed++;
  }
}

console.log(`\nRe-sealed ${resealed} writeup(s) and ${downloadsResealed} download archive(s) with the new password.`);
if (missing.length) {
  console.error(`\n⚠ Missing plaintext body (NOT re-sealed, still on OLD password):`);
  for (const s of missing) console.error(`    protected-src/${s}.md`);
  console.error('  Restore these bodies before rotating, or those writeups keep the old password.');
}
if (missingDownloads.length) {
  console.error(`\n⚠ Missing plaintext download archive (NOT re-sealed, still on OLD password):`);
  for (const s of missingDownloads) console.error(`    protected-src/${s}`);
  console.error('  Restore these archives before rotating, or those downloads keep the old password.');
}
if (missing.length || missingDownloads.length) process.exit(2);
console.log('\nNext: git commit -am "rotate sealed-writeup password" && git push');
console.log('Then email the new password to active subscribers.');
