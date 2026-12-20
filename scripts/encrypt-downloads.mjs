#!/usr/bin/env node
/**
 * encrypt-downloads.mjs — seal a subscriber download archive (ZIP) for a sealed writeup.
 *
 * Uses the same AES-256-GCM + PBKDF2-SHA256 envelope as the sealed writeup body,
 * with the SAME shared access password. The browser decrypts it locally after the
 * writeup is unlocked; only ciphertext is written into public/.
 *
 * Usage:
 *   WRITEUP_PASSWORD='...' npm run encrypt:downloads -- \
 *     --in /tmp/failstation-scripts.zip \
 *     --out public/writeups/failstation/failstation-scripts.enc.json
 *
 *   # or omit WRITEUP_PASSWORD to be prompted (hidden input)
 *
 * Then wire the file in src/content/protected/<slug>.json under `downloads`.
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';
import { createInterface } from 'node:readline';
import { dirname } from 'node:path';

const ITER = 210000;

function arg(name) {
  const i = process.argv.indexOf(name);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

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

const inPath = arg('--in');
const outPath = arg('--out');
if (!inPath || !outPath) {
  console.error('Usage: encrypt-downloads.mjs --in <archive.zip> --out <bundle.enc.json>');
  process.exit(1);
}

const password = process.env.WRITEUP_PASSWORD || (await promptHidden('Shared writeup password: '));
if (!password) { console.error('No password provided.'); process.exit(1); }

const archive = readFileSync(inPath);
const salt = randomBytes(16);
const iv = randomBytes(12);
const key = pbkdf2Sync(password, salt, ITER, 32, 'sha256');
const cipher = createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([cipher.update(archive), cipher.final(), cipher.getAuthTag()]);

const envelope = {
  v: 1,
  kdf: 'PBKDF2-SHA256',
  iter: ITER,
  cipher: 'AES-256-GCM',
  salt: salt.toString('base64'),
  iv: iv.toString('base64'),
  ct: ct.toString('base64'),
};

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(envelope, null, 2) + '\n');
console.log(`✓ Sealed ${archive.length} bytes -> ${outPath} (${ct.length} bytes ciphertext).`);
console.log('  Commit the encrypted .json. Never commit the plaintext archive.');
