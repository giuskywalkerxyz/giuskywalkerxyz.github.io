# Sealed-writeup paywall

Writeups for **active** HackTheBox machines are published sealed (AES-256-GCM, decrypted
in the browser). There are exactly two ways to unlock a sealed writeup:

1. **Subscribe** — the gate's "Subscribe to unlock" button links to a Stripe Payment Link.
   Subscribers receive the current **shared password**.
2. **Password** — anyone who already has the current shared password can type it in.

Both paths resolve to the same password, because a static site (GitHub Pages) has no
backend to verify "is this person a paying subscriber". The encryption is the only lock.

## Setup

- **Stripe Payment Link:** create a recurring Payment Link in the Stripe Dashboard, then
  set `subscribeUrl` in `src/site.ts` to that URL. Empty string hides the Subscribe button.
- Configure Stripe's post-purchase experience to deliver the password — see "Delivering the
  password" below.

## Rotating the password (anti-piracy)

Rotating invalidates any leaked/shared password. Sharing is still possible *within* a
rotation window, so rotate on a schedule (e.g. monthly) and/or whenever you suspect a leak.

```sh
WRITEUP_PASSWORD='new-shared-password' npm run reseal   # re-seals ALL sealed writeups
git commit -am "rotate sealed-writeup password" && git push   # redeploy
# then email the new password to active subscribers (see below)
```

`npm run reseal` re-encrypts every `src/content/protected/<slug>.json` from its plaintext
body in `protected-src/<slug>.md` (gitignored). If a body is missing it warns and leaves
that writeup on the OLD password — restore the body first.

## Delivering the password to subscribers

The static site can't email anyone. Pick one (uses your Stripe subscriber list, which is
PII — keep it in Stripe / your email tool, never in this repo):

- **Loops.so** — native Stripe integration; sync subscribers, send a broadcast with the new
  password on each rotation. (Recommended: lowest effort.)
- **Buttondown / Mailchimp / ConvertKit** — import/sync Stripe customers, broadcast on rotation.
- **Stripe + Zapier/Make** — "customer.subscription.created" → send welcome email with the
  current password; on rotation, broadcast via the email step.
- **Manual** — export active subscribers from Stripe, send one BCC email per rotation.

## Want real anti-piracy?

A rotating shared password *limits* piracy but can't *prevent* in-window sharing. True
per-user gating needs a backend: move off GitHub Pages to serverless (Cloudflare Pages
Functions / Netlify Functions / a small Worker) that checks the visitor's Stripe
subscription status before serving the decrypted content. That's a larger change — ask when
you want it planned.
