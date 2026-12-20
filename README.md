# AliFac — PTC-only application

AliFac is a Node.js/Express + SQLite starter implementing email-code login, Cloudflare Turnstile verification, a server-timed PTC visit flow, points, daily bonus, rate limits, and a manual USDT withdrawal request queue.

## Important limitations and launch checklist

- **Rotate the Turnstile secret that was pasted into chat**. Create a fresh secret in Cloudflare and put it only in `.env` as `TURNSTILE_SECRET_KEY`.
- The supplied Turnstile site key is configured as a public frontend key. Confirm it belongs to the correct Cloudflare widget and hostname.
- Configure a real SMTP provider. Without SMTP, email login is intentionally unavailable.
- The PTC flow chooses randomly between the two supplied URLs. A 30-second timer and signed session nonce do **not** prove an ad was viewed, clicked, or completed. The code explicitly describes this as a timed visit. Do not represent it to advertisers as verified engagement or use it where incentivized traffic is prohibited.
- No A-Ads embed was provided in the supplied prompt; ad slots are placeholders. Insert the exact publisher-provided embed after reviewing its script and policy requirements.
- There is no Admin tab or public admin API. An operator can update pending requests locally on the server using `node scripts/set-withdrawal-status.js <id> <paid|rejected> [note]`. Rejected requests automatically refund points in the same transaction. Restrict shell access to trusted operators.
- The daily bonus uses UTC calendar days.
- IP limits use the IP address as seen by Express. Set `trust proxy` correctly for your hosting provider; do not blindly trust arbitrary forwarded headers.
- Wallet-address validation is intentionally basic and does not prove address ownership or network compatibility. Confirm all withdrawals manually.
- The point-to-USD figure is an internal accounting display, not a promise of market value or guaranteed payout.
- Crypto transfers can be irreversible and may have legal, tax, age, and platform restrictions. Operate the service only with appropriate adult/legal oversight and only where permitted.

## Requirements

- Node.js 20+
- npm
- SMTP account for transactional email
- Cloudflare Turnstile site + secret keys

## Setup

```bash
cp .env.example .env
```

Edit `.env` and set:
- `SESSION_SECRET`: a random secret at least 32 characters long
- `TURNSTILE_SITE_KEY`
- `TURNSTILE_SECRET_KEY`: newly rotated secret
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`

Install and run:

```bash
npm install
npm start
```

Open `http://localhost:3000`.

For production, use HTTPS, set `NODE_ENV=production`, configure a trusted reverse proxy, back up `data/alifac.sqlite`, and run behind a process manager. Add monitoring, email abuse controls, data retention rules, operator authorization, and a documented withdrawal-review process before accepting users.

## Implemented rules

- 1,000,000 points = $1.00 USD
- 10 points per accepted timed visit
- 30-second server-measured visit duration
- 60-second cooldown between claims
- 30 claims/hour/user
- 150 claims/rolling 24 hours/user
- 80 claims/rolling 12 hours per authenticated session
- 60 claims/hour/IP
- Daily bonus: 500 points after 10,000 points, once per UTC day
- Minimum withdrawal: 10,000 points, in 10,000-point increments
- Manual withdrawal statuses are stored as `pending`, `paid`, or `rejected`; this starter creates `pending` requests only.

## Security notes

- The Turnstile secret is never sent to the browser.
- Email codes are stored as SHA-256 hashes, expire after 10 minutes, and allow at most five verification attempts.
- Sessions use HTTP-only, SameSite=Strict cookies; production cookies require HTTPS.
- Mutating API requests require a session CSRF token.
- Withdrawal point deduction and queue insertion happen in one SQLite transaction.
- IP addresses are hashed before being stored in the claims table.
