POPULAR GAINS AFRICA — CLOUDFLARE WORKERS + ADMIN PANEL

This is a Worker-based version, not the old static-only upload.
Files:
- worker.js: API, password login, protected admin endpoints
- public/index.html: customer website
- public/admin.html: private admin dashboard at /admin.html
- public/popular-gains-logo.png: supplied logo
- wrangler.json: deployment configuration

IMPORTANT SETUP BEFORE DEPLOY:
1. Create a Cloudflare KV namespace named e.g. POPULAR_GAINS_BUNDLES.
2. Copy its namespace ID into wrangler.json, replacing REPLACE_WITH_YOUR_KV_NAMESPACE_ID.
3. Configure Worker bindings:
   - KV namespace binding name: BUNDLES
   - Variable/secret ADMIN_PASSWORD: choose your own strong password
   - Secret SESSION_SECRET: use a long random secret (at least 32 random characters)
   - Static assets binding name: ASSETS (wrangler.json already defines this)
4. Deploy the Worker with this project using Wrangler (recommended) or your Cloudflare build/deploy workflow.
5. Visit https://YOUR-WORKER-DOMAIN/admin.html to sign in and manage prices.

If using Wrangler CLI:
- npm install -D wrangler
- npx wrangler kv namespace create BUNDLES
- update wrangler.json with returned id
- npx wrangler secret put ADMIN_PASSWORD
- npx wrangler secret put SESSION_SECRET
- npx wrangler deploy

Do not put your real password in wrangler.json or in any HTML file.
Admin session cookie is HttpOnly, Secure and SameSite=Strict, and expires after 8 hours.
Bundle data is stored in Cloudflare KV and shown on the public homepage.
Customer WhatsApp order number: 0675 732 757.
Contacts: Calls/SMS 0617 732 757; Instagram @popular_gains17.

The current project may have been deployed as a static-assets-only Worker. To enable password-protected admin and editable prices, deploy this Worker script and configure the KV + secrets above. Simply uploading the static HTML ZIP is not enough.
