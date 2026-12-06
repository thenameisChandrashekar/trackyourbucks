# Bucks Pro — free payment setup (₹0 a month)

The app and the payment server are ready. Your only cost is Razorpay's fee **on each payment** (no setup fee, no yearly fee).
Firebase stays on the **free Spark plan** — no Blaze, no billing card. The server runs on a **free Cloudflare Worker** (100,000 requests a day).

Never paste your Razorpay Key **Secret** or the Firebase private key into the app, GitHub, or a chat — only into Cloudflare (step 5).

## 1. Razorpay account (free)
1. Sign up at https://dashboard.razorpay.com/signup and complete **KYC** (PAN, bank account, address). Approval usually takes 1–3 days.
2. While you wait, everything works in **Test mode**.

## 2. Two plans for auto-renew
Dashboard → **Subscriptions → Plans → Create plan**
- Monthly: ₹49, every 1 month → copy the plan ID (`plan_…`)
- Yearly: ₹399, every 1 year → copy the plan ID
Turn on **UPI AutoPay** and **Cards** for subscriptions if asked.

## 3. API keys
Dashboard → **Account & Settings → API Keys → Generate key**. Keep the **Key ID** and **Key Secret** handy.

## 4. Firebase service account (free)
Firebase console → project **kharcha-app-64d56** → ⚙ **Project settings → Service accounts → Generate new private key**.
A `.json` file downloads. Keep it private. You need two values from it: `client_email` and `private_key`.

## 5. Cloudflare Worker (free, no command line)
1. Sign up at https://dash.cloudflare.com/sign-up (Free plan).
2. **Workers & Pages → Create → Create Worker** → name it `bucks-pay` → **Deploy**.
3. **Edit code** → delete everything → paste the whole of `worker/worker.js` from this repo → **Deploy**.
4. Worker → **Settings → Variables and secrets → Add**:
   | Name | Type | Value |
   |---|---|---|
   | FB_PROJECT_ID | Text | kharcha-app-64d56 |
   | FB_CLIENT_EMAIL | Secret | `client_email` from the JSON |
   | FB_PRIVATE_KEY | Secret | `private_key` from the JSON (the whole thing, including the BEGIN/END lines) |
   | RAZORPAY_KEY_ID | Secret | Key ID from step 3 |
   | RAZORPAY_KEY_SECRET | Secret | Key Secret from step 3 |
   | RAZORPAY_WEBHOOK_SECRET | Secret | make up a long random password |
   | RZP_PLAN_MONTHLY | Secret | monthly `plan_…` |
   | RZP_PLAN_YEARLY | Secret | yearly `plan_…` |
5. Copy your worker's address, e.g. `https://bucks-pay.yourname.workers.dev`. Opening it should show `{"ok":true,…}`.

## 6. Razorpay webhook (automatic renewals)
Razorpay Dashboard → **Webhooks → Add new**
- URL: your worker address + `/webhook` (e.g. `https://bucks-pay.yourname.workers.dev/webhook`)
- Secret: the same RAZORPAY_WEBHOOK_SECRET
- Events: `subscription.charged`, `subscription.cancelled`, `subscription.halted`, `subscription.completed`

Also add `https://thenameischandrashekar.github.io` under **Account & Settings → Website/App details**.

## 7. Switch it on
Send Claude the worker address (it's not a secret). It goes into `PAY_SERVER` in `index.html`; until then the app keeps using direct UPI.

## What users get
- **Pay:** every UPI app, UPI ID, debit/credit cards, netbanking — Pro turns on instantly.
- **Auto-renew** by UPI AutoPay or card, or **Smart Renew**: a reminder card before Pro ends, one-tap renewal and 3 grace days.
- **Earn Pro free:** 7/30/100-day logging streaks and finishing a month within budget add Pro days (up to 45 a year).
- **Invite friends:** inviter gets 30 days, the friend 7 days (up to 12 rewards a year).

**Google Play note:** digital subscriptions in Play-distributed apps must use Google Play Billing unless you enrol in Play's *User Choice Billing* (available in India). **App Store:** Apple requires in-app purchase for digital subscriptions.
