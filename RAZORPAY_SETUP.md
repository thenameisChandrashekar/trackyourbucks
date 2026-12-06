# Bucks Pro — Razorpay setup (one time, ~30 minutes + KYC wait)

The app and server code are ready. These steps need your own accounts, so only you can do them.
Never paste your Key **Secret** into the app, GitHub, or a chat — only into Firebase (step 4).

## 1. Create your Razorpay account
1. Sign up at https://dashboard.razorpay.com/signup with your business/personal details.
2. Complete **KYC** (PAN, bank account, address). Live payments work after approval (usually 1–3 days).
3. Meanwhile everything works in **Test mode** for trying it out.

## 2. Create the two plans (for auto-renew)
Dashboard → **Subscriptions → Plans → Create plan**
- Monthly: ₹49, billing every 1 month → copy the plan ID (`plan_…`)
- Yearly: ₹399, billing every 1 year → copy the plan ID
Turn on **UPI AutoPay** and **Cards** under Subscriptions settings if asked.

## 3. Get your API keys
Dashboard → **Account & Settings → API Keys → Generate key**. You get a **Key ID** (`rzp_test_…` / `rzp_live_…`) and a **Key Secret**.

## 4. Deploy the server (Firebase Cloud Functions)
Cloud Functions need the Firebase **Blaze** (pay-as-you-go) plan. Track your Bucks' usage stays well inside the free monthly quota, but a billing card is required.
1. Firebase console → project **kharcha-app-64d56** → Upgrade to **Blaze**. Set a budget alert (e.g. ₹100).
2. On a computer with Node.js 20:
   ```
   npm install -g firebase-tools
   firebase login
   git clone https://github.com/thenameisChandrashekar/kharcha && cd kharcha
   firebase use kharcha-app-64d56
   cd functions && npm install && cd ..
   firebase functions:secrets:set RAZORPAY_KEY_ID
   firebase functions:secrets:set RAZORPAY_KEY_SECRET
   firebase functions:secrets:set RAZORPAY_WEBHOOK_SECRET   (make up a long random password)
   firebase functions:secrets:set RZP_PLAN_MONTHLY           (plan_… from step 2)
   firebase functions:secrets:set RZP_PLAN_YEARLY
   firebase deploy --only functions
   ```
3. Copy the URL printed for **razorpayWebhook** (looks like `https://razorpaywebhook-xxxx-el.a.run.app`).

## 5. Add the webhook (for automatic renewals)
Razorpay Dashboard → **Webhooks → Add new**
- URL: the razorpayWebhook URL from step 4
- Secret: the same RAZORPAY_WEBHOOK_SECRET
- Events: `subscription.charged`, `subscription.cancelled`, `subscription.halted`, `subscription.completed`

## 6. Allow the app's domain
Razorpay Dashboard → **Account & Settings → Website/App details**: add `https://thenameischandrashekar.github.io`.

## Done
- In the app: Profile → Bucks Pro → choose plan → Auto-renew on/off → **Get Pro**.
- Razorpay's checkout shows every UPI app (GPay, PhonePe, Paytm, BHIM, CRED…), UPI ID, debit and credit cards (Visa, Mastercard, RuPay, Amex*), netbanking and wallets.
- After paying, Pro turns on instantly and the Profile shows days left / used and the renewal date. Renewals are charged automatically and extend Pro; users can turn auto-renew off anytime.
- Until step 4 is done, the app automatically falls back to the existing direct-UPI payment.

\* International cards need approval from Razorpay. UPI works only for Indian bank accounts.

**Google Play note:** if you publish Track your Bucks on Google Play, digital subscriptions must use Google Play Billing unless you enrol in Play's *User Choice Billing* programme (available in India).
