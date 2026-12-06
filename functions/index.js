/* Kharcha Pro payments with Razorpay — UPI apps, UPI AutoPay, debit/credit cards, netbanking.
   Secrets are kept in Google Secret Manager (never in the app):
     firebase functions:secrets:set RAZORPAY_KEY_ID
     firebase functions:secrets:set RAZORPAY_KEY_SECRET
     firebase functions:secrets:set RAZORPAY_WEBHOOK_SECRET
   Plan IDs come from Razorpay Dashboard → Subscriptions → Plans:
     firebase functions:secrets:set RZP_PLAN_MONTHLY   (₹49 / month)
     firebase functions:secrets:set RZP_PLAN_YEARLY    (₹399 / year)                                   */
const { onCall, onRequest, HttpsError } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const admin = require('firebase-admin');
const crypto = require('crypto');
const Razorpay = require('razorpay');
admin.initializeApp();
const db = admin.firestore();

const KEY_ID = defineSecret('RAZORPAY_KEY_ID'), KEY_SECRET = defineSecret('RAZORPAY_KEY_SECRET'), HOOK = defineSecret('RAZORPAY_WEBHOOK_SECRET');
const PLAN_M = defineSecret('RZP_PLAN_MONTHLY'), PLAN_Y = defineSecret('RZP_PLAN_YEARLY');
const PLANS = { monthly: { amt: 49, days: 31, label: 'Monthly' }, yearly: { amt: 399, days: 366, label: 'Yearly' } };
const OPTS = { region: 'asia-south1', secrets: [KEY_ID, KEY_SECRET, PLAN_M, PLAN_Y], cors: true };
const rzp = () => new Razorpay({ key_id: KEY_ID.value(), key_secret: KEY_SECRET.value() });
const DAY = 864e5;

async function grant(uid, plan, info) {
  const p = PLANS[plan] || PLANS.yearly, ref = db.doc(`entitlements/${uid}`);
  await db.runTransaction(async tx => {
    const cur = await tx.get(ref), d = cur.exists ? cur.data() : {};
    if (info.paymentId && (d.payments || []).includes(info.paymentId)) return; // already counted
    const start = Math.max(+d.until || 0, Date.now()), until = start + p.days * DAY;
    tx.set(ref, { ...d, until, plan, autoRenew: !!info.subscriptionId && info.autoRenew !== false, subscriptionId: info.subscriptionId || d.subscriptionId || null,
      method: info.method || d.method || '', lastPaymentAt: Date.now(), payments: [...(d.payments || []).slice(-50), info.paymentId].filter(Boolean), email: info.email || d.email || '' });
    tx.set(db.collection(`inbox/${uid}/items`).doc(), { cat: 'pay', act: 'pro', at: Date.now(),
      title: info.renewal ? 'Kharcha Pro renewed 🎉' : 'Payment successful — you’re Pro! 🎉',
      body: `₹${p.amt} received${info.method ? ' via ' + info.method : ''}. Pro is active till ${new Date(until).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' })}.` });
  });
}

/* Step 1: create a one-time order, or a subscription when auto-renew is on */
exports.proCheckout = onCall(OPTS, async req => {
  if (!req.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const plan = PLANS[req.data.plan] ? req.data.plan : 'yearly', uid = req.auth.uid, email = req.auth.token.email || '';
  if (req.data.autoRenew) {
    const sub = await rzp().subscriptions.create({ plan_id: plan === 'monthly' ? PLAN_M.value() : PLAN_Y.value(), total_count: plan === 'monthly' ? 120 : 10, customer_notify: 1, notes: { uid, plan, email } });
    return { key: KEY_ID.value(), subscriptionId: sub.id, plan, amount: PLANS[plan].amt * 100 };
  }
  const order = await rzp().orders.create({ amount: PLANS[plan].amt * 100, currency: 'INR', receipt: ('kh_' + uid).slice(0, 36), notes: { uid, plan, email } });
  return { key: KEY_ID.value(), orderId: order.id, plan, amount: order.amount };
});

/* Step 2: after checkout, verify Razorpay's signature on the server and switch Pro on */
exports.proVerify = onCall(OPTS, async req => {
  if (!req.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const d = req.data || {}, secret = KEY_SECRET.value();
  const body = d.subscriptionId ? `${d.paymentId}|${d.subscriptionId}` : `${d.orderId}|${d.paymentId}`;
  const sig = crypto.createHmac('sha256', secret).update(body).digest('hex');
  if (!d.signature || sig.length !== d.signature.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(d.signature))) throw new HttpsError('permission-denied', 'Payment could not be verified');
  let method = '';
  try { const pay = await rzp().payments.fetch(d.paymentId); if (pay.status !== 'captured' && pay.status !== 'authorized') throw new HttpsError('failed-precondition', 'Payment not completed');
    method = pay.method === 'upi' ? 'UPI' : pay.method === 'card' ? ((pay.card && pay.card.type) === 'debit' ? 'debit card' : 'credit card') : pay.method;
    if (pay.notes && pay.notes.uid && pay.notes.uid !== req.auth.uid) throw new HttpsError('permission-denied', 'Payment belongs to another account'); } catch (e) { if (e instanceof HttpsError) throw e }
  await grant(req.auth.uid, PLANS[d.plan] ? d.plan : 'yearly', { paymentId: d.paymentId, subscriptionId: d.subscriptionId, method, email: req.auth.token.email });
  return (await db.doc(`entitlements/${req.auth.uid}`).get()).data();
});

/* Turn auto-renew off (Pro stays on until the paid period ends) */
exports.proCancelAutoRenew = onCall(OPTS, async req => {
  if (!req.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const ref = db.doc(`entitlements/${req.auth.uid}`), e = (await ref.get()).data() || {};
  if (e.subscriptionId) { try { await rzp().subscriptions.cancel(e.subscriptionId, true); } catch (x) { console.warn(x.message) } }
  await ref.set({ autoRenew: false }, { merge: true });
  return { ok: true };
});

/* Razorpay webhook: renewals (subscription.charged) and cancellations. URL goes in Dashboard → Webhooks */
exports.razorpayWebhook = onRequest({ region: 'asia-south1', secrets: [HOOK] }, async (req, res) => {
  const sig = crypto.createHmac('sha256', HOOK.value()).update(req.rawBody).digest('hex');
  if (sig !== req.get('x-razorpay-signature')) return res.status(400).send('bad signature');
  const ev = req.body.event, sub = req.body.payload.subscription && req.body.payload.subscription.entity, pay = req.body.payload.payment && req.body.payload.payment.entity;
  const notes = (sub && sub.notes) || (pay && pay.notes) || {};
  if (!notes.uid) return res.send('ignored');
  if (ev === 'subscription.charged' && pay) {
    const method = pay.method === 'upi' ? 'UPI AutoPay' : pay.method === 'card' ? 'card auto-debit' : pay.method;
    await grant(notes.uid, notes.plan, { paymentId: pay.id, subscriptionId: sub && sub.id, method, renewal: true });
  } else if (['subscription.cancelled', 'subscription.halted', 'subscription.completed'].includes(ev)) {
    await db.doc(`entitlements/${notes.uid}`).set({ autoRenew: false }, { merge: true });
    if (ev === 'subscription.halted') await db.collection(`inbox/${notes.uid}/items`).add({ cat: 'pay', act: 'pro', at: Date.now(), title: 'Auto-renew payment failed', body: 'We couldn’t renew Kharcha Pro automatically. Open Pro to pay again.' });
  }
  res.send('ok');
});
