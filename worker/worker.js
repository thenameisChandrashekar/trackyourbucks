/* Track your Bucks — free payment server (Cloudflare Workers, free plan).
   Replaces Firebase Cloud Functions, so Firebase can stay on the free Spark plan.
   Paste this whole file in Cloudflare dashboard → Workers → your worker → Edit code → Deploy.
   Secrets (Settings → Variables and secrets → type "Secret"):
     RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET,
     RZP_PLAN_MONTHLY, RZP_PLAN_YEARLY            (plan_… IDs from Razorpay → Subscriptions → Plans)
     FB_SERVICE_ACCOUNT  (paste the whole Firebase service-account .json file)
       — or FB_CLIENT_EMAIL + FB_PRIVATE_KEY from that file
   Plain variable: FB_PROJECT_ID = kharcha-app-64d56
   Endpoints: POST /fn/<name>  (proCheckout, proVerify, proCancelAutoRenew, referCode, referClaim)
              POST /webhook    (Razorpay webhook)                                                   */

const PLANS = { monthly: { amt: 49, days: 31, label: 'Monthly' }, yearly: { amt: 399, days: 366, label: 'Yearly' } };
const DAY = 864e5;
const REF_INVITER_DAYS = 30, REF_FRIEND_DAYS = 7, REF_MAX_PER_YEAR = 12; // invite rewards
const ORIGINS = ['https://thenameischandrashekar.github.io', 'http://localhost:8765'];

const enc = new TextEncoder();
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uJson = o => b64u(enc.encode(JSON.stringify(o)));
const fromB64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
class Fail extends Error { constructor(status, msg) { super(msg); this.status = status } }

async function hmacHex(secret, body) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, typeof body === 'string' ? enc.encode(body) : body));
}
function safeEq(a, b) { if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0 }

/* ---------- Firebase sign-in check (ID token, RS256) ---------- */
let jwkCache = { at: 0, keys: [] };
async function verifyIdToken(tok, project) {
  const [h, p, s] = String(tok || '').split('.'); if (!s) throw new Fail(401, 'Sign in first');
  const head = JSON.parse(new TextDecoder().decode(fromB64u(h))), pay = JSON.parse(new TextDecoder().decode(fromB64u(p)));
  if (Date.now() - jwkCache.at > 3600e3) { const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'); jwkCache = { at: Date.now(), keys: (await r.json()).keys || [] } }
  const jwk = jwkCache.keys.find(k => k.kid === head.kid); if (!jwk || head.alg !== 'RS256') throw new Fail(401, 'Sign in again');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64u(s), enc.encode(h + '.' + p));
  const now = Date.now() / 1000;
  if (!ok || pay.aud !== project || pay.iss !== 'https://securetoken.google.com/' + project || !(pay.exp > now) || !pay.sub) throw new Fail(401, 'Sign in again');
  return { uid: pay.sub, email: pay.email || '' };
}

/* ---------- Firestore over REST with a service account ---------- */
let gTok = { at: 0, v: '' };
async function gToken(env) {
  if (gTok.v && Date.now() - gTok.at < 50 * 60e3) return gTok.v;
  /* either one secret FB_SERVICE_ACCOUNT (the whole downloaded .json file) or FB_CLIENT_EMAIL + FB_PRIVATE_KEY */
  let sa = {}; try { if (env.FB_SERVICE_ACCOUNT) sa = JSON.parse(env.FB_SERVICE_ACCOUNT); } catch (e) { throw new Fail(500, 'FB_SERVICE_ACCOUNT is not valid JSON'); }
  const clientEmail = sa.client_email || env.FB_CLIENT_EMAIL, privateKey = sa.private_key || env.FB_PRIVATE_KEY;
  const pem = String(privateKey).replace(/\\n/g, '\n').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const key = await crypto.subtle.importKey('pkcs8', Uint8Array.from(atob(pem), c => c.charCodeAt(0)), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const now = Math.floor(Date.now() / 1000);
  const unsigned = b64uJson({ alg: 'RS256', typ: 'JWT' }) + '.' + b64uJson({ iss: clientEmail, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const jwt = unsigned + '.' + b64u(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(unsigned)));
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + jwt });
  const j = await r.json(); if (!j.access_token) throw new Fail(500, 'Server sign-in to Firebase failed'); gTok = { at: Date.now(), v: j.access_token }; return gTok.v;
}
const toFs = v => v === null || v === undefined ? { nullValue: null } : typeof v === 'boolean' ? { booleanValue: v } : typeof v === 'number' ? (Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v })
  : typeof v === 'string' ? { stringValue: v } : Array.isArray(v) ? { arrayValue: { values: v.map(toFs) } } : { mapValue: { fields: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toFs(x)])) } };
const fromFs = f => 'nullValue' in f ? null : 'booleanValue' in f ? f.booleanValue : 'integerValue' in f ? +f.integerValue : 'doubleValue' in f ? f.doubleValue : 'stringValue' in f ? f.stringValue
  : 'timestampValue' in f ? Date.parse(f.timestampValue) : 'arrayValue' in f ? (f.arrayValue.values || []).map(fromFs) : 'mapValue' in f ? Object.fromEntries(Object.entries(f.mapValue.fields || {}).map(([k, x]) => [k, fromFs(x)])) : null;
function fs(env) {
  const base = `https://firestore.googleapis.com/v1/projects/${env.FB_PROJECT_ID}/databases/(default)/documents/`;
  const call = async (path, init = {}) => { const r = await fetch(base + path, { ...init, headers: { authorization: 'Bearer ' + await gToken(env), 'content-type': 'application/json' } });
    if (r.status === 404 && (!init.method || init.method === 'GET')) return null; if (!r.ok) throw new Fail(500, 'Database error ' + r.status); return r.json() };
  return {
    async get(path) { const d = await call(path); return d ? Object.fromEntries(Object.entries(d.fields || {}).map(([k, x]) => [k, fromFs(x)])) : null },
    set: (path, obj) => call(path, { method: 'PATCH', body: JSON.stringify({ fields: toFs(obj).mapValue.fields }) }),
    merge: (path, obj) => call(path + '?' + Object.keys(obj).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&'), { method: 'PATCH', body: JSON.stringify({ fields: toFs(obj).mapValue.fields }) }),
    add: (coll, obj) => call(coll, { method: 'POST', body: JSON.stringify({ fields: toFs(obj).mapValue.fields }) }),
    create: async (path, obj) => { const i = path.lastIndexOf('/'); const r = await fetch(base + path.slice(0, i) + '?documentId=' + encodeURIComponent(path.slice(i + 1)), { method: 'POST', headers: { authorization: 'Bearer ' + await gToken(env), 'content-type': 'application/json' }, body: JSON.stringify({ fields: toFs(obj).mapValue.fields }) }); return r.ok },
  };
}

/* ---------- Razorpay REST ---------- */
async function rzp(env, path, body, method) {
  const r = await fetch('https://api.razorpay.com/v1/' + path, { method: method || (body ? 'POST' : 'GET'), headers: { authorization: 'Basic ' + btoa(env.RAZORPAY_KEY_ID + ':' + env.RAZORPAY_KEY_SECRET), 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json(); if (!r.ok) throw new Fail(502, (j.error && j.error.description) || 'Payment provider error'); return j;
}

const fmt = t => new Date(t).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'Asia/Kolkata' });
/* add Pro days to a user, once per payment id */
async function grant(env, uid, days, info) {
  const db = fs(env), path = 'entitlements/' + uid, d = (await db.get(path)) || {};
  if (info.paymentId && (d.payments || []).includes(info.paymentId)) return d;
  const until = Math.max(+d.until || 0, Date.now()) + days * DAY;
  const next = { ...d, until, plan: info.plan || d.plan || '', autoRenew: info.subscriptionId ? true : info.paymentId ? false : !!d.autoRenew, // a one-time payment has no auto-renew; gifts keep the current setting
    subscriptionId: info.subscriptionId || d.subscriptionId || null, method: info.method || d.method || '', lastPaymentAt: info.paymentId ? Date.now() : (d.lastPaymentAt || 0),
    payments: [...(d.payments || []).slice(-50), info.paymentId].filter(Boolean), email: info.email || d.email || '' };
  await db.set(path, next);
  if (info.title) await db.add(`inbox/${uid}/items`, { cat: 'pay', act: 'pro', at: Date.now(), title: info.title, body: info.body.replace('{until}', fmt(until)) });
  return next;
}

const FN = {
  async proCheckout(env, u, data) {
    const plan = PLANS[data.plan] ? data.plan : 'yearly', notes = { uid: u.uid, plan, email: u.email };
    if (data.autoRenew) {
      const sub = await rzp(env, 'subscriptions', { plan_id: plan === 'monthly' ? env.RZP_PLAN_MONTHLY : env.RZP_PLAN_YEARLY, total_count: plan === 'monthly' ? 120 : 10, customer_notify: 1, notes });
      return { key: env.RAZORPAY_KEY_ID, subscriptionId: sub.id, plan, amount: PLANS[plan].amt * 100 };
    }
    const o = await rzp(env, 'orders', { amount: PLANS[plan].amt * 100, currency: 'INR', receipt: ('tb_' + u.uid).slice(0, 36), notes });
    return { key: env.RAZORPAY_KEY_ID, orderId: o.id, plan, amount: o.amount };
  },
  async proVerify(env, u, d) {
    const body = d.subscriptionId ? `${d.paymentId}|${d.subscriptionId}` : `${d.orderId}|${d.paymentId}`;
    if (!safeEq(await hmacHex(env.RAZORPAY_KEY_SECRET, body), d.signature)) throw new Fail(403, 'Payment could not be verified');
    const pay = await rzp(env, 'payments/' + encodeURIComponent(d.paymentId));
    if (!['captured', 'authorized'].includes(pay.status)) throw new Fail(409, 'Payment not completed');
    if (pay.notes && pay.notes.uid && pay.notes.uid !== u.uid) throw new Fail(403, 'Payment belongs to another account');
    const plan = PLANS[d.plan] ? d.plan : 'yearly', method = pay.method === 'upi' ? 'UPI' : pay.method === 'card' ? ((pay.card && pay.card.type) === 'debit' ? 'debit card' : 'credit card') : pay.method;
    return grant(env, u.uid, PLANS[plan].days, { plan, paymentId: d.paymentId, subscriptionId: d.subscriptionId, method, email: u.email,
      title: 'Payment successful — you’re Pro! 🎉', body: `₹${PLANS[plan].amt} received via ${method}. Pro is active till {until}.` });
  },
  async proCancelAutoRenew(env, u) {
    const db = fs(env), e = (await db.get('entitlements/' + u.uid)) || {};
    if (e.subscriptionId) { try { await rzp(env, `subscriptions/${e.subscriptionId}/cancel`, { cancel_at_cycle_end: 1 }) } catch (x) { console.log(x.message) } }
    await db.merge('entitlements/' + u.uid, { autoRenew: false }); return { ok: true };
  },
  /* invite friends: a short code that points to the inviter */
  async referCode(env, u) {
    const db = fs(env), me = await db.get('referrers/' + u.uid); if (me && me.code) return { code: me.code, count: me.count || 0 };
    for (let i = 0; i < 6; i++) { const code = 'B' + hex(crypto.getRandomValues(new Uint8Array(3))).toUpperCase();
      if (await db.create('refCodes/' + code, { uid: u.uid, at: Date.now() })) { await db.set('referrers/' + u.uid, { code, count: 0, rewards: [] }); return { code, count: 0 } } }
    throw new Fail(500, 'Try again');
  },
  async referClaim(env, u, data) {
    const db = fs(env), code = String(data.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
    const owner = code && await db.get('refCodes/' + code); if (!owner) throw new Fail(404, 'Invite code not found');
    if (owner.uid === u.uid) throw new Fail(400, 'That’s your own invite code');
    const mine = await db.get('entitlements/' + u.uid); if (mine && (mine.payments || []).length) throw new Fail(400, 'Invite codes are for new members');
    if (!(await db.create('referrals/' + u.uid, { by: owner.uid, code, at: Date.now() }))) throw new Fail(409, 'You’ve already used an invite');
    await grant(env, u.uid, REF_FRIEND_DAYS, { title: `Welcome gift: ${REF_FRIEND_DAYS} days of Pro 🎁`, body: 'A friend invited you, so Pro is on till {until}.' });
    const r = (await db.get('referrers/' + owner.uid)) || { count: 0, rewards: [] }, yearAgo = Date.now() - 365 * DAY, recent = (r.rewards || []).filter(t => t > yearAgo);
    const rewarded = recent.length < REF_MAX_PER_YEAR;
    await db.set('referrers/' + owner.uid, { ...r, count: (r.count || 0) + 1, rewards: rewarded ? [...recent, Date.now()] : recent });
    if (rewarded) await grant(env, owner.uid, REF_INVITER_DAYS, { title: `Your friend joined — +${REF_INVITER_DAYS} days of Pro 🎉`, body: 'Thanks for spreading the word. Pro is now active till {until}.' });
    return { ok: true, days: REF_FRIEND_DAYS };
  },
};

async function webhook(env, req) {
  const raw = await req.text();
  if (!safeEq(await hmacHex(env.RAZORPAY_WEBHOOK_SECRET, raw), req.headers.get('x-razorpay-signature') || '')) return new Response('bad signature', { status: 400 });
  const b = JSON.parse(raw), ev = b.event, sub = b.payload.subscription && b.payload.subscription.entity, pay = b.payload.payment && b.payload.payment.entity;
  const notes = (sub && sub.notes) || (pay && pay.notes) || {}; if (!notes.uid) return new Response('ignored');
  const plan = PLANS[notes.plan] ? notes.plan : 'yearly';
  if (ev === 'subscription.charged' && pay) {
    const method = pay.method === 'upi' ? 'UPI AutoPay' : pay.method === 'card' ? 'card auto-debit' : pay.method;
    await grant(env, notes.uid, PLANS[plan].days, { plan, paymentId: pay.id, subscriptionId: sub && sub.id, method, title: 'Bucks Pro renewed 🎉', body: `₹${PLANS[plan].amt} charged via ${method}. Pro is active till {until}.` });
  } else if (['subscription.cancelled', 'subscription.halted', 'subscription.completed'].includes(ev)) {
    await fs(env).merge('entitlements/' + notes.uid, { autoRenew: false });
    if (ev === 'subscription.halted') await fs(env).add(`inbox/${notes.uid}/items`, { cat: 'pay', act: 'pro', at: Date.now(), title: 'Auto-renew payment failed', body: 'We couldn’t renew Bucks Pro automatically. Open Pro to pay again.' });
  }
  return new Response('ok');
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('origin') || '', cors = { 'access-control-allow-origin': ORIGINS.includes(origin) ? origin : ORIGINS[0], 'access-control-allow-headers': 'authorization, content-type', 'access-control-allow-methods': 'POST, OPTIONS', vary: 'origin' };
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (req.method === 'GET' && url.pathname === '/') return new Response(JSON.stringify({ ok: true, app: 'Track your Bucks payments' }), { headers: { ...cors, 'content-type': 'application/json' } });
    try {
      if (req.method === 'POST' && url.pathname === '/webhook') return await webhook(env, req);
      const m = url.pathname.match(/^\/fn\/(\w+)$/); if (req.method !== 'POST' || !m || !FN[m[1]]) throw new Fail(404, 'Not found');
      const user = await verifyIdToken((req.headers.get('authorization') || '').replace(/^Bearer /, ''), env.FB_PROJECT_ID);
      const body = await req.json().catch(() => ({}));
      const result = await FN[m[1]](env, user, body.data || {});
      return new Response(JSON.stringify({ result }), { headers: { ...cors, 'content-type': 'application/json' } });
    } catch (e) {
      return new Response(JSON.stringify({ error: { message: e instanceof Fail ? e.message : 'Server error' } }), { status: e.status || 500, headers: { ...cors, 'content-type': 'application/json' } });
    }
  },
};
