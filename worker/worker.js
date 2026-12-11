/* Track your Bucks — free payment server (Cloudflare Workers, free plan).
   Replaces Firebase Cloud Functions, so Firebase can stay on the free Spark plan.
   Paste this whole file in Cloudflare dashboard → Workers → your worker → Edit code → Deploy.
   Secrets (Settings → Variables and secrets → type "Secret"):
     RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET,
     RZP_PLAN_MONTHLY, RZP_PLAN_YEARLY            (plan_… IDs from Razorpay → Subscriptions → Plans)
     FB_SERVICE_ACCOUNT  (paste the whole Firebase service-account .json file)
       — or FB_CLIENT_EMAIL + FB_PRIVATE_KEY from that file
   Plain variable: FB_PROJECT_ID = kharcha-app-64d56
   Email: RESEND_API_KEY (secret, from resend.com) · plain variables MAIL_FROM = Track your Bucks <hello@trackyourbucks.com>,
          SUPPORT_EMAIL = trackyourbuckssupport@gmail.com, OWNER_EMAIL = the owner's Google sign-in email (can send update emails)
   Cron trigger: "30 * * * *" (every hour at :30 UTC = every hour on the hour in India) for reminders and the email series
   Endpoints: POST /fn/<name>  (proCheckout, proVerify, proCancelAutoRenew, referCode, referClaim, hello, sync, support, mailPrefs, broadcast, testPush)
              POST /webhook    (Razorpay webhook) · GET /unsub (one-click unsubscribe from tips & offers)                  */

const PLANS = { monthly: { amt: 49, days: 31, label: 'Monthly' }, yearly: { amt: 399, days: 366, label: 'Yearly' } };
const DAY = 864e5;
const REF_INVITER_DAYS = 30, REF_FRIEND_DAYS = 7, REF_MAX_PER_YEAR = 12; // invite rewards
const ORIGINS = ['https://trackyourbucks.com', 'https://thenameischandrashekar.github.io', 'http://localhost:8765'];
const SITE = 'https://trackyourbucks.com/';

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
  const unsigned = b64uJson({ alg: 'RS256', typ: 'JWT' }) + '.' + b64uJson({ iss: clientEmail, scope: 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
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
    del: path => call(path, { method: 'DELETE' }),
    async list(coll) { const out = []; let tok = ''; do { const j = await call(coll + '?pageSize=300' + (tok ? '&pageToken=' + encodeURIComponent(tok) : '')); if (!j) break;
        for (const d of j.documents || []) out.push({ id: d.name.split('/').pop(), ...Object.fromEntries(Object.entries(d.fields || {}).map(([k, x]) => [k, fromFs(x)])) }); tok = j.nextPageToken || ''; } while (tok); return out },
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
  if (info.title) { await db.add(`inbox/${uid}/items`, { cat: 'pay', act: 'pro', at: Date.now(), title: info.title, body: info.body.replace('{until}', fmt(until)) }); await push(env, uid, info.title, info.body.replace('{until}', fmt(until)), './?inbox=1', 'pay').catch(() => {}) }
  if (info.paymentId) { const m = (await member(env, uid)) || {}, to = info.email || m.email || d.email, p = PLANS[info.plan] || {};
    await sendMail(env, to, info.renew ? `Bucks Pro renewed — ₹${p.amt || ''} received` : `Payment received — welcome to Bucks Pro 🎉`, { pre: `Pro is active till ${fmt(until)}.`, title: info.renew ? 'Bucks Pro renewed ✅' : 'You’re Pro! 🎉',
      intro: info.renew ? 'Thanks for staying with us. Your auto-renew payment went through.' : 'Thank you for supporting Track your Bucks. Your payment went through and every Pro feature is now unlocked.',
      items: [['Amount', `₹${p.amt || ''} (${p.label || ''} plan)`], ['Paid via', esc(info.method || '')], ['Pro active till', fmt(until)], ['Payment ID', esc(info.paymentId)], ['Auto-renew', next.autoRenew ? 'On — you can turn it off anytime in Profile → Bucks Pro' : 'Off — we’ll remind you before Pro ends']],
      cta: 'Open Track your Bucks', ctaUrl: OPEN, outro: 'Need an invoice, a refund (within 7 days), or have a question? Just reply to this email.' }, { tag: 'receipt' }).catch(() => {}) }
  return next;
}

/* ---------- Push notifications (Firebase Cloud Messaging, data messages shown by sw.js) ---------- */
async function push(env, uid, title, body, url, tag) {
  const db = fs(env), t = await db.get('pushTokens/' + uid); const toks = Object.keys((t && t.tokens) || {}); if (!toks.length) return 0;
  let sent = 0; const dead = [];
  for (const token of toks.slice(-5)) {
    const r = await fetch(`https://fcm.googleapis.com/v1/projects/${env.FB_PROJECT_ID}/messages:send`, { method: 'POST', headers: { authorization: 'Bearer ' + await gToken(env), 'content-type': 'application/json' },
      body: JSON.stringify({ message: { token, data: { title, body, url: url || './?inbox=1', tag: tag || 'tyb' }, webpush: { headers: { Urgency: 'normal', TTL: '43200' } } } }) });
    if (r.ok) sent++; else if (r.status === 404 || r.status === 400) dead.push(token);
  }
  if (dead.length) { const keep = Object.fromEntries(Object.entries(t.tokens).filter(([k]) => !dead.includes(k))); await db.merge('pushTokens/' + uid, { tokens: keep }).catch(() => {}); }
  return sent;
}
async function notifyUser(env, uid, cat, title, body, url, tag) { // in-app inbox + phone notification
  await fs(env).add(`inbox/${uid}/items`, { cat, act: cat === 'pay' ? 'pro' : '', at: Date.now(), title, body }).catch(() => {});
  return push(env, uid, title, body, url, tag).catch(() => 0);
}

/* ---------- Email (Resend) ---------- */
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
async function unsubLink(env, uid) { return `https://bucks-pay.official-chandrashekar-v.workers.dev/unsub?u=${encodeURIComponent(uid)}&s=${(await hmacHex(env.RAZORPAY_KEY_SECRET, 'unsub:' + uid)).slice(0, 24)}` }
function mailHTML({ pre, title, intro, items, cta, ctaUrl, outro, unsub }) {
  const li = (items || []).map(([h, t]) => `<tr><td style="padding:10px 0;border-bottom:1px solid #eee"><b style="font-size:15px;color:#111">${h}</b>${t ? `<div style="font-size:14px;color:#555;margin-top:2px;line-height:1.5">${t}</div>` : ''}</td></tr>`).join('');
  return `<!doctype html><html><body style="margin:0;background:#f5f5f5;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#111">
<span style="display:none;max-height:0;overflow:hidden">${esc(pre || '')}</span>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f5;padding:24px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#fff;border-radius:20px;overflow:hidden">
<tr><td style="background:#111;padding:22px 28px"><img src="${SITE}icon-192.png" width="40" height="40" alt="" style="border-radius:10px;vertical-align:middle"> <span style="color:#fff;font-weight:800;font-size:19px;letter-spacing:-.3px;vertical-align:middle;margin-left:8px">track your bucks</span></td></tr>
<tr><td style="padding:28px">
<h1 style="margin:0 0 12px;font-size:24px;line-height:1.25;letter-spacing:-.4px">${title}</h1>
<p style="margin:0 0 8px;font-size:15px;line-height:1.6;color:#333">${intro}</p>
${li ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:10px 0">${li}</table>` : ''}
${cta ? `<p style="margin:22px 0"><a href="${ctaUrl || SITE}" style="display:inline-block;background:#111;color:#fff;text-decoration:none;font-weight:700;font-size:15px;padding:14px 26px;border-radius:999px">${cta}</a></p>` : ''}
${outro ? `<p style="margin:0;font-size:14px;line-height:1.6;color:#555">${outro}</p>` : ''}
<p style="margin:22px 0 0;font-size:14px;color:#555">— The Track your Bucks family</p>
</td></tr>
<tr><td style="padding:18px 28px;background:#fafafa;font-size:12px;line-height:1.6;color:#888">Questions or a problem? Just reply to this email, or write to <a href="mailto:trackyourbuckssupport@gmail.com" style="color:#555">trackyourbuckssupport@gmail.com</a>.<br>Track your Bucks · Bengaluru, India · <a href="${SITE}privacy.html" style="color:#888">Privacy</a>${unsub ? ` · <a href="${unsub}" style="color:#888">Unsubscribe from tips &amp; offers</a>` : ''}</td></tr>
</table></td></tr></table></body></html>`;
}
async function sendMail(env, to, subject, parts, opts = {}) {
  if (!env.RESEND_API_KEY || !to) return false;
  const unsub = opts.uid && opts.promo ? await unsubLink(env, opts.uid) : '';
  const headers = unsub ? { 'List-Unsubscribe': `<${unsub}>`, 'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click' } : undefined;
  const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { authorization: 'Bearer ' + env.RESEND_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM || 'Track your Bucks <hello@trackyourbucks.com>', to: [to], reply_to: opts.replyTo || env.SUPPORT_EMAIL || 'trackyourbuckssupport@gmail.com', subject, html: mailHTML({ ...parts, unsub }), headers, tags: opts.tag ? [{ name: 'type', value: opts.tag }] : undefined }) });
  if (!r.ok) console.log('mail', r.status, await r.text());
  return r.ok;
}
const OPEN = SITE + '?source=email', OPEN_PRO = SITE + '?pay=1';
const PRO_LIST = [['☁️ Cloud backup & sync', 'Restore everything on a new phone, automatically.'], ['🧠 Money Coach & health score', 'Personal tips from your own spending, every month.'], ['🎯 Savings goals & savings lock', 'Turn “Goa in May” into a simple monthly number.'],
  ['✨ Smart budget suggestions', 'Budgets worked out from what you really spend.'], ['🧾 Receipt scan, voice entry & statement import', 'Snap a bill, say it, or import your bank CSV.'], ['📊 Analytics & PDF reports', 'Any date range, trends and a report you can share.'], ['👨‍👩‍👧 Family sharing', 'Budget together with your household.']];
const MAILS = {
  welcome: n => ({ subject: 'Welcome to Track your Bucks 👋', parts: { pre: 'Three small steps to a calmer month.', title: `Welcome${n ? ', ' + esc(n) : ''}! 👋`, intro: 'We’re glad you’re here. Track your Bucks helps you plan your month, log every rupee in seconds and know exactly what you can spend today. Here’s how to get the most from it:',
    items: [['1. Set your monthly income and budgets', 'Budget → Categories. Or tap “Suggest budget” to get a starting point.'], ['2. Log spends in 3 taps', 'Tap ＋, type the amount, pick a category. Repeat ones are just one tap under “Recent”.'], ['3. Check “Safe to spend today”', 'One number on Home tells you what you can spend and still finish the month on budget.'], ['🔔 Turn on reminders', 'Profile → Notifications: a daily nudge to log, and alerts before bills are due.']],
    cta: 'Open Track your Bucks', ctaUrl: OPEN, outro: 'Stuck anywhere? Reply to this email — a real person reads every message.' } }),
  tips: n => ({ subject: '3 habits that save ₹2,000 a month', parts: { pre: 'Small habits, big difference.', title: '3 habits that save ₹2,000 a month', intro: `Hi${n ? ' ' + esc(n) : ''}, here are three things people who stick with Track your Bucks do every week:`,
    items: [['Log the small stuff', 'Chai, auto, snacks — these quietly add up to ₹3,000+ a month. Reports → Spending shows your “small spends” total.'], ['Look at the colours', 'Green is safe, yellow is careful, red means stop. Budget → Categories shows every one at a glance.'], ['Pay bills from the app', 'Rent, EMI and card dues sit in one list. Tap Pay, finish in your UPI app, and it’s logged for you.']],
    cta: 'Check today’s number', ctaUrl: OPEN, outro: 'Tip: pull down on any screen to refresh, and long-press nothing — everything is one tap away.' } }),
  pro: n => ({ subject: 'What Bucks Pro unlocks (₹49/month)', parts: { pre: 'Cloud backup, Money Coach, savings goals and more.', title: 'Get more out of every rupee with Bucks Pro', intro: `Hi${n ? ' ' + esc(n) : ''}, everything you use today stays free forever. Bucks Pro adds the tools that help you save more:`,
    items: PRO_LIST, cta: 'See Pro plans', ctaUrl: OPEN_PRO, outro: '₹49 a month, or ₹399 a year (save 32%). Pay with any UPI app or card, cancel anytime, and get a full refund within 7 days if it isn’t for you.' } }),
  trialEnd: n => ({ subject: 'Your Pro trial ends tomorrow', parts: { pre: 'Keep cloud backup, Money Coach and savings goals.', title: 'Your Pro trial ends tomorrow', intro: `Hi${n ? ' ' + esc(n) : ''}, your 7 days of Bucks Pro end tomorrow. Your data stays safe either way — but these will switch off:`,
    items: PRO_LIST.slice(0, 5), cta: 'Keep Pro — ₹49/month', ctaUrl: OPEN_PRO, outro: 'Prefer to pay once? The yearly plan is ₹399 (about ₹33 a month).' } }),
  spotlight: (n, i) => { const f = PRO_LIST[i % PRO_LIST.length]; return { subject: `Pro spotlight: ${f[0].replace(/^\S+\s/, '')}`, parts: { pre: f[1], title: f[0], intro: `Hi${n ? ' ' + esc(n) : ''}, ${f[1]} It’s one of the things Bucks Pro adds to Track your Bucks.`, items: PRO_LIST.filter((_, k) => k !== i % PRO_LIST.length).slice(0, 3), cta: 'Try Bucks Pro', ctaUrl: OPEN_PRO, outro: '₹49/month or ₹399/year · cancel anytime · 7-day refund.' } } },
};
async function member(env, uid) { return (await fs(env).get('members/' + uid)) || null }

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
  /* ---------- emails, reminders and support ---------- */
  async hello(env, u, d) {
    const db = fs(env), m = await member(env, u.uid), name = String(d.name || '').split(' ')[0].slice(0, 30);
    if (!m) { await db.set('members/' + u.uid, { email: u.email, name, joined: Date.now(), trialEnds: +d.trialEnds || 0, unsub: false, sent: {} });
      const w = MAILS.welcome(name); await sendMail(env, u.email, w.subject, w.parts, { tag: 'welcome' }); return { welcomed: true } }
    const up = {}; if (u.email && m.email !== u.email) up.email = u.email; if (name && m.name !== name) up.name = name; if (+d.trialEnds && !m.trialEnds) up.trialEnds = +d.trialEnds;
    if (Object.keys(up).length) await db.merge('members/' + u.uid, up); return { welcomed: false, tips: !m.unsub };
  },
  async sync(env, u, d) {
    const bills = (Array.isArray(d.bills) ? d.bills : []).slice(0, 40).map(b => ({ n: String(b.n || '').slice(0, 40), a: Math.round(+b.a || 0), d: String(b.d || '').slice(0, 10) })).filter(b => b.n && /^\d{4}-\d\d-\d\d$/.test(b.d));
    const up = { remindOn: !!d.remindOn, remindAt: /^\d\d:\d\d$/.test(d.remindAt) ? d.remindAt : '21:00', billsOn: d.billsOn !== false, bills, lastLog: String(d.lastLog || '').slice(0, 10), proUntil: +d.proUntil || 0, autoRenew: !!d.autoRenew, syncedAt: Date.now() };
    if (!(await member(env, u.uid))) await fs(env).set('members/' + u.uid, { email: u.email, name: '', joined: Date.now(), unsub: false, sent: {}, ...up }); else await fs(env).merge('members/' + u.uid, up);
    return { ok: true };
  },
  async testPush(env, u) { return { sent: await push(env, u.uid, 'Push is working ✅', 'You’ll get reminders here even when Track your Bucks is closed.', './', 'test') } },
  async mailPrefs(env, u, d) { await fs(env).merge('members/' + u.uid, { unsub: !d.tips }); return { tips: !!d.tips } },
  async support(env, u, d) {
    const msg = String(d.message || '').trim().slice(0, 3000), subj = String(d.subject || 'Help').trim().slice(0, 80); if (msg.length < 5) throw new Fail(400, 'Please write a little more');
    const db = fs(env), m = (await member(env, u.uid)) || {}; if (Date.now() - (+m.lastSupport || 0) < 60e3) throw new Fail(429, 'Please wait a minute before sending another message');
    await db.merge('members/' + u.uid, { lastSupport: Date.now() }).catch(() => {});
    const ok = await sendMail(env, env.SUPPORT_EMAIL || 'trackyourbuckssupport@gmail.com', `[Support] ${subj}`, { title: esc(subj), intro: `From <b>${esc(u.email || 'unknown')}</b> (user ${esc(u.uid.slice(0, 8))}…)`, items: [['Message', esc(msg).replace(/\n/g, '<br>')], ['App info', esc(String(d.meta || '').slice(0, 300))]], outro: 'Reply to this email to answer the user directly.' }, { replyTo: u.email || undefined, tag: 'support' });
    if (!ok) throw new Fail(502, 'Could not send right now — email trackyourbuckssupport@gmail.com instead');
    if (u.email) await sendMail(env, u.email, 'We got your message 🙌', { pre: 'We usually reply within 2 working days.', title: 'Thanks — we got your message', intro: 'A real person from the Track your Bucks family will reply within 2 working days, usually sooner. Here’s what you sent:', items: [[esc(subj), esc(msg).replace(/\n/g, '<br>')]], outro: 'Want to add something? Just reply to this email.' }, { tag: 'support-ack' });
    return { ok: true };
  },
  async broadcast(env, u, d) {
    if (!env.OWNER_EMAIL || u.email !== env.OWNER_EMAIL) throw new Fail(403, 'Only the owner can send updates');
    const parts = { pre: String(d.pre || '').slice(0, 140), title: esc(d.title || d.subject), intro: esc(d.intro || '').replace(/\n/g, '<br>'), items: (d.items || []).slice(0, 8).map(([h, t]) => [esc(h), esc(t)]), cta: d.cta ? esc(d.cta) : 'Open Track your Bucks', ctaUrl: OPEN };
    if (d.test) { await sendMail(env, u.email, '[Test] ' + d.subject, parts, { uid: u.uid, promo: true, tag: 'update' }); return { sent: 1, test: true } }
    const id = String(d.id || d.subject).slice(0, 40), db = fs(env), all = await db.list('members'); let sent = 0, left = 0;
    for (const m of all) { if (m.unsub || !m.email || (m.sent && m.sent.bc === id)) continue; if (sent >= 90) { left++; continue }
      if (await sendMail(env, m.email, d.subject, parts, { uid: m.id, promo: true, tag: 'update' })) { sent++; await db.merge('members/' + m.id, { sent: { ...(m.sent || {}), bc: id } }) } }
    if (d.push) for (const m of all) await notifyUser(env, m.id, 'app', d.subject, String(d.intro || '').slice(0, 140), './', 'update');
    return { sent, left, note: left ? 'Free email limit is 100 a day — send again tomorrow to reach the rest.' : '' };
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
    await grant(env, notes.uid, PLANS[plan].days, { plan, paymentId: pay.id, subscriptionId: sub && sub.id, method, renew: true, title: 'Bucks Pro renewed 🎉', body: `₹${PLANS[plan].amt} charged via ${method}. Pro is active till {until}.` });
  } else if (['subscription.cancelled', 'subscription.halted', 'subscription.completed'].includes(ev)) {
    await fs(env).merge('entitlements/' + notes.uid, { autoRenew: false });
    const m = (await member(env, notes.uid)) || {}, to = m.email || notes.email;
    if (ev === 'subscription.halted') { await notifyUser(env, notes.uid, 'pay', 'Auto-renew payment failed', 'We couldn’t renew Bucks Pro automatically. Open Pro to pay again.', './?pay=1', 'pay');
      await sendMail(env, to, 'Your Bucks Pro renewal didn’t go through', { title: 'We couldn’t renew Bucks Pro', intro: 'Your bank or UPI app declined the automatic payment. Pro stays on for a few days of grace, so nothing is lost.', items: [['What to do', 'Open Track your Bucks → Bucks Pro and pay once with any UPI app or card.']], cta: 'Renew Pro', ctaUrl: OPEN_PRO, outro: 'If money was taken but Pro didn’t renew, reply to this email with a screenshot and we’ll fix it.' }, { tag: 'renew-failed' }) }
    if (ev === 'subscription.cancelled') await sendMail(env, to, 'Auto-renew is now off', { title: 'Auto-renew is off', intro: 'You won’t be charged again. You keep Bucks Pro until the end of the period you’ve paid for, and we’ll remind you before it ends.', cta: 'Open Track your Bucks', ctaUrl: OPEN, outro: 'Changed your mind? You can turn auto-renew back on from Profile → Bucks Pro.' }, { tag: 'cancelled' });
  }
  return new Response('ok');
}

/* ---------- hourly job: reminders to log, bill alerts, the gentle email series ---------- */
async function hourly(env) {
  const db = fs(env), now = Date.now(), ist = new Date(now + 5.5 * 3600e3), hour = ist.getUTCHours(), today = ist.toISOString().slice(0, 10);
  const tomorrow = new Date(now + 5.5 * 3600e3 + DAY).toISOString().slice(0, 10); let mails = 0; const MAX_MAILS = 80;
  const all = await db.list('members');
  for (const m of all) {
    const up = {}, sent = { ...(m.sent || {}) }; let touched = false; const pro = (+m.proUntil || 0) > now;
    try {
      /* 1. daily nudge to log, at the user's chosen hour, only if nothing was logged today */
      if (m.remindOn && parseInt(m.remindAt || '21', 10) === hour && m.lastLog !== today && m.lastRemind !== today) {
        await push(env, m.id, 'Did you spend anything today? 📝', 'Log it in 3 taps — it keeps “Safe to spend” right.', './?add=1', 'daily'); up.lastRemind = today }
      /* 2. bills due today or tomorrow, at 9 am */
      if (hour === 9 && m.billsOn !== false && (m.bills || []).length) {
        const due = m.bills.filter(b => (b.d === today || b.d === tomorrow) && !(m.billSent || {})[b.n + b.d]);
        if (due.length) { const t = due.length === 1 ? `${due[0].n} ₹${due[0].a.toLocaleString('en-IN')} is due ${due[0].d === today ? 'today' : 'tomorrow'}` : `${due.length} bills due soon`;
          const body = due.length === 1 ? 'Tap to pay with any UPI app and it’s logged for you.' : due.map(b => `${b.n} ₹${b.a.toLocaleString('en-IN')} (${b.d === today ? 'today' : 'tomorrow'})`).join(' · ');
          await notifyUser(env, m.id, 'bill', '⏰ ' + t, body, './', 'bills'); const bs = {}; for (const [k, v] of Object.entries(m.billSent || {})) if (k.slice(-10) >= today) bs[k] = v; due.forEach(b => bs[b.n + b.d] = now); up.billSent = bs } }
      /* 3. Pro ending soon (paid, auto-renew off), at 10 am */
      if (hour === 10 && pro && !m.autoRenew && m.proUntil - now < 3 * DAY && sent.expire !== m.proUntil) {
        await notifyUser(env, m.id, 'pay', 'Bucks Pro ends on ' + fmt(m.proUntil), 'Renew to keep cloud backup, Money Coach and savings goals.', './?pay=1', 'pay');
        if (m.email && mails < MAX_MAILS && await sendMail(env, m.email, 'Your Bucks Pro ends on ' + fmt(m.proUntil), { title: 'Bucks Pro ends on ' + fmt(m.proUntil), intro: 'Your data is always safe. Renew to keep these switched on:', items: PRO_LIST.slice(0, 4), cta: 'Renew Pro', ctaUrl: OPEN_PRO }, { tag: 'expiring' })) mails++;
        sent.expire = m.proUntil; touched = true }
      /* 4. the gentle email series (tips & offers; respects unsubscribe), at 11 am */
      if (hour === 11 && m.email && !m.unsub && mails < MAX_MAILS) {
        const age = (now - (+m.joined || now)) / DAY; let k = null, mail = null;
        if (m.trialEnds && !pro && m.trialEnds - now > 0 && m.trialEnds - now < 1.6 * DAY && !sent.trialEnd) { k = 'trialEnd'; mail = MAILS.trialEnd(m.name) }
        else if (age >= 3 && !sent.tips) { k = 'tips'; mail = MAILS.tips(m.name) }
        else if (age >= 7 && !sent.pro && !pro) { k = 'pro'; mail = MAILS.pro(m.name) }
        else if (age >= 21 && !pro && now - (+sent.lastPromo || +sent.pro || 0) > 30 * DAY) { k = 'spot'; mail = MAILS.spotlight(m.name, +sent.spotI || 0); sent.spotI = (+sent.spotI || 0) + 1 }
        if (mail && await sendMail(env, m.email, mail.subject, mail.parts, { uid: m.id, promo: true, tag: k })) { mails++; sent[k] = now; if (k !== 'tips') sent.lastPromo = now; touched = true }
      }
      if (touched) up.sent = sent; if (Object.keys(up).length) await db.merge('members/' + m.id, up);
    } catch (e) { console.log('member', m.id, e.message) }
  }
  return { members: all.length, mails, hour };
}
async function unsubscribe(env, url) {
  const uid = url.searchParams.get('u') || '', sig = url.searchParams.get('s') || '';
  const ok = uid && safeEq(sig, (await hmacHex(env.RAZORPAY_KEY_SECRET, 'unsub:' + uid)).slice(0, 24));
  if (ok) await fs(env).merge('members/' + uid, { unsub: true });
  return new Response(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font-family:-apple-system,Segoe UI,sans-serif;background:#f5f5f5;display:grid;place-items:center;min-height:90vh;margin:0"><div style="background:#fff;border-radius:20px;padding:28px;max-width:420px;margin:16px;text-align:center"><img src="${SITE}icon-192.png" width="56" style="border-radius:14px"><h2>${ok ? 'You’re unsubscribed' : 'Link not valid'}</h2><p style="color:#555;line-height:1.6">${ok ? 'You won’t get tips & offers emails any more. Payment receipts and replies to your support messages will still reach you. You can turn tips back on in the app: Profile → Notifications.' : 'Please use the link from your latest email.'}</p><a href="${SITE}" style="color:#111;font-weight:700">Open Track your Bucks</a></div></body>`, { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(hourly(env).then(r => console.log('hourly', JSON.stringify(r))).catch(e => console.log('hourly failed', e.message))) },
  async fetch(req, env) {
    const origin = req.headers.get('origin') || '', cors = { 'access-control-allow-origin': ORIGINS.includes(origin) ? origin : ORIGINS[0], 'access-control-allow-headers': 'authorization, content-type', 'access-control-allow-methods': 'POST, OPTIONS', vary: 'origin' };
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (url.pathname === '/unsub' && (req.method === 'GET' || req.method === 'POST')) return unsubscribe(env, url);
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
