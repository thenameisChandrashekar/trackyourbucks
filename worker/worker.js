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
   GET /geo → the visitor's country (from Cloudflare), used to pick the default currency
   Voice entry: Settings → Bindings → Add → Workers AI, variable name AI. GET /stt says if it is on; POST /stt?lang=kn (a short WAV) → {text}. Audio is never stored.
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
  let head, pay; try { head = JSON.parse(new TextDecoder().decode(fromB64u(h))); pay = JSON.parse(new TextDecoder().decode(fromB64u(p))); } catch (e) { throw new Fail(401, 'Sign in again'); }
  if (Date.now() - jwkCache.at > 3600e3) { const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'); jwkCache = { at: Date.now(), keys: (await r.json()).keys || [] } }
  const jwk = jwkCache.keys.find(k => k.kid === head.kid); if (!jwk || head.alg !== 'RS256') throw new Fail(401, 'Sign in again');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  let ok = false; try { ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64u(s), enc.encode(h + '.' + p)); } catch (e) { throw new Fail(401, 'Sign in again'); }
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
  if (info.paymentId && !info.title) { const mm = (await member(env, uid)) || {}; info.title = tx(mm, 'pro'); info.body = tx(mm, 'proB', '{until}') }
  if (info.title) { await db.add(`inbox/${uid}/items`, { cat: 'pay', act: 'pro', at: Date.now(), title: info.title, body: info.body.replace('{until}', fmt(until)) }); await push(env, uid, info.title, info.body.replace('{until}', fmt(until)), './?inbox=1', 'pay').catch(() => {}) }
  if (info.paymentId) { const m = (await member(env, uid)) || {}, to = info.email || m.email || d.email, p = PLANS[info.plan] || {};
    await sendMail(env, to, info.renew ? `Bucks Pro renewed — ₹${p.amt || ''} received` : `Payment received — welcome to Bucks Pro 🎉`, { kicker: 'Receipt', pre: `Pro is active till ${fmt(until)}.`, title: info.renew ? 'Bucks Pro renewed ✅' : 'You’re Pro! 🎉',
      intro: info.renew ? 'Thanks for staying with us — your renewal went through.' : 'Thank you! Every Pro feature is now unlocked.',
      items: [['Amount', `₹${p.amt || ''} (${p.label || ''} plan)`], ['Paid via', esc(info.method || '')], ['Pro active till', fmt(until)], ['Payment ID', esc(info.paymentId)], ['Auto-renew', next.autoRenew ? 'On — you can turn it off anytime in Profile → Bucks Pro' : 'Off — we’ll remind you before Pro ends']],
      cta: 'Open Track your Bucks', ctaUrl: OPEN, outro: 'Invoice, refund (within 7 days) or a question? Just reply.' }, { tag: 'receipt' }).catch(() => {}) }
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
function mailHTML({ pre, kicker, title, intro, items, stats, cta, ctaUrl, outro, unsub }) {
  const F = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
  const st = (stats || []).length ? `<tr><td style="padding:4px 32px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>${stats.map(([l, v, c]) => `<td width="${Math.floor(100 / stats.length)}%" style="padding:0 4px"><div style="background:#f6f5f2;border-radius:16px;padding:14px 12px;text-align:center"><div style="font-size:11px;letter-spacing:.8px;text-transform:uppercase;color:#8a8a8a;font-weight:700">${l}</div><div style="font-size:20px;font-weight:800;letter-spacing:-.4px;color:${c || '#111'};margin-top:4px">${v}</div></div></td>`).join('')}</tr></table></td></tr>` : '';
  const li = (items || []).map(([h, t], i) => `<tr><td valign="top" width="34" style="padding:12px 0"><div style="width:26px;height:26px;border-radius:9px;background:#111;color:#fff;font-size:12px;font-weight:800;line-height:26px;text-align:center">${i + 1}</div></td><td style="padding:12px 0 12px 10px;border-bottom:1px solid #f0efeb"><div style="font-size:15px;font-weight:700;color:#111">${h}</div>${t ? `<div style="font-size:14px;color:#5b5b5b;margin-top:3px;line-height:1.55">${t}</div>` : ''}</td></tr>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light only"><title>${esc(String(title || '').replace(/<[^>]+>/g, ''))}</title></head>
<body style="margin:0;padding:0;background:#efede8;font-family:${F};color:#111;-webkit-font-smoothing:antialiased">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">${esc(pre || '')}&#8203;&nbsp;&#8203;&nbsp;&#8203;&nbsp;</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#efede8"><tr><td align="center" style="padding:28px 14px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:540px">
<tr><td style="padding:0 6px 16px"><table role="presentation" cellpadding="0" cellspacing="0"><tr><td><img src="${SITE}icon-192.png" width="34" height="34" alt="" style="display:block;border-radius:10px"></td><td style="padding-left:10px;font-size:17px;font-weight:800;letter-spacing:-.4px;color:#111">track your bucks</td></tr></table></td></tr>
<tr><td style="background:#ffffff;border-radius:26px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.04)">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0">
<tr><td style="background:#0f0f11;background-image:linear-gradient(135deg,#0f0f11 0%,#1f1d24 60%,#2a2433 100%);padding:34px 32px 30px">
${kicker ? `<div style="font-size:11px;letter-spacing:1.6px;font-weight:800;color:#b9b3c9;text-transform:uppercase;margin-bottom:10px">${kicker}</div>` : ''}
<div style="font-size:26px;line-height:1.22;font-weight:800;letter-spacing:-.6px;color:#ffffff">${title}</div>
${pre ? `<div style="font-size:15px;line-height:1.5;color:#c9c6cf;margin-top:10px">${esc(pre)}</div>` : ''}
</td></tr>
<tr><td style="height:4px;background:linear-gradient(90deg,#7c5cff,#22c55e,#f59e0b);font-size:0;line-height:0">&nbsp;</td></tr>
${intro ? `<tr><td style="padding:26px 32px 6px;font-size:15.5px;line-height:1.65;color:#2b2b2b">${intro}</td></tr>` : '<tr><td style="height:18px"></td></tr>'}
${st}
${li ? `<tr><td style="padding:4px 32px 4px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">${li}</table></td></tr>` : ''}
${cta ? `<tr><td style="padding:22px 32px 6px"><a href="${ctaUrl || SITE}" style="display:inline-block;background:#111;color:#ffffff;text-decoration:none;font-weight:700;font-size:15px;padding:15px 28px;border-radius:999px">${cta} &nbsp;→</a></td></tr>` : ''}
${outro ? `<tr><td style="padding:16px 32px 0;font-size:14px;line-height:1.6;color:#6b6b6b">${outro}</td></tr>` : ''}
<tr><td style="padding:22px 32px 30px;font-size:14px;color:#6b6b6b">— Team Track your Bucks</td></tr>
</table></td></tr>
<tr><td style="padding:20px 10px 6px;text-align:center;font-size:12px;line-height:1.7;color:#8d8a83">Reply to this email anytime — a real person reads it.<br>
<a href="${SITE}" style="color:#5f5c55;text-decoration:none;font-weight:700">trackyourbucks.com</a> · <a href="${SITE}privacy.html" style="color:#8d8a83">Privacy</a>${unsub ? ` · <a href="${unsub}" style="color:#8d8a83">Unsubscribe from tips</a>` : ''}<br>Bengaluru, India</td></tr>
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
  welcome: n => ({ subject: 'Welcome to Track your Bucks 👋', parts: { kicker: 'Welcome', pre: 'Three small habits to a calmer month.', title: `Hi${n ? ' ' + esc(n) : ''}, let’s make this month calm.`,
    intro: 'You’re set up. Three small habits and you’ll always know where your money stands:',
    items: [['Plan once', 'Bills, daily spends and yearly costs — all in one plan.'], ['Log in 3 taps', 'Tap ＋ right after you pay. Swipe the logo when a bill is paid.'], ['Check one number', '“Safe to spend” tells you what’s left for today.']],
    cta: 'Open Track your Bucks', ctaUrl: OPEN } }),
  tips: n => ({ subject: '3 habits that save ₹2,000 a month', parts: { kicker: 'Money tips', pre: 'Small habits, big difference.', title: '3 habits that save ₹2,000 a month',
    intro: `Hi${n ? ' ' + esc(n) : ''}, people who stick with Track your Bucks do these every week:`,
    items: [['Log the small stuff', 'Chai, auto, snacks — they quietly add up to ₹3,000+ a month.'], ['Watch the colours', 'Green is safe, yellow careful, red means pause.'], ['Swipe bills paid', 'Rent, EMI and card dues — one swipe and it’s logged.']],
    cta: 'Check today’s number', ctaUrl: OPEN } }),
  pro: n => ({ subject: 'What Bucks Pro unlocks (₹49/month)', parts: { kicker: 'Bucks Pro', pre: 'Backup, Money Coach, goals and more.', title: 'More from every rupee',
    intro: `Hi${n ? ' ' + esc(n) : ''}, everything you use today stays free. Pro adds:`, items: PRO_LIST.slice(0, 4),
    cta: 'See Pro plans', ctaUrl: OPEN_PRO, outro: '₹49/month or ₹399/year · cancel anytime · 7-day refund.' } }),
  trialEnd: n => ({ subject: 'Your Pro trial ends tomorrow', parts: { kicker: 'Heads up', pre: 'Your data stays safe either way.', title: 'Your Pro trial ends tomorrow',
    intro: `Hi${n ? ' ' + esc(n) : ''}, your data stays safe — but these switch off unless you keep Pro:`, items: PRO_LIST.slice(0, 4),
    cta: 'Keep Pro — ₹49/month', ctaUrl: OPEN_PRO, outro: 'Prefer to pay once? ₹399 a year — about ₹33 a month.' } }),
  spotlight: (n, i) => { const f = PRO_LIST[i % PRO_LIST.length]; return { subject: `Pro spotlight: ${f[0].replace(/^\S+\s/, '')}`, parts: { kicker: 'Pro spotlight', pre: f[1], title: f[0],
    intro: `Hi${n ? ' ' + esc(n) : ''}, ${f[1]} It’s one of the things Bucks Pro adds.`, items: PRO_LIST.filter((_, k) => k !== i % PRO_LIST.length).slice(0, 3),
    cta: 'Try Bucks Pro', ctaUrl: OPEN_PRO, outro: '₹49/month or ₹399/year · cancel anytime · 7-day refund.' } } },
  recap: (n, m, label, nextLabel) => { const mo = m.mon || {}, sp = +mo.spent || 0, inc = +mo.income || 0, sv = inc - sp;
    return { subject: `Your ${label} in numbers`, parts: { kicker: 'Monthly recap', pre: `${money(m, sp)} spent${inc ? ' · ' + (sv >= 0 ? money(m, sv) + ' saved' : money(m, -sv) + ' over income') : ''}.`, title: `Your ${label} in numbers`,
      intro: `Hi${n ? ' ' + esc(n) : ''}, here’s how ${label} went:`,
      stats: [['Spent', money(m, sp)], ['Income', inc ? money(m, inc) : '—'], [sv >= 0 ? 'Saved' : 'Over', inc ? money(m, Math.abs(sv)) : '—', sv >= 0 ? '#16a34a' : '#dc2626']],
      items: (mo.top || []).slice(0, 3).map(([nm, a]) => [esc(nm), money(m, a) + (sp ? ` · ${Math.round(a / sp * 100)}% of spending` : '')]),
      cta: `Plan ${nextLabel}`, ctaUrl: OPEN, outro: 'Tip: the top category is usually the easiest one to trim by 10%.' } } },
};
const money = (m, v) => (m.sym || '₹') + Math.round(+v || 0).toLocaleString(m.grp === 'intl' ? 'en-US' : 'en-IN');
const localNow = m => new Date(Date.now() + (Number.isFinite(+m.tz) ? +m.tz : 330) * 60000); // read with getUTC*
const ymOf = d => d.toISOString().slice(0, 7);
const monLabel = ym => new Date(ym + '-15T00:00:00Z').toLocaleDateString('en-US', { month: 'long', timeZone: 'UTC' });
/* push texts arrive translated from the phone; English is the fallback */
const PT = { daily: 'Did you spend anything today? 📝', dailyB: 'Log it in 3 taps — keeps “Safe to spend” right.', dueTm: '@ is due tomorrow', dueTd: '@ is due today', dueB: 'Swipe to log it paid — takes a second.', many: '@ bills due soon', today: 'today', tomorrow: 'tomorrow',
  week: 'Your week: @ spent 📊', under: '@ under budget. Tap for details.', over: '@ over budget. Tap for details.', month: 'New month, fresh start 🌱', monthB: '@ to spend wisely this month.',
  catch: 'Quick catch-up? 👋', catchB: 'Just log the big ones — takes a minute.', first: 'Log your first spend ✍️', firstB: 'Tap + after your next payment — that’s it.', proEnd: 'Bucks Pro ends on @', proEndB: 'Renew to keep backup, Coach and goals.', pro: 'You’re Pro! 🎉', proB: 'Active till @. Thank you!' };
const tx = (m, k, v) => String(((m && m.msg) || {})[k] || PT[k]).replace('@', () => v == null ? '' : v);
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
    const num = v => Math.round(+v || 0), str = (v, n) => String(v == null ? '' : v).slice(0, n), msg = {};
    if (d.msg && typeof d.msg === 'object') for (const k of Object.keys(PT)) if (typeof d.msg[k] === 'string' && d.msg[k].trim()) msg[k] = d.msg[k].slice(0, 160);
    const wk = d.wk && /^\d{4}-\d\d-\d\d$/.test(d.wk.from) ? { from: d.wk.from, spent: num(d.wk.spent), budget: num(d.wk.budget) } : null;
    const mon = d.mon && /^\d{4}-\d\d$/.test(d.mon.ym) ? { ym: d.mon.ym, spent: num(d.mon.spent), income: num(d.mon.income), top: (Array.isArray(d.mon.top) ? d.mon.top : []).slice(0, 3).map(x => [str(x && x[0], 30), num(x && x[1])]) } : null;
    const tz = Math.max(-720, Math.min(840, num(d.tz)));
    const up = { remindOn: !!d.remindOn, remindAt: /^\d\d:\d\d$/.test(d.remindAt) ? d.remindAt : '21:00', billsOn: d.billsOn !== false, bills, lastLog: String(d.lastLog || '').slice(0, 10), proUntil: +d.proUntil || 0, autoRenew: !!d.autoRenew, syncedAt: Date.now(),
      notifOn: !!d.notifOn, lang: str(d.lang || 'en', 5), cur: str(d.cur || 'INR', 4), sym: str(d.sym || '₹', 6), grp: d.grp === 'intl' ? 'intl' : 'in', tz: d.tz == null ? 330 : tz, hasEntry: !!d.hasEntry, setupAt: num(d.setupAt), wk, mon, plan: num(d.plan), msg };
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
    if (u.email) await sendMail(env, u.email, 'We got your message 🙌', { kicker: 'Support', pre: 'We reply within 2 working days, usually sooner.', title: 'Thanks — we got your message', intro: 'A real person will reply within 2 working days, usually sooner. Here’s what you sent:', items: [[esc(subj), esc(msg).replace(/\n/g, '<br>')]], outro: 'Want to add something? Just reply to this email.' }, { tag: 'support-ack' });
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
      await sendMail(env, to, 'Your Bucks Pro renewal didn’t go through', { kicker: 'Payment', pre: 'Pro stays on for a few grace days.', title: 'We couldn’t renew Bucks Pro', intro: 'Your bank or UPI app declined the payment. Nothing is lost — Pro stays on for a few grace days.', items: [['Pay once from the app', 'Profile → Bucks Pro → any UPI app or card.']], cta: 'Renew Pro', ctaUrl: OPEN_PRO, outro: 'Money taken but Pro not renewed? Reply with a screenshot and we’ll fix it.' }, { tag: 'renew-failed' }) }
    if (ev === 'subscription.cancelled') await sendMail(env, to, 'Auto-renew is now off', { kicker: 'Bucks Pro', pre: 'No more charges.', title: 'Auto-renew is off', intro: 'No more charges. Pro stays on till the end of your paid period — we’ll remind you before it ends.', cta: 'Open Track your Bucks', ctaUrl: OPEN, outro: 'Changed your mind? Turn it back on in Profile → Bucks Pro.' }, { tag: 'cancelled' });
  }
  return new Response('ok');
}

/* ---------- hourly job: reminders to log, bill alerts, the gentle email series ---------- */
async function hourly(env) {
  const db = fs(env), now = Date.now(); let mails = 0, pushes = 0; const MAX_MAILS = 80;
  const all = await db.list('members');
  for (const m of all) {
    const up = {}, sent = { ...(m.sent || {}) }; let touched = false; const pro = (+m.proUntil || 0) > now;
    const L = localNow(m), hour = L.getUTCHours(), today = L.toISOString().slice(0, 10), dow = L.getUTCDay(), dom = L.getUTCDate(), ym = ymOf(L);
    const tomorrow = new Date(L.getTime() + DAY).toISOString().slice(0, 10), on = m.notifOn !== false && (m.notifOn || m.remindOn || m.billsOn);
    const P = async (k, kb, v, vb, url, tag) => { await push(env, m.id, tx(m, k, v), tx(m, kb, vb), url, tag); pushes++ };
    try {
      /* N6. day 1, 8 pm: set up but nothing logged yet */
      if (hour === 20 && on && !m.hasEntry && +m.setupAt && now - m.setupAt < 1.5 * DAY && !sent.first) { await P('first', 'firstB', '', '', './?add=1', 'daily'); sent.first = now; touched = true; up.lastRemind = today }
      /* N4. 8 pm after 3+ days without an entry (once per quiet spell) */
      else if (hour === 20 && on && m.hasEntry && m.lastLog && (Date.parse(today) - Date.parse(m.lastLog)) / DAY >= 3 && sent.catch !== m.lastLog) { await P('catch', 'catchB', '', '', './?add=1', 'daily'); sent.catch = m.lastLog; touched = true; up.lastRemind = today }
      /* P1. daily nudge at the user's chosen time, only if nothing was logged today */
      if (m.remindOn && parseInt(m.remindAt || '21', 10) === hour && m.lastLog !== today && m.lastRemind !== today && up.lastRemind !== today) { await P('daily', 'dailyB', '', '', './?add=1', 'daily'); up.lastRemind = today }
      /* P2–P4. bills due today or tomorrow, at 9 am */
      if (hour === 9 && m.billsOn !== false && (m.bills || []).length) {
        const due = m.bills.filter(b => (b.d === today || b.d === tomorrow) && !(m.billSent || {})[b.n + b.d]);
        if (due.length) { const w = b => b.d === today ? tx(m, 'today') : tx(m, 'tomorrow');
          const t = due.length === 1 ? '⏰ ' + tx(m, due[0].d === today ? 'dueTd' : 'dueTm', `${due[0].n} ${money(m, due[0].a)}`) : '⏰ ' + tx(m, 'many', due.length);
          const body = due.length === 1 ? tx(m, 'dueB') : due.map(b => `${b.n} ${money(m, b.a)} (${w(b)})`).join(' · ');
          await notifyUser(env, m.id, 'bill', t, body, './', 'bills'); pushes++; const bs = {}; for (const [k, v] of Object.entries(m.billSent || {})) if (k.slice(-10) >= today) bs[k] = v; due.forEach(b => bs[b.n + b.d] = now); up.billSent = bs } }
      /* N1. Sunday 7 pm: the week in one line */
      if (dow === 0 && hour === 19 && on && m.wk && sent.week !== today) { const mon = new Date(L.getTime() - 6 * DAY).toISOString().slice(0, 10);
        if (m.wk.from === mon && m.wk.spent > 0) { const d = m.wk.budget - m.wk.spent; await P('week', d >= 0 ? 'under' : 'over', money(m, m.wk.spent), money(m, Math.abs(d)), './?tab=budget', 'week') }
        sent.week = today; touched = true }
      /* N2. the 1st, 9 am: new month */
      if (dom === 1 && hour === 9 && on && +m.plan > 0 && sent.month !== ym) { await P('month', 'monthB', '', money(m, m.plan), './', 'month'); sent.month = ym; touched = true }
      /* P12. Pro ending soon (paid, auto-renew off), at 10 am */
      if (hour === 10 && pro && !m.autoRenew && m.proUntil - now < 3 * DAY && sent.expire !== m.proUntil) {
        await notifyUser(env, m.id, 'pay', tx(m, 'proEnd', fmt(m.proUntil)), tx(m, 'proEndB'), './?pay=1', 'pay'); pushes++;
        if (m.email && mails < MAX_MAILS && await sendMail(env, m.email, 'Your Bucks Pro ends on ' + fmt(m.proUntil), { kicker: 'Heads up', pre: 'Your data is always safe.', title: 'Bucks Pro ends on ' + fmt(m.proUntil), intro: 'Renew to keep these switched on:', items: PRO_LIST.slice(0, 4), cta: 'Renew Pro', ctaUrl: OPEN_PRO }, { tag: 'expiring' })) mails++;
        sent.expire = m.proUntil; touched = true }
      /* N3. the 1st, 10 am: last month in numbers (tips & offers list) */
      if (dom === 1 && hour === 10 && m.email && !m.unsub && mails < MAX_MAILS && m.mon) { const prev = ymOf(new Date(Date.UTC(L.getUTCFullYear(), L.getUTCMonth() - 1, 15)));
        if (m.mon.ym === prev && m.mon.spent > 0 && sent.recap !== prev) { const r = MAILS.recap(m.name, m, monLabel(prev), monLabel(ym));
          if (await sendMail(env, m.email, r.subject, r.parts, { uid: m.id, promo: true, tag: 'recap' })) { mails++; sent.recap = prev; touched = true } } }
      /* E2–E5. the gentle email series (tips & offers; respects unsubscribe), at 11 am */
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
  return { members: all.length, mails, pushes };
}
async function unsubscribe(env, url) {
  const uid = url.searchParams.get('u') || '', sig = url.searchParams.get('s') || '';
  const ok = uid && safeEq(sig, (await hmacHex(env.RAZORPAY_KEY_SECRET, 'unsub:' + uid)).slice(0, 24));
  if (ok) await fs(env).merge('members/' + uid, { unsub: true });
  return new Response(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font-family:-apple-system,Segoe UI,sans-serif;background:#f5f5f5;display:grid;place-items:center;min-height:90vh;margin:0"><div style="background:#fff;border-radius:20px;padding:28px;max-width:420px;margin:16px;text-align:center"><img src="${SITE}icon-192.png" width="56" style="border-radius:14px"><h2>${ok ? 'You’re unsubscribed' : 'Link not valid'}</h2><p style="color:#555;line-height:1.6">${ok ? 'You won’t get tips & offers emails any more. Payment receipts and replies to your support messages will still reach you. You can turn tips back on in the app: Profile → Notifications.' : 'Please use the link from your latest email.'}</p><a href="${SITE}" style="color:#111;font-weight:700">Open Track your Bucks</a></div></body>`, { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

/* ---------- voice entry: speech to text for phones that can't do it themselves (Workers AI, free daily allowance) ---------- */
const STT_LANG = { bnbd: 'bn', fil: 'tl' }, STT_OK = new Set(['en', 'hi', 'kn', 'ta', 'te', 'mr', 'bn', 'ml', 'gu', 'ne', 'si', 'ur', 'ar', 'es', 'fr', 'de', 'pt', 'id', 'ms', 'tl']), STT_MAX = 400000, sttHits = new Map();
/* a few correctly spelled examples keep Whisper in the right script */
const STT_HINT = {"kn": "ಆಟೋಗೆ ಏಳುನೂರ ಎಂಬತ್ತೈದು ರೂಪಾಯಿ. ಊಟಕ್ಕೆ ನೂರ ಮೂವತ್ತು ರೂಪಾಯಿ. ತರಕಾರಿಗೆ ಇನ್ನೂರ ಐವತ್ತು ರೂಪಾಯಿ. ಪೆಟ್ರೋಲ್‌ಗೆ ಐನೂರ ಅರವತ್ತು ರೂಪಾಯಿ. ಆಟೋಗೆ ನಲವತ್ತೈದು ರೂಪಾಯಿ.", "ta": "ஆட்டோவுக்கு எழுநூற்று எண்பத்து ஐந்து ரூபாய். சாப்பாட்டுக்கு நூற்று முப்பது ரூபாய். காய்கறிக்கு இருநூற்று ஐம்பது ரூபாய். பெட்ரோலுக்கு ஐநூற்று அறுபது ரூபாய். ஆட்டோவுக்கு நாற்பத்து ஐந்து ரூபாய்.", "te": "ఆటోకి ఏడు వందల ఎనభై ఐదు రూపాయలు. భోజనానికి నూట ముప్పై రూపాయలు. కూరగాయలకు రెండు వందల యాభై రూపాయలు. పెట్రోల్‌కి ఐదు వందల అరవై రూపాయలు. ఆటోకి నలభై ఐదు రూపాయలు.", "mr": "रिक्षासाठी सातशे पंचाऐंशी रुपये. चहासाठी एकशे तीस रुपये. भाजीला दोनशे पन्नास रुपये. पेट्रोलला पाचशे साठ रुपये. रिक्षासाठी पंचेचाळीस रुपये.", "bn": "অটোর জন্য সাতশো পঁচাশি টাকা. খাবারের জন্য একশো ত্রিশ টাকা. সবজির জন্য দুশো পঞ্চাশ টাকা. পেট্রোলের জন্য পাঁচশো ষাট টাকা. অটোর জন্য পঁয়তাল্লিশ টাকা.", "gu": "ઓટોના સાત સો પંચ્યાસી રૂપિયા. ચાના એક સો ત્રીસ રૂપિયા. શાકભાજીના બસો પચાસ રૂપિયા. પેટ્રોલના પાંચ સો સાંઠ રૂપિયા. ઓટોના પિસ્તાલીસ રૂપિયા.", "ml": "ഓട്ടോയ്ക്ക് എഴുന്നൂറ്റി എൺപത്തി അഞ്ചു രൂപ. ഭക്ഷണത്തിന് നൂറ്റി മുപ്പത് രൂപ. പച്ചക്കറിക്ക് ഇരുനൂറ്റമ്പത് രൂപ. പെട്രോളിന് അഞ്ഞൂറ്റി അറുപത് രൂപ. ഓട്ടോയ്ക്ക് നാല്പത്തിയഞ്ച് രൂപ."};
async function stt(env, req, url) {
  if (!env.AI) throw new Fail(503, 'Voice service is off');
  if (!ORIGINS.includes(req.headers.get('origin') || '')) throw new Fail(403, 'Not allowed');
  const ip = req.headers.get('cf-connecting-ip') || '', now = Date.now(), h = (sttHits.get(ip) || []).filter(t => now - t < 60e3); if (h.length >= 12) throw new Fail(429, 'Too many tries. Wait a minute.');
  h.push(now); if (sttHits.size > 5000) sttHits.clear(); sttHits.set(ip, h);
  const q = url.searchParams.get('lang') || 'en', language = STT_LANG[q] || q; if (!STT_OK.has(language)) throw new Fail(400, 'Unknown language');
  if (+(req.headers.get('content-length') || 0) > STT_MAX) throw new Fail(413, 'Recording too long');
  const b = new Uint8Array(await req.arrayBuffer()); if (b.length < 2000 || b.length > STT_MAX || String.fromCharCode(...b.subarray(0, 4)) !== 'RIFF') throw new Fail(400, 'Bad recording');
  let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  const ask = () => env.AI.run('@cf/openai/whisper-large-v3-turbo', { audio: btoa(s), language, task: 'transcribe', vad_filter: true, condition_on_previous_text: false, ...(STT_HINT[language] ? { initial_prompt: STT_HINT[language] } : {}) });
  let r; try { r = await ask() } catch (e) { console.log('stt', language, String(e && e.message).slice(0, 200)); await new Promise(f => setTimeout(f, 300)); try { r = await ask() } catch (e2) { throw new Fail(503, 'Voice service is busy') } }
  return { text: String((r && r.text) || '').trim().slice(0, 300) };
}

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(hourly(env).then(r => console.log('hourly', JSON.stringify(r))).catch(e => console.log('hourly failed', e.message))) },
  async fetch(req, env) {
    const origin = req.headers.get('origin') || '', cors = { 'access-control-allow-origin': ORIGINS.includes(origin) ? origin : ORIGINS[0], 'access-control-allow-headers': 'authorization, content-type', 'access-control-allow-methods': 'GET, POST, OPTIONS', vary: 'origin' };
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (url.pathname === '/unsub' && (req.method === 'GET' || req.method === 'POST')) return unsubscribe(env, url);
    if (req.method === 'GET' && url.pathname === '/geo') return new Response(JSON.stringify({ country: (req.cf && req.cf.country) || '' }), { headers: { ...cors, 'content-type': 'application/json', 'cache-control': 'no-store' } });
    if (req.method === 'GET' && url.pathname === '/') return new Response(JSON.stringify({ ok: true, app: 'Track your Bucks payments' }), { headers: { ...cors, 'content-type': 'application/json' } });
    if (req.method === 'GET' && url.pathname === '/stt') return new Response(JSON.stringify({ ai: !!env.AI }), { headers: { ...cors, 'content-type': 'application/json', 'cache-control': 'no-store' } });
    try {
      if (req.method === 'POST' && url.pathname === '/stt') return new Response(JSON.stringify(await stt(env, req, url)), { headers: { ...cors, 'content-type': 'application/json', 'cache-control': 'no-store' } });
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
