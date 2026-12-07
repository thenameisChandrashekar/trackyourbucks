# Track your Bucks — monthly budget & expense tracker (iPhone web app)

Free, offline-first budget app. No server, no login — data stays on your phone.

## Features
- Allot a monthly budget per category; budgets repeat every month
- Accounts: bank/UPI, cash, credit cards (limit, due date, outstanding)
- 3-tap quick add with built-in keypad; shows money left per category while you pick
- "Safe to spend today", pace indicator, daily spending chart, 80%/100% alerts
- Card spends count when you swipe; paying the bill is a transfer (no double counting)
- Backup / restore as JSON

## Put it on your iPhone (free, GitHub Pages)
1. Create a new **public** repo on GitHub, e.g. `trackyourbucks`.
2. Upload all files from this folder (except `shots/`) to the repo root.
3. Repo → **Settings → Pages** → Source: *Deploy from a branch* → `main` / `(root)` → Save.
4. After a minute, open `https://<your-username>.github.io/trackyourbucks/` in **Safari** on your iPhone.
5. Share button → **Add to Home Screen**.

## Log at payment time (Shortcuts automation)
Shortcuts → Automation → + → App → pick GPay / PhonePe / bank apps → **Is Closed** → Run Immediately
→ action **Open URLs** → `https://<your-username>.github.io/trackyourbucks/?add=1`

**Important:** Shortcuts opens links in Safari, and iOS keeps Safari's data separate from a
full-screen Home Screen web app. To keep everything in one place, when adding to Home Screen turn
**"Open as Web App" off** (so the icon opens in Safari too). Do one test entry each way to confirm
both show the same data.

## Backup
Settings (⚙︎) → Export backup. iOS can clear website data if Safari storage is cleared, so export
now and then (e.g. to Files / iCloud Drive).
