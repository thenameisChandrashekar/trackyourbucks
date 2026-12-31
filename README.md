# Track your Bucks

A budgeting app for India. Plan the month, log every UPI, cash and card payment in seconds, and see what is safe to spend today.

**Try it:** [trackyourbucks.com](https://trackyourbucks.com) · [About and pricing](https://trackyourbucks.com/pricing.html)

![Home, analytics and budget screens](docs/app-screens.png)

## Features

**Plan**
- Monthly budget split into bills and daily spending
- "Safe to spend today", updated with every payment
- Savings goals, bill reminders and alerts as a budget runs out

**Log a payment**
- Quick add with a built-in keypad and category search
- Voice entry in several languages
- Receipt scan and bank statement import
- Opens your UPI app to pay, then logs the payment

**Understand**
- Bank, cash, credit card and savings accounts, with card due dates
- Charts for any date range, a money health score and PDF reports

**Private by design**
- Works offline, and entries stay on the device
- Optional cloud backup and family sharing
- PIN or fingerprint lock
- 20+ languages, light and dark mode

| Add an expense | Accounts | Analytics |
|---|---|---|
| ![Add an expense](store-screenshot-2-add-expense.png) | ![Accounts](store-screenshot-3-accounts.png) | ![Analytics](store-screenshot-4-analytics.png) |

## Design

```mermaid
flowchart LR
    U[User] --> A[Web app<br/>works offline]
    A --> L[(On-device storage)]
    A -->|optional backup| F[(Firebase)]
    A -->|payments, email, voice| W[Cloudflare Worker]
    W --> R[Razorpay]
    W --> F
    R -->|webhook| W
    W -->|reminders| U
```

- **Offline first:** a service worker stores the app's files. It fetches the newest version when there is a connection and uses the saved one when there isn't.
- **Payments:** the worker creates each Razorpay order and checks the signature before turning Pro on. A payment is counted only once, even if its webhook arrives twice.
- **Sign-in:** the worker checks the Firebase sign-in token on requests that need an account.
- **Reminders:** an hourly job sends bill and budget reminders.
- **No build step:** the app is plain HTML, CSS and JavaScript, so it can be served from any static host.

## Tech stack

JavaScript, HTML, CSS, Firebase (sign-in, database and notifications), Cloudflare Workers, Razorpay, Resend for email

## Folder guide

| Path | Contents |
|---|---|
| `index.html` | The app |
| `sw.js`, `manifest.json` | Offline support and install |
| `worker/worker.js` | Payment, email, reminder and voice server |
| `functions/` | Earlier Firebase version of the payment server |
| `RAZORPAY_SETUP.md` | How to set up payments |
| `THIRD_PARTY.md` | Licences of the icons and libraries used |

## Run it

```bash
git clone https://github.com/thenameisChandrashekar/trackyourbucks.git
cd trackyourbucks
python3 -m http.server 8765
```

Open http://localhost:8765. Budgeting works without any setup. Backup and payments need your own Firebase project and the worker.

## Put it on your phone

- **iPhone:** open trackyourbucks.com in Safari, then Share → Add to Home Screen.
- **Android:** open it in Chrome, then menu → Install app.
