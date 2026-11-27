# Phishing / Smishing Analysis — `hxxps://bit[.]ly/4AXq5EN?10`

**Analysis date:** 2026-11-27 (UTC)
**Submitted message:** `Account:234****0010 Received: NGN.330,963 Days Position-Dtd:27/11,2026 FA BAL Bal:NGN.650,084. Click to view: @url: https://bit.ly/4AXq5EN?10`
**Methods used:** HTTP redirect trace (curl, no cookies, no JS execution), WHOIS/RDAP, TLS certificate inspection, static analysis of delivered JS bundles, public web search.
**Not used:** no credentials/OTP entered; no browser-based JS execution; no VirusTotal/urlscan/Safe Browsing queries (no API keys).

## Verdict

**SCAM / SMISHING LURE — high confidence (9/10) that the message is malicious or fraudulent.**

**Important nuance:** what we verified at the destination is **not** an obvious bank-login clone. It is an unbranded, JavaScript-only "Lucky Spin" slots/casino web app with Nigerian-currency (NGN) bank-account, deposit and withdrawal features. The exact intended fraud — fake gambling deposits vs. bank-detail harvesting vs. geo/device cloaked bank page — is **UNVERIFIED**. The SMS itself uses a bank-transaction pretext and a link shortener, which is enough to treat it as hostile.

## Verified findings

| # | Finding | Status | Evidence |
|---|--------|--------|----------|
| 1 | Redirect chain | VERIFIED | `bit.ly/4AXq5EN?10` → HTTP 301 → `https://e7af.com/sms/hLjhfc` → HTTP 302 → `https://www.hlrww.com/?sr=vip04` → HTTP 200. Captured 2026-11-27 ~15:11 UTC. |
| 2 | Final page identity | VERIFIED | HTML title `Welcome`, meta `og:site_name=Lucky Spin`, description `Lucky Spin`, `apple-mobile-web-app-title=doublewinslots`. No bank branding in delivered HTML. |
| 3 | Final page is JS-only | VERIFIED | Body text: "We're sorry but Slots doesn't work properly without JavaScript enabled." Static HTML has no forms; logic lives in `js/app.df3dffd0.js` and `js/chunk-vendors.cf1e93b2.js`. |
| 4 | Destination domain is brand new | VERIFIED | `hlrww.com` created **2026-11-13**, 14 days before the SMS date. Registrar Cloudflare, privacy via Cloudflare NS, Let's Encrypt cert valid from 2026-11-13. |
| 5 | Backend/API domain is brand new and privacy-hidden | VERIFIED | JS hardcodes API base `https://www.mvwhp.club/7web`. `mvwhp.club` created **2026-11-05**, registrant hidden behind PrivacyGuardian.org / NameSilo. |
| 6 | App has NGN + Nigerian bank flows | VERIFIED | JS contains `CURRENCY_CONFIG.NGN`, `NGN_SIGN:"₦"`, `LANGUAGE_CONFIG.NG`, `ChannelConfig.channel === "NG"` bank-sheet search, 10-digit phone/account validation for NGN, and endpoints `/user/login`, `/v1/bus/accountInfo`, `/charge/create/order`, `/withdraw/create/order`, `/v1/bus/withdrawInfo`, `/v1/bus/getWithdrawProcess`. |
| 7 | Tracking/telemetry infrastructure | VERIFIED | JS references Facebook `fbq`, TikTok `tkPixelId`, and `https://s.oksp.in/e/s2s` (server-side pixel). `oksp.in` itself dates to 2020, but the pixel is wired into this new app. |
| 8 | Redirector domain older but opaque | VERIFIED | `e7af.com` created 2024-12-19, registrar Xiamen 35.com, Cloudflare-hosted, path `/sms/hLjhfc` indicates SMS-campaign tracking. |
| 9 | Public blacklist reports | UNVERIFIED | Web searches for the exact bit.ly hash and both new domains returned no specific public report. Absence of reports is not evidence of safety for 2-week-old domains. |

## Unverified / limitations

- The page may cloak by device, geo, referrer or query string. Our fetch was a single server-side GET/HEAD from one network; a phone tapping the link could see a different page. **UNVERIFIED.**
- We did not run the JS in a browser, so rendered UI, download prompts and real form behavior are **UNVERIFIED**. Static code analysis is strong but not a full dynamic detonation.
- We cannot identify the SMS sender or who created the bit.ly link. **UNVERIFIED.**
- Whether the numbers in the SMS match any real account of yours is **UNVERIFIED** — verify only through your bank's official app/USSD, never through this link.

## Why the SMS is suspicious even before the link

- No sender/brand named, yet it quotes account, credit and balance figures — classic authority/bait framing.
- Bank statements do not normally ask you to "click to view" through a public shortener.
- Garbled pseudo-banking phrasing: "Days Position-Dtd", "FA BAL Bal".
- Amounts (₦330,963 credit, ₦650,084 balance) are precise enough to look legitimate but are unverifiable from the message alone.

## Recommended actions

1. **Do not tap the link.** Do not enter phone number, OTP, BVN, bank account, card, PIN or password.
2. If you already opened it but entered nothing: close the tab, clear browser data if you saw a login/withdraw form, and monitor accounts. Risk is low but not zero if the page attempted a download.
3. If you entered an OTP, bank details, or made a deposit: call your bank's official hotline immediately, block/replace the card, change USSD/mobile-banking PIN, and review transactions. Contact your telecom provider to report the SMS.
4. Report the bit.ly link to Bitly abuse and the domains to Cloudflare / NameSilo abuse addresses.
5. Treat any follow-up "agent" who contacts you about this "balance" as part of the scam.

## IOCs (defanged)

- `hxxps://bit[.]ly/4AXq5EN?10`
- `hxxps://e7af[.]com/sms/hLjhfc`
- `hxxps://www[.]hlrww[.]com/?sr=vip04`
- `hxxps://www[.]mvwhp[.]club/7web` (API base in JS)
- `hxxps://s[.]oksp[.]in/e/s2s` (pixel endpoint)
- `hlrww.com` IPs observed: `188.114.96.0`, `188.114.97.0` (Cloudflare)
- `e7af.com` IPs observed: `104.26.10.93`, `104.26.11.93`, `172.67.72.118` (Cloudflare)
