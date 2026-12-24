# Version 1 implementation

## User journey
1. Manager creates an account with full name, mobile number, email, and password.
2. The API sends a one-time code to the supplied email address.
3. The manager verifies the code; the account is persisted.
4. The manager signs in with mobile number and password.
5. The first authenticated screen is **تنظیمات اولیه** and contains only the **تعریف ساختمان** entry.
6. The building form stores the building name, address, logo, residential floor count, each floor's unit count, and parking floor count.

## Backend
- Cloudflare Worker: https://building-app-api.habib-rastegarnia.workers.dev
- D1 database: building-app-db
- Manager accounts and building data are stored in D1.
- Passwords use PBKDF2 hashes; OTP values are stored as HMAC hashes and expire after ten minutes.
- Bearer session tokens expire after 30 days.
- Building logo files are stored as BLOB data in D1 for this first version (PNG/JPEG/WebP, maximum 200 KB).
- API source: backend/worker.js; API reference: backend/README.md.

## API endpoints
- POST /auth/register/request-otp
- POST /auth/register/verify-otp
- POST /auth/login
- GET /auth/me
- GET /building
- POST /building
- GET /health

## Email prerequisite
The Worker has an Email Sending binding, but signup OTP remains disabled until a sender domain is onboarded and MAIL_FROM is configured. Cloudflare's Free plan restricts outbound messages to verified destination addresses; arbitrary public signup recipients require a plan that supports them.

## Data rules
- Mobile number is the manager's login identifier.
- Email is used for verification only, not as the login identifier.
- Total units are calculated by the server from the per-floor unit counts.
- Building and manager records persist across sign-out and sign-in.

## Explicit exclusions
No resident management, fees, payments, financial features, messages, reports, or calendars in version 1.