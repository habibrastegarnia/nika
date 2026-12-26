# Building App API

Cloudflare Worker: `building-app-api`

## Runtime bindings

- `DB`: D1 database `building-app-db`
- `EMAIL`: Cloudflare Email Sending binding
- `JWT_SECRET`: Worker secret used for password/OTP hashing and 30-day bearer tokens
- `MAIL_FROM`: sender address on a domain onboarded to Cloudflare Email Sending

## Endpoints

- `GET /health`
- `POST /auth/register/request-otp` — JSON: `{ "fullName", "phone", "email", "password" }`
- `POST /auth/register/verify-otp` — JSON: `{ "email", "code" }`
- `POST /auth/login` — JSON: `{ "phone", "password" }`
- `GET /auth/me` — `Authorization: Bearer <token>`
- `GET /building` — authenticated
- `POST /building` — authenticated; JSON: `{ "name", "address", "residentialFloors", "parkingFloors", "unitsPerFloor", "logoMime", "logoBase64" }`
- `GET /finance-settings`, `POST /finance-settings` — manager-only persistent monthly/owner charge configuration
- `GET /user/charges?unitNumber=...&role=مالک|ساکن` — building-user charge periods, balances and payment history
- `POST /user/charge-payments` — submit bank transfer amount, Jalali date, bank trace, selected periods and optional receipt image
- `GET /charge-payments` — manager review queue
- `PUT /charge-payments/{id}` — manager approval or rejection; rejection requires a note

Charge submissions are stored as pending and do not reduce balances until the manager approves them. Receipt images are stored in D1 as base64 data (PNG/JPEG/WebP, maximum 500 KB). The schema is in `backend/migrations/0003_charge_payments.sql`.

The server calculates `totalUnits` from `unitsPerFloor`. The first version allows one building per manager. Logo uploads are stored as D1 BLOB data (PNG/JPEG/WebP, maximum 200 KB).

## Email setup requirement

Email OTP is intentionally unavailable until `MAIL_FROM` is configured and the sender domain is onboarded to Cloudflare Email Sending. On the Workers Free plan, outbound email is limited to verified destination addresses; arbitrary public signup recipients require a plan that permits them.
