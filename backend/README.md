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

The server calculates `totalUnits` from `unitsPerFloor`. The first version allows one building per manager. Logo uploads are stored as D1 BLOB data (PNG/JPEG/WebP, maximum 200 KB).

## Email setup requirement

Email OTP is intentionally unavailable until `MAIL_FROM` is configured and the sender domain is onboarded to Cloudflare Email Sending. On the Workers Free plan, outbound email is limited to verified destination addresses; arbitrary public signup recipients require a plan that permits them.
