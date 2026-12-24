# Version 1 implementation plan

## User journey
1. Manager creates an account with full name, mobile number, email, and password.
2. The API sends a one-time code to the supplied email address.
3. The manager verifies the code; the account is persisted.
4. The manager signs in with mobile number and password.
5. The first screen is titled **تنظیمات اولیه** and contains only **تعریف ساختمان**.
6. The building form stores the building name, address, logo, residential floor count, each floor's unit count, and parking floor count.

## Data rules
- Mobile number is the manager's login identifier.
- Email is used for verification only, not as the login identifier.
- Passwords must be stored as secure password hashes, never plaintext.
- Total units are calculated as the sum of the per-floor unit counts.
- Building and manager records must persist across sign-out and sign-in.

## Security and operations
- API traffic uses HTTPS.
- OTPs are short-lived, single-use, and stored as hashes.
- Secrets are configured as Worker secrets, never committed.
- Logo objects are stored in a private or controlled R2 bucket and served through authorized API access.
- Do not claim real-device testing until a device installation and user verification have occurred.

## Explicit exclusions
No resident management, fees, payments, financial features, messages, reports, or calendars in version 1.