# Nika — Building Manager

A standalone native Android application for the initial building setup workflow.

## Scope of version 1
- Manager registration with email one-time verification
- Manager sign-in using mobile number and password
- Initial Settings home with a single “Define Building” entry
- Building profile: name, address, logo, residential floors, per-floor unit counts, parking floors
- Persistent server-side manager and building data

Out of scope: residents, charges, payments, accounting, messaging, reports, and calendars.

## Architecture
- Android: Kotlin, Jetpack Compose, Material 3
- Backend: Cloudflare Workers (TypeScript)
- Database: Cloudflare D1
- Building logo storage: Cloudflare R2
- Shared visual assets are consumed from the separate `building-app-assets` repository; that repository remains asset-only.

## Project layout
- `android/`: native Android client
- `backend/`: Worker API and database migrations
- `docs/`: implementation and deployment notes

No production credentials or secrets belong in this repository.