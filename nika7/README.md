# Nika 7

Mobile-first building-management web application.

## Runtime architecture

- Cloudflare Pages project: `nika7`
- Production branch: `nika7`
- Output directory: `nika7/`
- Pages advanced-mode entry point: `nika7/_worker.js`
- API source: `backend/worker.js`
- API Worker: `nika-app-api`
- D1 database: `nika-app-db`

The Pages Worker forwards `/api/*` requests to `nika-app-api`; the API Worker uses the `nika-app-db` D1 binding. The `functions/` directory at the repository root is not the active API proxy when the advanced-mode `_worker.js` is present in the Pages output.

## Main surfaces

- `index.html` and `app.js`: authentication and entry routing
- `setup/`: initial building and finance setup
- `user/`: resident and delegated-manager application

This is a web-first release. Android packaging is intentionally separate and is not part of the current deployment.
