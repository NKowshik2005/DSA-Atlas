# DSA Atlas

Local DSA learning site with a Python standard-library backend and SQLite database. It runs on this computer only; it is not an internet-hosted production service.

## Start it

1. Double-click `run_server.bat`.
2. Open `http://127.0.0.1:8766/` for the frontend.
3. Open `/backend` for API status and endpoint details, `/database` for the SQLite schema and admin-only live account records, and `/account` for sign-in/setup.

Python 3.10+ is required. No third-party packages are needed. The database is created at `data/dsa_atlas.sqlite3` on first server run. Port 8766 is used to avoid common development-server conflicts.

## First admin setup

The only admin email is configured in `server.py`. The first-run setup endpoint can create that single admin account once. Passwords must be at least 12 characters and are stored as salted PBKDF2-HMAC-SHA256 hashes; plaintext passwords are not written to the project or returned by an API. The setup form is available at `/account` before an admin is configured.

Regular registrations are always assigned the `user` role. The reserved admin email cannot register through the regular signup form. There is no API or UI route to promote another account. Admin-only endpoints check the server session and role on every request.

## Database

- `users`: email, display name, role, password salt/hash, creation time.
- `sessions`: hashed session token and expiry.
- `lesson_progress`: completed modules per user.
- `bookmarks`: saved problem IDs per user.
- `custom_problems`: admin-authored problem content.

The database tab never exposes salts or password hashes. Account details and live counts require the authenticated admin session.

## Website features

- 13 learning modules and 21 built-in JavaScript practice problems.
- Search, filters, bookmarks, lesson progress, and an isolated JavaScript playground.
- Account profile, regular user registration, sign-in/out, clipboard options, and theme/editor preferences.
- Admin question authoring with persistent SQLite storage.
- User progress and bookmarks sync to the signed-in account database.

The playground runs code in a sandboxed iframe with a Content Security Policy and execution timeout. Clipboard access depends on browser permission. A website cannot prevent screenshots, screen recording, or users changing their browser settings.

## Security limits

The server binds only to `127.0.0.1` and must not be exposed directly to the internet. It uses origin checks, same-site HTTP-only session cookies, request size limits, login throttling, parameterized SQL, and server-side authorization. A public deployment would need HTTPS, production hosting controls, backups, monitoring, account recovery, and a separate security review.

## Tests

Run `python -m unittest discover -s tests -v`. The suite exercises one-admin setup, reserved-email behavior, regular-user authorization, per-user progress/bookmarks, custom-question permissions, static pages, and health status.
