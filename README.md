# Daymark task manager

Daymark is a same-origin web app and API built with Node.js and SQLite. It has no third-party runtime dependencies.

## Run locally

Use Node.js 22.13 or newer (the server uses Node's built-in SQLite module).

```sh
npm start
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The app creates `data/daymark.sqlite` automatically. The database and passwords are not stored in browser localStorage.

## Features

- Create an account or sign in with an email and password.
- Passwords are stored as salted scrypt hashes; sessions use random, server-side session tokens stored only as hashes in SQLite.
- HttpOnly, SameSite=Strict session cookie; Secure cookies in production.
- Per-account task CRUD API. The server enforces ownership on every task query and mutation.
- Real-time task refresh using server-sent events.
- Authentication rate limiting, input validation, same-origin mutation checks, and baseline security headers.

Email verification, password recovery, and multi-factor authentication are not implemented yet; add those account flows before opening registration to a public production audience.

## API

- `POST /api/auth/register` — `{ "name", "email", "password" }` (password minimum 12 characters)
- `POST /api/auth/login` — `{ "email", "password" }`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `GET /api/tasks`
- `POST /api/tasks`
- `PATCH /api/tasks/:id`
- `DELETE /api/tasks/:id`
- `GET /api/events` — authenticated server-sent event stream

All API requests and responses use JSON except the event stream. Authentication is cookie based and the browser UI sends same-origin requests.

## Production deployment

Terminate TLS at a trusted reverse proxy, keep the Node server bound to localhost, and set `NODE_ENV=production`, `TRUST_PROXY=1`, and a persistent `DATA_DIR`. `TRUST_PROXY=1` is only for a proxy you control that sets `X-Forwarded-Proto`. The production session cookie is Secure and the server emits HSTS. Back up the SQLite database and keep the `data` directory private. For multi-instance deployments, put the API behind a shared session store and a pub/sub or WebSocket service; the current server-side event stream broadcasts within one server process.
