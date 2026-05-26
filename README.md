# Secure Login System

A secure login web app built with Node.js and SQLite. It includes user registration, login with bcrypt password hashing, input validation, SQL injection protection through parameterized queries, session management, logout, CSRF protection, and optional TOTP two-factor authentication.

## Features

- Register and log in with hashed passwords using bcrypt
- Validates username, email, password strength, and login form input
- Uses parameterized SQLite queries to avoid SQL injection
- Manages authenticated sessions with HTTP-only cookies
- Logout clears the active session
- Optional TOTP 2FA setup, verification, and disable flow
- Basic rate limiting for failed login attempts

## Setup

```powershell
npm.cmd install
copy .env.example .env
npm.cmd start
```

Open `http://127.0.0.1:3000`.

## Environment

Set `SESSION_SECRET` in `.env` before deploying. Keep the SQLite database outside public web roots and use HTTPS in production so session cookies are protected in transit.
