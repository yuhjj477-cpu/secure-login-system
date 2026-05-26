const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const bcrypt = require("bcryptjs");
const cookie = require("cookie");
require("dotenv").config();

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 5 * 60 * 1000;
const databasePath = process.env.DATABASE_PATH || path.join(__dirname, "data", "app.db");
const publicDir = path.join(__dirname, "public");
const sessions = new Map();

fs.mkdirSync(path.dirname(databasePath), { recursive: true });
const db = new DatabaseSync(databasePath);

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS login_attempts (
    key TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
  );
`);

const statements = {
  userById: db.prepare("SELECT * FROM users WHERE id = ?"),
  userByUsername: db.prepare("SELECT * FROM users WHERE username = ?"),
  existingUser: db.prepare("SELECT id FROM users WHERE username = ? OR email = ?"),
  createUser: db.prepare(
    "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)"
  ),
  setTotp: db.prepare("UPDATE users SET totp_secret = ? WHERE id = ?"),
  clearTotp: db.prepare("UPDATE users SET totp_secret = NULL WHERE id = ?"),
  attemptByKey: db.prepare("SELECT * FROM login_attempts WHERE key = ?"),
  upsertAttempt: db.prepare(`
    INSERT INTO login_attempts (key, failed_count, locked_until)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET failed_count = ?, locked_until = ?
  `),
  clearAttempt: db.prepare("DELETE FROM login_attempts WHERE key = ?")
};

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 1024 * 1024) {
        req.destroy();
        reject(new Error("Request body too large"));
      }
    });
    req.on("end", () => resolve(Object.fromEntries(new URLSearchParams(body))));
    req.on("error", reject);
  });
}

function getSession(req, res) {
  const cookies = cookie.parse(req.headers.cookie || "");
  let id = verifySignedValue(cookies.sid);
  let session = id ? sessions.get(id) : null;
  const now = Date.now();

  if (!session || session.expiresAt < now) {
    id = randomToken();
    session = { csrfToken: randomToken(), flashes: [], expiresAt: now + SESSION_TTL_MS };
    sessions.set(id, session);
    setCookie(res, "sid", id);
  }

  session.expiresAt = now + SESSION_TTL_MS;
  return session;
}

function setCookie(res, name, value) {
  const serialized = cookie.serialize(name, signValue(value), {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_TTL_MS / 1000
  });
  const current = res.getHeader("Set-Cookie");
  res.setHeader("Set-Cookie", current ? [].concat(current, serialized) : serialized);
}

function signValue(value) {
  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
  return `${value}.${signature}`;
}

function verifySignedValue(value) {
  if (!value || !value.includes(".")) return null;
  const [raw, signature] = value.split(".");
  const expected = signValue(raw).split(".")[1];
  const submitted = Buffer.from(signature || "");
  const known = Buffer.from(expected);
  return submitted.length === known.length && crypto.timingSafeEqual(submitted, known) ? raw : null;
}

function clearSessionCookie(res) {
  res.setHeader(
    "Set-Cookie",
    cookie.serialize("sid", "", { httpOnly: true, sameSite: "lax", path: "/", maxAge: 0 })
  );
}

function flash(session, type, message) {
  session.flashes.push({ type, message });
}

function consumeFlashes(session) {
  const messages = session.flashes;
  session.flashes = [];
  return messages;
}

function redirect(res, location) {
  res.writeHead(303, { Location: location });
  res.end();
}

function escapeHtml(value = "") {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function validateCsrf(session, form) {
  const submitted = Buffer.from(form.csrf_token || "");
  const expected = Buffer.from(session.csrfToken || "");
  return submitted.length === expected.length && crypto.timingSafeEqual(submitted, expected);
}

function validateRegistration(username, email, password) {
  const errors = [];
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
    errors.push("Username must be 3-30 characters and use only letters, numbers, or underscores.");
  }
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    errors.push("Enter a valid email address.");
  }
  if (password.length < 10) errors.push("Password must be at least 10 characters.");
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password)) {
    errors.push("Password must include uppercase and lowercase letters.");
  }
  if (!/\d/.test(password)) errors.push("Password must include a number.");
  if (!/[^A-Za-z0-9]/.test(password)) errors.push("Password must include a symbol.");
  return errors;
}

function clientKey(req, username) {
  const forwardedFor = req.headers["x-forwarded-for"];
  const ip = String(forwardedFor || req.socket.remoteAddress || "unknown").split(",")[0].trim();
  return `${username.toLowerCase()}:${ip}`;
}

function isLocked(key) {
  const attempt = statements.attemptByKey.get(key);
  return Boolean(attempt && attempt.locked_until > Date.now());
}

function recordFailedLogin(key) {
  const attempt = statements.attemptByKey.get(key);
  const failedCount = (attempt?.failed_count || 0) + 1;
  const lockedUntil = failedCount >= MAX_FAILED_ATTEMPTS ? Date.now() + LOCKOUT_MS : 0;
  statements.upsertAttempt.run(key, failedCount, lockedUntil, failedCount, lockedUntil);
}

function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function base32Encode(buffer) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  let output = "";

  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = secret.replace(/=+$/, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes = [];

  for (const char of cleaned) {
    const index = alphabet.indexOf(char);
    if (index === -1) throw new Error("Invalid base32 character");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

function hotp(secret, counter) {
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", base32Decode(secret)).update(counterBuffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

function verifyTotp(secret, code) {
  if (!/^\d{6}$/.test(code || "")) return false;
  const counter = Math.floor(Date.now() / 30000);
  return [-1, 0, 1].some((offset) => crypto.timingSafeEqual(
    Buffer.from(hotp(secret, counter + offset)),
    Buffer.from(code)
  ));
}

function provisioningUri(username, secret) {
  const issuer = "Secure Login System";
  const label = encodeURIComponent(`${issuer}:${username}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
}

function layout({ title = "Secure Login System", user, session, content }) {
  const alerts = consumeFlashes(session)
    .map((item) => `<div class="alert ${item.type}">${escapeHtml(item.message)}</div>`)
    .join("");
  const nav = user
    ? `<a href="/dashboard">Dashboard</a>
       <form method="post" action="/logout" class="inline-form">
         <input type="hidden" name="csrf_token" value="${session.csrfToken}">
         <button type="submit" class="link-button">Logout</button>
       </form>`
    : `<a href="/login">Login</a><a href="/register">Register</a>`;

  return `<!doctype html>
  <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>${escapeHtml(title)}</title>
      <link rel="stylesheet" href="/styles.css">
    </head>
    <body>
      <header class="topbar">
        <a class="brand" href="/">Secure Login</a>
        <nav>${nav}</nav>
      </header>
      <main class="page">
        ${alerts ? `<div class="alerts">${alerts}</div>` : ""}
        ${content}
      </main>
    </body>
  </html>`;
}

function render(res, options) {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(layout(options));
}

function currentUser(session) {
  return session.userId ? statements.userById.get(session.userId) : null;
}

function requireLogin(req, res, session) {
  const user = currentUser(session);
  if (!user) {
    flash(session, "warning", "Please log in first.");
    redirect(res, "/login");
    return null;
  }
  return user;
}

function homePage(user) {
  return `<section class="hero">
    <div>
      <p class="eyebrow">Authentication demo</p>
      <h1>Secure Login System</h1>
      <p class="lead">A practical login app with bcrypt password hashing, validated input, protected SQL queries, sessions, logout, and optional two-factor authentication.</p>
      <div class="actions">
        ${user ? '<a class="button" href="/dashboard">Go to dashboard</a>' : '<a class="button" href="/register">Create account</a><a class="button secondary" href="/login">Sign in</a>'}
      </div>
    </div>
  </section>`;
}

function registerPage(session, values = {}) {
  return `<section class="auth-panel">
    <h1>Create account</h1>
    <form method="post" novalidate>
      <input type="hidden" name="csrf_token" value="${session.csrfToken}">
      <label>Username
        <input name="username" value="${escapeHtml(values.username || "")}" minlength="3" maxlength="30" pattern="[A-Za-z0-9_]{3,30}" required>
      </label>
      <label>Email
        <input type="email" name="email" value="${escapeHtml(values.email || "")}" required>
      </label>
      <label>Password
        <input type="password" name="password" minlength="10" required>
      </label>
      <p class="hint">Use 10+ characters with uppercase, lowercase, a number, and a symbol.</p>
      <button type="submit">Register</button>
    </form>
  </section>`;
}

function loginPage(session, username = "") {
  return `<section class="auth-panel">
    <h1>Sign in</h1>
    <form method="post" novalidate>
      <input type="hidden" name="csrf_token" value="${session.csrfToken}">
      <label>Username
        <input name="username" value="${escapeHtml(username)}" autocomplete="username" required>
      </label>
      <label>Password
        <input type="password" name="password" autocomplete="current-password" required>
      </label>
      <button type="submit">Login</button>
    </form>
  </section>`;
}

function verify2faPage(session) {
  return `<section class="auth-panel">
    <h1>Two-factor code</h1>
    <form method="post">
      <input type="hidden" name="csrf_token" value="${session.csrfToken}">
      <label>Authenticator code
        <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus>
      </label>
      <button type="submit">Verify</button>
    </form>
  </section>`;
}

function dashboardPage(user, session) {
  return `<section class="dashboard">
    <h1>Welcome, ${escapeHtml(user.username)}</h1>
    <div class="security-card">
      <div>
        <h2>Two-factor authentication</h2>
        <p>${user.totp_secret ? "Enabled" : "Not enabled"}</p>
      </div>
      ${user.totp_secret
        ? `<form method="post" action="/2fa/disable"><input type="hidden" name="csrf_token" value="${session.csrfToken}"><button type="submit" class="danger-button">Disable 2FA</button></form>`
        : '<a class="button" href="/2fa/setup">Enable 2FA</a>'}
    </div>
  </section>`;
}

function setup2faPage(user, session, secret) {
  const uri = provisioningUri(user.username, secret);
  return `<section class="auth-panel wide">
    <h1>Enable two-factor authentication</h1>
    <p class="hint">Add this key to an authenticator app, then enter the generated six-digit code.</p>
    <div class="secret-box">${escapeHtml(secret)}</div>
    <p class="hint small">${escapeHtml(uri)}</p>
    <form method="post">
      <input type="hidden" name="csrf_token" value="${session.csrfToken}">
      <label>Authenticator code
        <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required>
      </label>
      <button type="submit">Enable 2FA</button>
    </form>
  </section>`;
}

async function handlePost(req, res, session, pathname) {
  const form = await parseBody(req);
  if (!validateCsrf(session, form)) {
    flash(session, "danger", "Security check failed. Please try again.");
    redirect(res, req.headers.referer || "/");
    return;
  }

  if (pathname === "/register") {
    const username = String(form.username || "").trim();
    const email = String(form.email || "").trim().toLowerCase();
    const password = String(form.password || "");
    const errors = validateRegistration(username, email, password);

    if (statements.existingUser.get(username, email)) {
      errors.push("Username or email already exists.");
    }

    if (errors.length) {
      errors.forEach((error) => flash(session, "danger", error));
      render(res, { title: "Register | Secure Login System", session, user: null, content: registerPage(session, { username, email }) });
      return;
    }

    const passwordHash = await bcrypt.hash(password, 12);
    statements.createUser.run(username, email, passwordHash, Date.now());
    flash(session, "success", "Registration successful. You can log in now.");
    redirect(res, "/login");
    return;
  }

  if (pathname === "/login") {
    const username = String(form.username || "").trim();
    const password = String(form.password || "");
    const key = clientKey(req, username);

    if (isLocked(key)) {
      flash(session, "danger", "Too many failed attempts. Please wait a few minutes and try again.");
      render(res, { title: "Login | Secure Login System", session, user: null, content: loginPage(session, username) });
      return;
    }

    const user = statements.userByUsername.get(username);
    const passwordOk = user ? await bcrypt.compare(password, user.password_hash) : false;
    if (!passwordOk) {
      recordFailedLogin(key);
      flash(session, "danger", "Invalid username or password.");
      render(res, { title: "Login | Secure Login System", session, user: null, content: loginPage(session, username) });
      return;
    }

    statements.clearAttempt.run(key);
    delete session.userId;
    if (user.totp_secret) {
      session.pending2faUserId = user.id;
      flash(session, "info", "Enter your 2FA code to finish signing in.");
      redirect(res, "/verify-2fa");
      return;
    }

    session.userId = user.id;
    flash(session, "success", "Logged in successfully.");
    redirect(res, "/dashboard");
    return;
  }

  if (pathname === "/verify-2fa") {
    const user = session.pending2faUserId ? statements.userById.get(session.pending2faUserId) : null;
    if (!user) {
      redirect(res, "/login");
      return;
    }
    if (verifyTotp(user.totp_secret, String(form.code || "").trim())) {
      delete session.pending2faUserId;
      session.userId = user.id;
      flash(session, "success", "Two-factor authentication verified.");
      redirect(res, "/dashboard");
      return;
    }
    flash(session, "danger", "Invalid 2FA code.");
    render(res, { title: "Verify 2FA | Secure Login System", session, user: null, content: verify2faPage(session) });
    return;
  }

  if (pathname === "/2fa/setup") {
    const user = requireLogin(req, res, session);
    if (!user) return;
    if (user.totp_secret) {
      flash(session, "info", "2FA is already enabled.");
      redirect(res, "/dashboard");
      return;
    }
    const secret = session.newTotpSecret || generateTotpSecret();
    session.newTotpSecret = secret;
    if (verifyTotp(secret, String(form.code || "").trim())) {
      statements.setTotp.run(secret, user.id);
      delete session.newTotpSecret;
      flash(session, "success", "2FA enabled successfully.");
      redirect(res, "/dashboard");
      return;
    }
    flash(session, "danger", "Invalid code. Check your authenticator app and try again.");
    render(res, { title: "Setup 2FA | Secure Login System", session, user, content: setup2faPage(user, session, secret) });
    return;
  }

  if (pathname === "/2fa/disable") {
    const user = requireLogin(req, res, session);
    if (!user) return;
    statements.clearTotp.run(user.id);
    flash(session, "success", "2FA disabled.");
    redirect(res, "/dashboard");
    return;
  }

  if (pathname === "/logout") {
    const cookies = cookie.parse(req.headers.cookie || "");
    if (cookies.sid) sessions.delete(cookies.sid);
    clearSessionCookie(res);
    redirect(res, "/");
    return;
  }

  notFound(res);
}

function notFound(res) {
  res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("Not found");
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const pathname = url.pathname;
    const session = getSession(req, res);
    const user = currentUser(session);

    if (req.method === "GET" && pathname === "/styles.css") {
      res.writeHead(200, { "Content-Type": "text/css; charset=utf-8" });
      res.end(fs.readFileSync(path.join(publicDir, "styles.css")));
      return;
    }

    if (req.method === "POST") {
      await handlePost(req, res, session, pathname);
      return;
    }

    if (req.method !== "GET") {
      res.writeHead(405, { Allow: "GET, POST" });
      res.end("Method not allowed");
      return;
    }

    if (pathname === "/") {
      render(res, { session, user, content: homePage(user) });
      return;
    }
    if (pathname === "/register") {
      render(res, { title: "Register | Secure Login System", session, user, content: registerPage(session) });
      return;
    }
    if (pathname === "/login") {
      render(res, { title: "Login | Secure Login System", session, user, content: loginPage(session) });
      return;
    }
    if (pathname === "/verify-2fa") {
      if (!session.pending2faUserId) {
        redirect(res, "/login");
        return;
      }
      render(res, { title: "Verify 2FA | Secure Login System", session, user: null, content: verify2faPage(session) });
      return;
    }
    if (pathname === "/dashboard") {
      const loggedInUser = requireLogin(req, res, session);
      if (!loggedInUser) return;
      render(res, { title: "Dashboard | Secure Login System", session, user: loggedInUser, content: dashboardPage(loggedInUser, session) });
      return;
    }
    if (pathname === "/2fa/setup") {
      const loggedInUser = requireLogin(req, res, session);
      if (!loggedInUser) return;
      if (loggedInUser.totp_secret) {
        flash(session, "info", "2FA is already enabled.");
        redirect(res, "/dashboard");
        return;
      }
      session.newTotpSecret ||= generateTotpSecret();
      render(res, { title: "Setup 2FA | Secure Login System", session, user: loggedInUser, content: setup2faPage(loggedInUser, session, session.newTotpSecret) });
      return;
    }

    notFound(res);
  } catch (error) {
    console.error(error);
    res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Internal server error");
  }
});

server.listen(PORT, () => {
  console.log(`Secure Login System running at http://127.0.0.1:${PORT}`);
});
