require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === "production";
const DATA_DIR = path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set to a random value of at least 32 characters.");
  process.exit(1);
}
if (!process.env.TURNSTILE_SECRET_KEY || process.env.TURNSTILE_SECRET_KEY.includes("ROTATE_")) {
  console.error("Set a newly rotated TURNSTILE_SECRET_KEY in .env before starting.");
  process.exit(1);
}

const db = new Database(path.join(DATA_DIR, "alifac.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  points INTEGER NOT NULL DEFAULT 0 CHECK(points >= 0),
  created_at INTEGER NOT NULL,
  last_bonus_day TEXT
);
CREATE TABLE IF NOT EXISTS claims (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  source TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  ip_hash TEXT NOT NULL,
  session_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS claims_user_time ON claims(user_id, created_at);
CREATE TABLE IF NOT EXISTS withdrawals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  points INTEGER NOT NULL,
  usd_cents INTEGER NOT NULL,
  address TEXT NOT NULL,
  network TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','paid','rejected')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  operator_note TEXT
);
CREATE TABLE IF NOT EXISTS login_codes (
  email TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);
`);
const now = () => Math.floor(Date.now() / 1000);
const dayKey = () => new Date().toISOString().slice(0, 10);
const hash = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const randomCode = () => String(crypto.randomInt(100000, 1000000));
const SOURCES = [
  { id: "bitcotasks", name: "BitCoTasks Directlink", url: "https://bitcotasks.com/directlink/85633" },
  { id: "adsterra", name: "Adsterra Smartlink", url: "https://auctionr.org/4/710030364fef555c481556f8fd2d63bc" }
];

app.disable("x-powered-by");
app.set("trust proxy", isProd ? 1 : false);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://challenges.cloudflare.com"],
      frameSrc: ["'self'", "https://challenges.cloudflare.com"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'", "https://challenges.cloudflare.com"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
  name: "alifac.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProd,
    sameSite: "strict",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false });
app.use("/api", apiLimiter);

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Please sign in first." });
  next();
}
function requireCsrf(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const token = req.get("x-csrf-token");
  if (!req.session.csrfToken || token !== req.session.csrfToken) {
    return res.status(403).json({ error: "Session validation failed. Refresh and try again." });
  }
  next();
}
app.use("/api", (req, res, next) => {
  if (req.path.startsWith("/auth/")) return next();
  requireCsrf(req, res, next);
});

async function verifyTurnstile(token, remoteip) {
  if (!token || typeof token !== "string") return false;
  const body = new URLSearchParams({
    secret: process.env.TURNSTILE_SECRET_KEY,
    response: token
  });
  if (remoteip) body.set("remoteip", remoteip);
  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(8000)
    });
    const result = await response.json();
    return result.success === true;
  } catch {
    return false;
  }
}
function mailer() {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE).toLowerCase() === "true",
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}
function getUser(userId) {
  return db.prepare("SELECT id,email,points,created_at,last_bonus_day FROM users WHERE id=?").get(userId);
}
function getStats(userId, ipHash, currentSessionId) {
  const t = now();
  const hour = db.prepare("SELECT COUNT(*) n FROM claims WHERE user_id=? AND created_at>?").get(userId, t - 3600).n;
  const day = db.prepare("SELECT COUNT(*) n FROM claims WHERE user_id=? AND created_at>?").get(userId, t - 86400).n;
  const sessionClaims = db.prepare("SELECT COUNT(*) n FROM claims WHERE session_hash=? AND created_at>?").get(hash(currentSessionId), t - 12 * 3600).n;
  const ipHour = db.prepare("SELECT COUNT(*) n FROM claims WHERE ip_hash=? AND created_at>?").get(ipHash, t - 3600).n;
  const last = db.prepare("SELECT created_at FROM claims WHERE user_id=? ORDER BY created_at DESC LIMIT 1").get(userId);
  const cooldown = last ? Math.max(0, 60 - (t - last.created_at)) : 0;
  return {
    cooldownSeconds: cooldown,
    hourlyRemaining: Math.max(0, 30 - hour),
    dailyRemaining: Math.max(0, 150 - day),
    sessionRemaining: Math.max(0, 80 - sessionClaims),
    ipHourlyRemaining: Math.max(0, 60 - ipHour)
  };
}
function ipDigest(req) {
  return hash(req.ip || req.socket.remoteAddress || "unknown");
}
function csrf(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString("hex");
  return req.session.csrfToken;
}

app.get("/api/config", (req, res) => {
  res.json({ siteKey: process.env.TURNSTILE_SITE_KEY || "", csrfToken: csrf(req) });
});

app.post("/api/auth/request-code", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const token = req.body.turnstileToken;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return res.status(400).json({ error: "Enter a valid email address." });
  }
  if (!(await verifyTurnstile(token, req.ip))) {
    return res.status(400).json({ error: "Captcha verification failed. Please try again." });
  }
  const transport = mailer();
  if (!transport) return res.status(503).json({ error: "Email delivery is not configured. Set SMTP settings on the server." });

  const code = randomCode();
  db.prepare(`INSERT INTO login_codes(email,code_hash,expires_at,attempts)
    VALUES(?,?,?,0) ON CONFLICT(email) DO UPDATE SET
    code_hash=excluded.code_hash, expires_at=excluded.expires_at, attempts=0`)
    .run(email, hash(code), now() + 600);
  try {
    await transport.sendMail({
      from: process.env.MAIL_FROM || "AliFac <no-reply@example.com>",
      to: email,
      subject: "Your AliFac sign-in code",
      text: `Your AliFac sign-in code is ${code}. It expires in 10 minutes. If you did not request it, ignore this email.`
    });
  } catch (e) {
    console.error("Email delivery failed:", e.message);
    return res.status(502).json({ error: "Could not send the sign-in email. Please try later." });
  }
  res.json({ message: "A sign-in code has been sent if the email can receive mail." });
});

app.post("/api/auth/verify-code", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const code = String(req.body.code || "").trim();
  const row = db.prepare("SELECT * FROM login_codes WHERE email=?").get(email);
  if (!row || row.expires_at < now() || row.attempts >= 5 || hash(code) !== row.code_hash) {
    if (row) db.prepare("UPDATE login_codes SET attempts=attempts+1 WHERE email=?").run(email);
    return res.status(400).json({ error: "The code is invalid or expired." });
  }
  db.prepare("DELETE FROM login_codes WHERE email=?").run(email);
  let user = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!user) {
    const info = db.prepare("INSERT INTO users(email,created_at) VALUES(?,?)").run(email, now());
    user = getUser(info.lastInsertRowid);
  }
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: "Could not create session." });
    req.session.userId = user.id;
    req.session.csrfToken = crypto.randomBytes(24).toString("hex");
    res.json({ user: getUser(user.id), csrfToken: req.session.csrfToken });
  });
});

app.post("/api/auth/logout", requireAuth, (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/me", requireAuth, (req, res) => {
  const user = getUser(req.session.userId);
  const ipHash = ipDigest(req);
  res.json({
    user,
    stats: getStats(user.id, ipHash, req.sessionID),
    bonusAvailable: user.points >= 10000 && user.last_bonus_day !== dayKey(),
    csrfToken: csrf(req)
  });
});

app.get("/api/ptc/launch", requireAuth, (req, res) => {
  const limits = getStats(req.session.userId, ipDigest(req), req.sessionID);
  if (limits.cooldownSeconds > 0) return res.status(429).json({ error: `Cooldown active for ${limits.cooldownSeconds} seconds.` });
  if (!limits.hourlyRemaining || !limits.dailyRemaining || !limits.sessionRemaining || !limits.ipHourlyRemaining) {
    return res.status(429).json({ error: "A click limit has been reached. Please try again later." });
  }
  const source = SOURCES[crypto.randomInt(SOURCES.length)];
  const nonce = crypto.randomBytes(24).toString("hex");
  req.session.ptc = { sourceId: source.id, nonce, startedAt: now() };
  res.json({ source: source.name, url: source.url, nonce, minimumSeconds: 30 });
});

app.post("/api/ptc/claim", requireAuth, (req, res) => {
  const attempt = req.session.ptc;
  if (!attempt || !req.body || req.body.nonce !== attempt.nonce) {
    return res.status(400).json({ error: "No valid visit is in progress. Launch a new PTC visit." });
  }
  const elapsed = now() - attempt.startedAt;
  if (elapsed < 30) return res.status(429).json({ error: `Please wait ${30 - elapsed} more seconds.` });

  const userId = req.session.userId;
  const ipHash = ipDigest(req);
  const stats = getStats(userId, ipHash, req.sessionID);
  if (stats.cooldownSeconds > 0) return res.status(429).json({ error: `Cooldown active for ${stats.cooldownSeconds} seconds.` });
  if (!stats.hourlyRemaining || !stats.dailyRemaining || !stats.sessionRemaining || !stats.ipHourlyRemaining) {
    return res.status(429).json({ error: "A click limit has been reached. Please try again later." });
  }
  const source = SOURCES.find(s => s.id === attempt.sourceId);
  if (!source) return res.status(400).json({ error: "Invalid PTC source." });

  const claimTx = db.transaction(() => {
    db.prepare("INSERT INTO claims(user_id,source,created_at,ip_hash,session_hash) VALUES(?,?,?,?,?)")
      .run(userId, source.id, now(), ipHash, hash(req.sessionID));
    db.prepare("UPDATE users SET points=points+10 WHERE id=?").run(userId);
  });
  claimTx();
  delete req.session.ptc;
  res.json({ message: "Visit timer completed. 10 points credited.", user: getUser(userId), stats: getStats(userId, ipHash, req.sessionID) });
});

app.post("/api/bonus/claim", requireAuth, (req, res) => {
  const userId = req.session.userId;
  const user = getUser(userId);
  if (user.points < 10000) return res.status(400).json({ error: "Reach 10,000 points to unlock the daily bonus." });
  if (user.last_bonus_day === dayKey()) return res.status(409).json({ error: "Today's bonus has already been claimed." });
  const result = db.prepare("UPDATE users SET points=points+500,last_bonus_day=? WHERE id=? AND points>=10000 AND (last_bonus_day IS NULL OR last_bonus_day<>?)")
    .run(dayKey(), userId, dayKey());
  if (!result.changes) return res.status(409).json({ error: "Today's bonus is unavailable." });
  res.json({ message: "Daily bonus: +500 points.", user: getUser(userId) });
});

const createWithdrawal = db.transaction((userId, points, address, network) => {
  const user = getUser(userId);
  if (!user || user.points < points) throw new Error("INSUFFICIENT");
  const debit = db.prepare("UPDATE users SET points=points-? WHERE id=? AND points>=?").run(points, userId, points);
  if (!debit.changes) throw new Error("INSUFFICIENT");
  const info = db.prepare(`INSERT INTO withdrawals(user_id,points,usd_cents,address,network,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?)`).run(userId, points, Math.floor(points / 10000), address, network, now(), now());
  return info.lastInsertRowid;
});
app.post("/api/withdrawals", requireAuth, (req, res) => {
  const points = Number(req.body.points);
  const address = String(req.body.address || "").trim();
  const network = String(req.body.network || "");
  if (!Number.isSafeInteger(points) || points < 10000 || points % 10000 !== 0) {
    return res.status(400).json({ error: "Withdrawal must be at least 10,000 points and in 10,000-point increments." });
  }
  if (address.length < 20 || address.length > 120 || !/^[a-zA-Z0-9]+$/.test(address)) {
    return res.status(400).json({ error: "Enter a valid-looking wallet address (letters and numbers only)." });
  }
  if (!["TRC20", "BEP20", "Polygon"].includes(network)) {
    return res.status(400).json({ error: "Choose a supported network." });
  }
  try {
    const id = createWithdrawal(req.session.userId, points, address, network);
    res.json({ message: "Withdrawal request added to the manual queue.", withdrawalId: id, user: getUser(req.session.userId) });
  } catch (e) {
    if (e.message === "INSUFFICIENT") return res.status(400).json({ error: "Insufficient points." });
    console.error(e);
    res.status(500).json({ error: "Could not create withdrawal." });
  }
});
app.get("/api/withdrawals", requireAuth, (req, res) => {
  const rows = db.prepare(`SELECT id,points,usd_cents,address,network,status,created_at,updated_at
    FROM withdrawals WHERE user_id=? ORDER BY created_at DESC LIMIT 50`).all(req.session.userId);
  res.json({ withdrawals: rows });
});

app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.listen(PORT, () => console.log(`AliFac listening on http://localhost:${PORT}`));
