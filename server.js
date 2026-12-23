require("dotenv").config({ quiet: true });
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const MySQLStore = require("express-mysql-session")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const pool = require("./db");
const { sendResetEmail } = require("./mailer");

/* ===================== CONFIG ===================== */
const isProd = process.env.NODE_ENV === "production";
const PORT = Number(process.env.PORT || 3000);
const BCRYPT_COST = 12;
const USER_SESSION_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
const ADMIN_SESSION_MS = 1000 * 60 * 60 * 8;     // 8 hours
const MIN_USER_PW = 10;
const MIN_ADMIN_PW = 12;

let SECRET = process.env.SESSION_SECRET;
if (!SECRET || SECRET.length < 32) {
  if (isProd) {
    console.error("SESSION_SECRET is missing or shorter than 32 characters. Refusing to start.");
    process.exit(1);
  }
  SECRET = crypto.randomBytes(48).toString("hex"); // dev only: sessions reset on each restart
  console.warn("SESSION_SECRET not set. Using a temporary one (development only).");
}

let APP_ORIGIN = "";
if (process.env.APP_URL) {
  try { APP_ORIGIN = new URL(process.env.APP_URL).origin; }
  catch { console.error("APP_URL is not a valid URL."); process.exit(1); }
}
if (isProd && !APP_ORIGIN) console.warn("APP_URL is not set. Origin checks will compare against the request host.");

const ALLOWED_DOMAINS = (process.env.ALLOWED_EMAIL_DOMAINS || "").split(",").map(d => d.trim().toLowerCase()).filter(Boolean);
const ADMIN_IPS = (process.env.ADMIN_IP_ALLOWLIST || "").split(",").map(d => d.trim()).filter(Boolean);

const LEVELS = ["Easy", "Medium", "Hard"];
const DIFFICULTIES = ["Too easy", "About right", "Too hard"];
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", BCRYPT_COST); // keeps login timing the same for unknown emails

/* ===================== APP SETUP ===================== */
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", Number(process.env.TRUST_PROXY || 0));

app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      // The two pages use inline <script>/<style>, so 'unsafe-inline' is needed until they are split into files.
      "script-src": ["'self'", "'unsafe-inline'"],
      "style-src": ["'self'", "'unsafe-inline'"],
      "img-src": ["'self'", "data:"],
      "connect-src": ["'self'"],
      "object-src": ["'none'"],
      "frame-ancestors": ["'none'"],
      "base-uri": ["'self'"],
      "form-action": ["'self'"],
      "upgrade-insecure-requests": isProd ? [] : null
    }
  },
  strictTransportSecurity: isProd ? { maxAge: 31536000, includeSubDomains: true } : false
}));

app.use(express.json({ limit: "50kb" }));

// Never let browsers or proxies cache API responses (they contain personal data).
app.use("/api", (req, res, next) => { res.set("Cache-Control", "no-store"); next(); });

// Block cross-site writes: if a browser sends an Origin header, it must be this site.
app.use("/api", (req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const origin = req.get("origin");
  if (!origin) return next();
  const allowed = APP_ORIGIN || `${req.protocol}://${req.host}`;
  if (origin !== allowed) return res.status(403).json({ error: "Request blocked." });
  next();
});

// Optional: limit the admin page and admin API to known IP addresses.
function adminIpOnly(req, res, next) {
  if (!ADMIN_IPS.length) return next();
  const ip = (req.ip || "").replace(/^::ffff:/, "");
  if (ADMIN_IPS.includes(ip)) return next();
  return res.status(404).end();
}
app.use("/admin.html", adminIpOnly);
app.use("/api/admin", adminIpOnly);

app.get("/", (req, res) => res.redirect("/site.html"));
app.use(express.static(path.join(__dirname, "public"), { index: false, maxAge: isProd ? "1h" : 0 }));

app.get("/healthz", async (req, res) => {
  try { await pool.query("SELECT 1"); res.json({ ok: true }); }
  catch { res.status(503).json({ ok: false }); }
});

const sessionStore = new MySQLStore({
  createDatabaseTable: true,
  clearExpired: true,
  checkExpirationInterval: 1000 * 60 * 15,
  expiration: USER_SESSION_MS
}, pool);

app.use(session({
  name: "cap.sid",
  secret: SECRET,
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.COOKIE_SECURE ? process.env.COOKIE_SECURE === "true" : isProd,
    maxAge: USER_SESSION_MS
  }
}));

/* ===================== RATE LIMITS ===================== */
const tooMany = { error: "Too many attempts. Please wait 15 minutes and try again." };
const mkLimiter = limit => rateLimit({ windowMs: 15 * 60 * 1000, limit, standardHeaders: true, legacyHeaders: false, message: tooMany });
const authLimiter = mkLimiter(20);
const adminLoginLimiter = mkLimiter(8);
const resetLimiter = mkLimiter(20);
app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, limit: 600, standardHeaders: true, legacyHeaders: false, message: tooMany }));

/* ===================== HELPERS ===================== */
const parseJson = v => (typeof v === "string" ? JSON.parse(v) : v);
const s = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const normEmail = v => s(v, 255).toLowerCase();
const isEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v);
const toId = v => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : null; };
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

function checkPassword(pw, min) {
  if (typeof pw !== "string" || pw.length < min) return `Password must be at least ${min} characters.`;
  if (Buffer.byteLength(pw) > 72) return "Password is too long (72 bytes maximum).";
  return null;
}

// Start a fresh session id on login (prevents session fixation) while keeping the other role's login.
function establishSession(req, fields) {
  const keep = { userId: req.session.userId, adminId: req.session.adminId, adminAt: req.session.adminAt };
  return new Promise((resolve, reject) => {
    req.session.regenerate(err => {
      if (err) return reject(err);
      Object.assign(req.session, keep, fields);
      req.session.save(e => (e ? reject(e) : resolve()));
    });
  });
}

// Log a person out of every device (used after password changes and account deletion).
async function killSessions(kind, id, exceptSessionId = "") {
  try {
    await pool.query(
      `DELETE FROM sessions WHERE session_id <> ? AND JSON_EXTRACT(data, ?) = ?`,
      [exceptSessionId, kind === "admin" ? "$.adminId" : "$.userId", id]
    );
  } catch (e) { console.error("Could not clear sessions:", e.message); }
}

function requireUser(req, res, next) {
  if (!req.session.userId) return bad(res, "Not authenticated", 401);
  next();
}
function requireAdmin(req, res, next) {
  const fresh = req.session.adminAt && Date.now() - req.session.adminAt < ADMIN_SESSION_MS;
  if (!req.session.adminId || !fresh) return bad(res, "Admin authentication required", 401);
  next();
}

const hashCode = (email, code) => crypto.createHmac("sha256", SECRET).update(`${email}:${code}`).digest("hex");

// withAnswers=false is what learners get: no correct answers, no explanations.
async function getPortalBundle(withAnswers) {
  const [mods] = await pool.query("SELECT * FROM modules ORDER BY sort_order, created_at");
  const [qs] = await pool.query("SELECT * FROM questions ORDER BY sort_order, id");
  const [upcoming] = await pool.query("SELECT id, title, release_window AS `release` FROM upcoming_quizzes ORDER BY id");
  const [sets] = await pool.query("SELECT pass_mark AS passMark, draw_count AS drawCount FROM portal_settings WHERE id = 1");

  const modules = mods.map(m => ({
  id: m.id,
  icon: m.icon,
  t: m.title,
  d: m.description,
  cat: m.cat || "cyber",
  status: m.status || "past",
  region: m.region || "New Zealand",
  period: m.period || "",
  headline: m.headline || "",
  summary: m.summary || "",
  why: m.why || "",
  facts: parseJson(m.facts_json || "[]"),
  timeline: parseJson(m.timeline_json || "[]"),
  actions: parseJson(m.actions_json || "[]"),
  sources: parseJson(m.sources_json || "[]"),
  checked: m.checked_date ? String(m.checked_date).slice(0, 10) : "",
  q: qs.filter(q => q.module_id === m.id).map(q => {
    const base = { id: q.id, level: q.level, prompt: q.prompt, options: parseJson(q.options_json), topic: q.topic_code };
    return withAnswers
      ? { ...base, correctIndex: q.correct_index, explanation: q.explanation, sources: q.sources || "" }
      : base;
  })
}));


  return { modules, upcoming, settings: sets[0] || { passMark: 80, drawCount: 7 } };
}

/* ===================== PUBLIC / PORTAL DATA ===================== */
app.get("/api/portal-data", async (req, res) => {
  res.json(await getPortalBundle(false));
});

/* ===================== USER AUTH ===================== */
app.post("/api/auth/signup", authLimiter, async (req, res) => {
  const name = s(req.body.name, 150), org = s(req.body.org, 150), role = s(req.body.role, 150);
  const em = normEmail(req.body.email);
  const password = req.body.password;
  const subscribed = req.body.subscribed === true;

  if (!name || !org || !isEmail(em)) return bad(res, "Name, a valid email and organisation are required.");
  const pwErr = checkPassword(password, MIN_USER_PW);
  if (pwErr) return bad(res, pwErr);
  if (ALLOWED_DOMAINS.length && !ALLOWED_DOMAINS.includes(em.split("@")[1])) {
    return bad(res, "Sign-up is limited to approved organisation email addresses.", 403);
  }

  const hash = await bcrypt.hash(password, BCRYPT_COST);
  try {
    const [result] = await pool.query(
      "INSERT INTO users (name, email, org, role, password_hash, subscribed) VALUES (?, ?, ?, ?, ?, ?)",
      [name, em, org, role, hash, subscribed ? 1 : 0]
    );
    await establishSession(req, { userId: result.insertId });
    res.status(201).json({ ok: true, id: result.insertId });
  } catch (e) {
    if (e.code === "ER_DUP_ENTRY") return bad(res, "An account with this email already exists.", 409);
    throw e;
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const em = normEmail(req.body.email);
  const pw = typeof req.body.password === "string" ? req.body.password : "";
  const [rows] = await pool.query("SELECT id, password_hash FROM users WHERE email = ?", [em]);
  const ok = await bcrypt.compare(pw, rows.length ? rows[0].password_hash : DUMMY_HASH);
  if (!rows.length || !ok) return bad(res, "Incorrect email or password.", 401);
  await establishSession(req, { userId: rows[0].id });
  res.json({ ok: true });
});

app.post("/api/auth/logout", (req, res) => {
  delete req.session.userId;
  req.session.save(() => res.json({ ok: true }));
});

app.post("/api/auth/request-reset", resetLimiter, async (req, res) => {
  const em = normEmail(req.body.email);
  const generic = { ok: true, message: "If an account exists for that email, a 6-digit reset code has been sent. It expires in 15 minutes." };
  if (!isEmail(em)) return res.json(generic);

  const [rows] = await pool.query("SELECT id FROM users WHERE email = ?", [em]);
  if (rows.length) {
    const [recent] = await pool.query(
      "SELECT 1 FROM password_resets WHERE email = ? AND created_at > (NOW() - INTERVAL 60 SECOND)", [em]
    );
    if (!recent.length) {
      const code = String(crypto.randomInt(100000, 1000000));
      await pool.query(
        `INSERT INTO password_resets (email, code_hash, attempts, expires_at)
         VALUES (?, ?, 0, DATE_ADD(NOW(), INTERVAL 15 MINUTE))
         ON DUPLICATE KEY UPDATE code_hash = VALUES(code_hash), attempts = 0,
                                 expires_at = VALUES(expires_at), created_at = CURRENT_TIMESTAMP`,
        [em, hashCode(em, code)]
      );
      // Not awaited on purpose: response time must not reveal whether the email exists.
      sendResetEmail(em, code).catch(e => console.error("Reset email failed:", e.message));
    }
  }
  res.json(generic);
});

app.post("/api/auth/reset-password", resetLimiter, async (req, res) => {
  const em = normEmail(req.body.email);
  const code = s(req.body.code, 12);
  const pwErr = checkPassword(req.body.newPassword, MIN_USER_PW);
  if (pwErr) return bad(res, pwErr);
  const invalid = () => bad(res, "Invalid or expired reset code.");

  // Count this guess first, atomically. Five wrong guesses and the code is dead.
  const [inc] = await pool.query(
    "UPDATE password_resets SET attempts = attempts + 1 WHERE email = ? AND attempts < 5 AND expires_at > NOW()", [em]
  );
  if (!inc.affectedRows) return invalid();

  const [rows] = await pool.query("SELECT code_hash FROM password_resets WHERE email = ?", [em]);
  const a = Buffer.from(rows[0].code_hash), b = Buffer.from(hashCode(em, code));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return invalid();

  const hash = await bcrypt.hash(req.body.newPassword, BCRYPT_COST);
  const [u] = await pool.query("SELECT id FROM users WHERE email = ?", [em]);
  if (!u.length) return invalid();
  await pool.query("UPDATE users SET password_hash = ? WHERE id = ?", [hash, u[0].id]);
  await pool.query("DELETE FROM password_resets WHERE email = ?", [em]);
  await killSessions("user", u[0].id);
  res.json({ ok: true });
});

/* ===================== USER PROFILE & ATTEMPTS ===================== */
const ATTEMPT_SELECT = `SELECT a.id, a.user_id, a.module_id AS p, a.score AS s, a.total AS t, a.topic_breakdown_json AS tp,
            UNIX_TIMESTAMP(a.created_at) * 1000 AS at,
            f.rating AS fb_r, f.difficulty AS fb_d, f.comment AS fb_c,
            UNIX_TIMESTAMP(f.created_at) * 1000 AS fb_at
     FROM attempts a
     LEFT JOIN feedback f ON f.attempt_id = a.id`;

const shapeAttempt = a => ({
  id: a.id, p: a.p, s: a.s, t: a.t, at: Number(a.at), tp: parseJson(a.tp),
  fb: a.fb_r ? { r: a.fb_r, d: a.fb_d, c: a.fb_c || "", at: Number(a.fb_at) } : undefined
});

app.get("/api/me", requireUser, async (req, res) => {
  const [users] = await pool.query(
    "SELECT id, name, email, org, role, avatar_idx AS avatarIdx, subscribed FROM users WHERE id = ?",
    [req.session.userId]
  );
  if (!users.length) return bad(res, "User not found", 404);
  const [atts] = await pool.query(`${ATTEMPT_SELECT} WHERE a.user_id = ? ORDER BY a.created_at ASC`, [req.session.userId]);
  res.json({ profile: { ...users[0], subscribed: !!users[0].subscribed }, attempts: atts.map(shapeAttempt) });
});

app.put("/api/me", requireUser, async (req, res) => {
  const name = s(req.body.name, 150), org = s(req.body.org, 150), role = s(req.body.role, 150);
  const avatarIdx = Math.min(50, Math.max(0, parseInt(req.body.avatarIdx, 10) || 0));
  if (!name || !org) return bad(res, "Name and organisation are required.");
  await pool.query(
    "UPDATE users SET name = ?, org = ?, role = ?, avatar_idx = ?, subscribed = ? WHERE id = ?",
    [name, org, role, avatarIdx, req.body.subscribed === true ? 1 : 0, req.session.userId]
  );
  res.json({ ok: true });
});

app.put("/api/me/password", requireUser, authLimiter, async (req, res) => {
  const pwErr = checkPassword(req.body.newPassword, MIN_USER_PW);
  if (pwErr) return bad(res, pwErr);
  const [rows] = await pool.query("SELECT password_hash FROM users WHERE id = ?", [req.session.userId]);
  const current = typeof req.body.currentPassword === "string" ? req.body.currentPassword : "";
  if (!rows.length || !(await bcrypt.compare(current, rows[0].password_hash))) {
    return bad(res, "Current password is incorrect.", 401);
  }
  const hash = await bcrypt.hash(req.body.newPassword, BCRYPT_COST);
  await pool.query("UPDATE users SET password_hash = ? WHERE id = ?", [hash, req.session.userId]);
  await killSessions("user", req.session.userId, req.sessionID);
  res.json({ ok: true });
});

/*
  Quiz grading happens HERE, not in the browser.
  The browser sends only the choices. The server works out the score, saves it, and only then
  returns the correct answers and explanations.
  Allowed submissions: every question in the module, or every question of ONE level.
  This stops people from answering one easy question and scoring 100%.
*/
app.post("/api/attempts", requireUser, async (req, res) => {
  const moduleId = s(req.body.moduleId, 64);
  const answers = req.body.answers;
  if (!moduleId || !Array.isArray(answers) || answers.length < 1 || answers.length > 200) return bad(res, "Invalid submission.");

  const [rows] = await pool.query("SELECT * FROM questions WHERE module_id = ?", [moduleId]);
  if (!rows.length) return bad(res, "Module not found.", 404);
  const byId = new Map(rows.map(q => [q.id, q]));

  const chosen = new Map();
  for (const a of answers) {
    const qid = Number(a && a.qid), choice = Number(a && a.choice);
    if (!byId.has(qid) || chosen.has(qid) || !Number.isInteger(choice)) return bad(res, "Invalid submission.");
    chosen.set(qid, choice);
  }

  const sameSet = list => list.length === chosen.size && list.every(q => chosen.has(q.id));
  const wholeModule = sameSet(rows);
  const oneLevel = LEVELS.some(l => sameSet(rows.filter(q => q.level === l)));
  if (!wholeModule && !oneLevel) return bad(res, "Please answer every question in the module or level.");

  let score = 0;
  const tp = {};
  const review = [];
  for (const [qid, choice] of chosen) {
    const q = byId.get(qid);
    const ok = choice === q.correct_index;
    tp[q.topic_code] = tp[q.topic_code] || [0, 0];
    tp[q.topic_code][1]++;
    if (ok) { tp[q.topic_code][0]++; score++; }
    review.push({ qid, correctIndex: q.correct_index, explanation: q.explanation || "", sources: q.sources || "" });
  }

  const [result] = await pool.query(
    "INSERT INTO attempts (user_id, module_id, score, total, topic_breakdown_json) VALUES (?, ?, ?, ?, ?)",
    [req.session.userId, moduleId, score, chosen.size, JSON.stringify(tp)]
  );
  res.status(201).json({ id: result.insertId, score, total: chosen.size, tp, review });
});

app.post("/api/attempts/:id/feedback", requireUser, async (req, res) => {
  const attemptId = toId(req.params.id);
  const rating = Number(req.body.rating);
  const difficulty = req.body.difficulty;
  if (!attemptId) return bad(res, "Attempt not found", 404);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return bad(res, "Rating must be 1 to 5.");
  if (!DIFFICULTIES.includes(difficulty)) return bad(res, "Please choose a difficulty.");

  const [att] = await pool.query("SELECT id FROM attempts WHERE id = ? AND user_id = ?", [attemptId, req.session.userId]);
  if (!att.length) return bad(res, "Attempt not found", 404);

  await pool.query(
    `INSERT INTO feedback (attempt_id, rating, difficulty, comment) VALUES (?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE rating = VALUES(rating), difficulty = VALUES(difficulty), comment = VALUES(comment)`,
    [attemptId, rating, difficulty, s(req.body.comment, 500)]
  );
  res.json({ ok: true });
});

/* ===================== ADMIN AUTH ===================== */
app.post("/api/admin/login", adminLoginLimiter, async (req, res) => {
  const em = normEmail(req.body.email);
  const pw = typeof req.body.password === "string" ? req.body.password : "";
  const [rows] = await pool.query("SELECT id, email, password_hash FROM admins WHERE email = ?", [em]);
  const ok = await bcrypt.compare(pw, rows.length ? rows[0].password_hash : DUMMY_HASH);
  if (!rows.length || !ok) return bad(res, "Invalid admin email or password.", 401);
  await establishSession(req, { adminId: rows[0].id, adminAt: Date.now() });
  res.json({ ok: true, email: rows[0].email });
});

app.post("/api/admin/logout", (req, res) => {
  delete req.session.adminId;
  delete req.session.adminAt;
  req.session.save(() => res.json({ ok: true }));
});

app.put("/api/admin/password", requireAdmin, adminLoginLimiter, async (req, res) => {
  const pwErr = checkPassword(req.body.newPassword, MIN_ADMIN_PW);
  if (pwErr) return bad(res, pwErr);
  const [rows] = await pool.query("SELECT password_hash FROM admins WHERE id = ?", [req.session.adminId]);
  const current = typeof req.body.currentPassword === "string" ? req.body.currentPassword : "";
  if (!rows.length || !(await bcrypt.compare(current, rows[0].password_hash))) {
    return bad(res, "Current password is incorrect.", 401);
  }
  const hash = await bcrypt.hash(req.body.newPassword, BCRYPT_COST);
  await pool.query("UPDATE admins SET password_hash = ? WHERE id = ?", [hash, req.session.adminId]);
  await killSessions("admin", req.session.adminId, req.sessionID);
  res.json({ ok: true });
});

/* ===================== ADMIN MANAGEMENT ===================== */
app.get("/api/admin/bootstrap", requireAdmin, async (req, res) => {
  const [admins] = await pool.query("SELECT email FROM admins WHERE id = ?", [req.session.adminId]);
  const [users] = await pool.query("SELECT id, name, email, org, role, avatar_idx AS avatarIdx, subscribed FROM users ORDER BY created_at DESC");
  const [atts] = await pool.query(`${ATTEMPT_SELECT} ORDER BY a.created_at ASC`);

  const byUser = new Map();
  for (const a of atts) {
    if (!byUser.has(a.user_id)) byUser.set(a.user_id, []);
    byUser.get(a.user_id).push(shapeAttempt(a));
  }

  const usersWithAttempts = users.map(u => ({
    id: u.id,
    profile: { ...u, subscribed: !!u.subscribed },
    attempts: byUser.get(u.id) || []
  }));

  const bundle = await getPortalBundle(true);
  res.json({ adminEmail: admins[0]?.email || "", users: usersWithAttempts, ...bundle });
});

app.delete("/api/admin/users/:id", requireAdmin, async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid user id.");
  await pool.query("DELETE FROM users WHERE id = ?", [id]);
  await killSessions("user", id);
  res.json({ ok: true });
});

app.delete("/api/admin/users/:id/attempts", requireAdmin, async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid user id.");
  await pool.query("DELETE FROM attempts WHERE user_id = ?", [id]);
  res.json({ ok: true });
});

app.put("/api/admin/users/:id/unsubscribe", requireAdmin, async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid user id.");
  await pool.query("UPDATE users SET subscribed = 0 WHERE id = ?", [id]);
  res.json({ ok: true });
});

app.put("/api/admin/settings", requireAdmin, async (req, res) => {
  const passMark = Math.min(100, Math.max(10, parseInt(req.body.passMark, 10) || 80));
  const drawCount = Math.min(50, Math.max(1, parseInt(req.body.drawCount, 10) || 7));
  await pool.query("UPDATE portal_settings SET pass_mark = ?, draw_count = ? WHERE id = 1", [passMark, drawCount]);
  res.json({ passMark, drawCount });
});

const cleanIcon = v => Array.from(typeof v === "string" ? v.trim() : "").slice(0, 8).join("") || "📘";

app.post("/api/admin/modules", requireAdmin, async (req, res) => {
  const title = s(req.body.title, 150);
  if (!title) return bad(res, "Module title is required.");
  const description = s(req.body.description, 255);
  const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 40);
  const id = `${slug || "module"}_${Date.now().toString(36)}`;
  const [[{ maxOrder }]] = await pool.query("SELECT COALESCE(MAX(sort_order), -1) AS maxOrder FROM modules");
  await pool.query(
    "INSERT INTO modules (id, icon, title, description, sort_order) VALUES (?, ?, ?, ?, ?)",
    [id, cleanIcon(req.body.icon), title, description, maxOrder + 1]
  );
  res.status(201).json({ id });
});

app.put("/api/admin/modules/:id", requireAdmin, async (req, res) => {
  const title = s(req.body.title, 150);
  if (!title) return bad(res, "Module title is required.");
  const [r] = await pool.query(
    "UPDATE modules SET icon = ?, title = ?, description = ? WHERE id = ?",
    [cleanIcon(req.body.icon), title, s(req.body.description, 255), s(req.params.id, 64)]
  );
  if (!r.affectedRows) return bad(res, "Module not found.", 404);
  res.json({ ok: true });
});

// Warning: deleting a module also deletes every learner's attempts for it (cascade in the schema).
app.delete("/api/admin/modules/:id", requireAdmin, async (req, res) => {
  await pool.query("DELETE FROM modules WHERE id = ?", [s(req.params.id, 64)]);
  res.json({ ok: true });
});

function parseQuestion(b) {
  const level = LEVELS.includes(b.level) ? b.level : "Easy";
  const prompt = s(b.prompt, 2000);
  const options = Array.isArray(b.options) ? b.options.map(o => s(o, 500)) : [];
  const correctIndex = Number(b.correctIndex);
  const topic = s(b.topic || "PF", 8);
  if (!prompt) return { error: "Question text is required." };
  if (options.length < 2 || options.length > 6 || options.some(o => !o)) return { error: "Provide 2 to 6 non-empty answer options." };
  if (!Number.isInteger(correctIndex) || correctIndex < 0 || correctIndex >= options.length) return { error: "Choose which option is correct." };
  if (!/^[A-Za-z0-9_]{1,8}$/.test(topic)) return { error: "Topic code must be 1 to 8 letters or numbers." };
  return { level, prompt, options, correctIndex, topic, explanation: s(b.explanation, 2000), sources: s(b.sources, 4000) };
}

app.post("/api/admin/modules/:id/questions", requireAdmin, async (req, res) => {
  const q = parseQuestion(req.body);
  if (q.error) return bad(res, q.error);
  const [m] = await pool.query("SELECT id FROM modules WHERE id = ?", [s(req.params.id, 64)]);
  if (!m.length) return bad(res, "Module not found.", 404);
  const [result] = await pool.query(
    "INSERT INTO questions (module_id, level, prompt, options_json, correct_index, explanation, sources, topic_code) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    [m[0].id, q.level, q.prompt, JSON.stringify(q.options), q.correctIndex, q.explanation, q.sources, q.topic]
  );
  res.status(201).json({ id: result.insertId });
});

app.put("/api/admin/questions/:id", requireAdmin, async (req, res) => {
  const id = toId(req.params.id);
  const q = parseQuestion(req.body);
  if (!id) return bad(res, "Invalid question id.");
  if (q.error) return bad(res, q.error);
  const [r] = await pool.query(
    "UPDATE questions SET level = ?, prompt = ?, options_json = ?, correct_index = ?, explanation = ?, sources = ?, topic_code = ? WHERE id = ?",
    [q.level, q.prompt, JSON.stringify(q.options), q.correctIndex, q.explanation, q.sources, q.topic, id]
  );
  if (!r.affectedRows) return bad(res, "Question not found.", 404);
  res.json({ ok: true });
});

app.delete("/api/admin/questions/:id", requireAdmin, async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid question id.");
  await pool.query("DELETE FROM questions WHERE id = ?", [id]);
  res.json({ ok: true });
});

app.post("/api/admin/upcoming", requireAdmin, async (req, res) => {
  const title = s(req.body.title, 150), release = s(req.body.release, 100);
  if (!title || !release) return bad(res, "Title and release window are required.");
  const [result] = await pool.query("INSERT INTO upcoming_quizzes (title, release_window) VALUES (?, ?)", [title, release]);
  res.status(201).json({ id: result.insertId });
});

app.delete("/api/admin/upcoming/:id", requireAdmin, async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid id.");
  await pool.query("DELETE FROM upcoming_quizzes WHERE id = ?", [id]);
  res.json({ ok: true });
});

/* ===================== ERRORS ===================== */
/* ===================== THREAT DESK FEED + IMPORT (must stay above the /api 404 handler) ===================== */
const CAT_TOPIC = { cyber: "NW", fraud: "PF", geo: "SE", nature: "PD" };

// Threat feed: the daily GitHub job commits public/items.json, which ships with the app.
// If THREAT_FEED_URL is set (for example the raw GitHub URL of public/items.json), that is used instead.
async function loadThreatFeed() {
  const url = process.env.THREAT_FEED_URL;
  if (url) {
    try {
      // FEED_TOKEN is only needed if the GitHub repo is private
      const headers = process.env.FEED_TOKEN ? { Authorization: `Bearer ${process.env.FEED_TOKEN}` } : {};
      const r = await fetch(url, { headers, signal: AbortSignal.timeout(15000) });
      if (!r.ok) throw new Error(`feed ${r.status}`);
      return await r.json();
    } catch (e) {
      console.error("Could not read THREAT_FEED_URL, using the local file:", e.message);
    }
  }
  return JSON.parse(await require("fs").promises.readFile(path.join(__dirname, "public", "items.json"), "utf8"));
}

// One import at a time, so the timer and the admin button cannot insert the same questions twice
let importQueue = Promise.resolve();
function importThreats(items) {
  const run = importQueue.then(() => doImport(items));
  importQueue = run.catch(() => {});
  return run;
}

async function doImport(items) {
  let imported = 0;
  for (const it of items) {
    if (!it || !it.id || !it.title || !Array.isArray(it.levels)) continue;
    const modId = String(it.id).replace(/-/g, "_").slice(0, 64);
    const sources = Array.isArray(it.sources) ? it.sources : [];

    await pool.query(
      `INSERT INTO modules
        (id, icon, title, description, cat, status, region, period, event_date, headline, summary, why, facts_json, timeline_json, actions_json, sources_json, checked_date)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
        title = VALUES(title), description = VALUES(description), cat = VALUES(cat),
        status = VALUES(status), region = VALUES(region), period = VALUES(period),
        headline = VALUES(headline), summary = VALUES(summary), why = VALUES(why),
        facts_json = VALUES(facts_json), timeline_json = VALUES(timeline_json),
        actions_json = VALUES(actions_json), sources_json = VALUES(sources_json),
        checked_date = VALUES(checked_date)`,
      [
        modId,
        it.cat === "fraud" ? "🧾" : it.cat === "geo" ? "🌐" : it.cat === "nature" ? "🌪️" : "🛡️",
        s(it.title, 150),
        s(it.headline || it.summary || "", 255),
        ["cyber", "fraud", "geo", "nature"].includes(it.cat) ? it.cat : "cyber",
        ["live", "upcoming", "past"].includes(it.status) ? it.status : "past",
        s(it.region || "New Zealand", 100),
        s(it.period || "", 100),
        it.date || null,
        it.headline || "",
        it.summary || "",
        it.why || "",
        JSON.stringify(it.facts || []),
        JSON.stringify(it.timeline || []),
        JSON.stringify(it.actions || []),
        JSON.stringify(sources),
        it.checked || null
      ]
    );

    // Replace questions for this module only if none exist yet (preserves admin edits)
    const [[{ cnt }]] = await pool.query("SELECT COUNT(*) AS cnt FROM questions WHERE module_id = ?", [modId]);
    if (cnt === 0) {
      let sortOrder = 1;
      for (const lv of it.levels) {
        const levelName = LEVELS.includes(lv.name) ? lv.name : "Easy";
        for (const q of (lv.qs || [])) {
          const srcLines = (q.s || [])
            .map(idx => sources[idx])
            .filter(Boolean)
            .map(src => `${src.t} – ${src.u}`)
            .join("\n");
          await pool.query(
            `INSERT INTO questions (module_id, level, prompt, options_json, correct_index, explanation, sources, topic_code, sort_order)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              modId,
              levelName,
              q.q,
              JSON.stringify(q.o || []),
              Number(q.a) || 0,
              q.e || "",
              srcLines,
              CAT_TOPIC[it.cat] || "PF",
              sortOrder++
            ]
          );
        }
      }
    }
    imported++;
  }
  return imported;
}

async function autoSync() {
  try {
    const items = await loadThreatFeed();
    if (Array.isArray(items)) console.log(`Auto sync: ${await importThreats(items)} briefs checked.`);
  } catch (e) {
    console.error("Auto sync failed:", e.message);
  }
}

app.post("/api/admin/import-threat-desk", requireAdmin, async (req, res) => {
  let items = req.body.items;

  if (!Array.isArray(items)) {
    try {
      if (req.body.url) {
        const r = await fetch(req.body.url);
        if (!r.ok) return bad(res, `Could not fetch feed (${r.status}).`, 502);
        items = await r.json();
      } else {
        items = await loadThreatFeed();
      }
    } catch (e) {
      return bad(res, "Could not load the threat feed.", 502);
    }
  }
  if (!Array.isArray(items)) return bad(res, "Invalid items.json format.");

  res.json({ ok: true, imported: await importThreats(items) });
});

app.get("/api/threat-feed", async (req, res) => {
  try {
    const items = await loadThreatFeed();
    res.json(Array.isArray(items) ? items : []);
  } catch (e) {
    res.status(502).json({ error: "Threat Desk feed unavailable" });
  }
});

app.use("/api", (req, res) => bad(res, "Not found", 404));

app.use((err, req, res, next) => {
  if (err.type === "entity.parse.failed") return bad(res, "Invalid request body.");
  if (err.type === "entity.too.large") return bad(res, "Request is too large.", 413);
  console.error(err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: "Internal server error" });
});

/* ===================== START ===================== */
(async () => {
  try { await pool.query("SELECT 1"); }
  catch (e) { console.error("Cannot reach the database:", e.message); process.exit(1); }

  autoSync();
  setInterval(autoSync, 60 * 60 * 1000).unref(); // then every hour

  const server = app.listen(PORT, () => {
    console.log(`Portal running on port ${PORT} (${isProd ? "production" : "development"})`);
    if (!isProd) console.log(`  User site:  http://localhost:${PORT}/site.html\n  Admin site: http://localhost:${PORT}/admin.html`);
  });

  const shutdown = () => {
    console.log("Shutting down...");
    server.close(async () => { await pool.end().catch(() => {}); process.exit(0); });
    setTimeout(() => process.exit(1), 10000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
})();
