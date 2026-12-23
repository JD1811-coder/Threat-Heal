// Creates or resets an admin login.
//   1. Put ADMIN_EMAIL and ADMIN_PASSWORD (12+ characters) in .env
//   2. Run:  npm run create-admin
//   3. DELETE those two lines from .env
require("dotenv").config({ quiet: true });
const bcrypt = require("bcryptjs");
const pool = require("./db");

(async () => {
  const email = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD || "";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new Error("Set a valid ADMIN_EMAIL in .env");
  if (password.length < 12) throw new Error("ADMIN_PASSWORD must be at least 12 characters");
  const hash = await bcrypt.hash(password, 12);
  const [rows] = await pool.query("SELECT id FROM admins WHERE email = ?", [email]);
  if (rows.length) {
    await pool.query("UPDATE admins SET password_hash = ? WHERE id = ?", [hash, rows[0].id]);
    console.log(`Updated password for admin ${email}`);
  } else {
    await pool.query("INSERT INTO admins (email, password_hash) VALUES (?, ?)", [email, hash]);
    console.log(`Created admin ${email}`);
  }
  console.log("Now delete ADMIN_EMAIL and ADMIN_PASSWORD from .env");
  await pool.end();
})().catch(async (e) => { console.error("Failed:", e.message); try { await pool.end(); } catch {} process.exit(1); });
