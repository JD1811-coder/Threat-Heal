// Applies scripts/quiz_fixes.json to public/items.json and to your local database.
// Run: node fix-quizzes.js   (safe to run twice)
const fs = require("fs");
const fixes = require("./scripts/quiz_fixes.json");
const file = "public/items.json";

(async () => {
  const raw = fs.readFileSync(file, "utf8");
  const items = JSON.parse(raw);
  let changed = 0, skipped = 0;
  for (const it of items) {
    const wanted = new Map((fixes[it.id] || []).map(f => [f.q, f]));
    for (const lv of it.levels || []) for (const q of lv.qs || []) {
      const f = wanted.get(q.q);
      if (!f) continue;
      // Only apply if the correct answer is still the one the fix was written for
      if (q.o[q.a] !== f.o[f.a]) { skipped++; console.log("Skipped (answer changed):", q.q); continue; }
      q.o = f.o; q.a = f.a; changed++;
    }
  }
  let out = JSON.stringify(items, null, 1);
  if (raw.includes("\r\n")) out = out.replace(/\n/g, "\r\n");
  if (raw.endsWith("\n")) out += raw.includes("\r\n") ? "\r\n" : "\n";
  fs.writeFileSync(file, out);
  console.log(`items.json: ${changed} questions updated, ${skipped} skipped.`);

  try {
    require("dotenv").config();
    const pool = require("./db");
    let rows = 0;
    for (const [id, list] of Object.entries(fixes)) {
      const modId = id.replace(/-/g, "_").slice(0, 64);
      for (const f of list) {
        const [found] = await pool.query(
          "SELECT id, options_json, correct_index FROM questions WHERE module_id = ? AND prompt = ?", [modId, f.q]);
        for (const r of found) {
          const old = typeof r.options_json === "string" ? JSON.parse(r.options_json) : r.options_json;
          if (old[r.correct_index] !== f.o[f.a]) continue; // edited by an admin: leave it
          await pool.query("UPDATE questions SET options_json = ?, correct_index = ? WHERE id = ?",
            [JSON.stringify(f.o), f.a, r.id]);
          rows++;
        }
      }
    }
    console.log(`Database: ${rows} questions updated.`);
    await pool.end();
  } catch (e) {
    console.log("Database not updated:", e.message);
    process.exitCode = 1;
  }
})();
