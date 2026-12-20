// Operator-only local CLI. Run on the server host; never expose this as a web route.
require("dotenv").config();
const Database = require("better-sqlite3");
const path = require("path");
const db = new Database(path.join(__dirname, "..", "data", "alifac.sqlite"));
const [idRaw, status, ...noteParts] = process.argv.slice(2);
const id = Number(idRaw);
const note = noteParts.join(" ").slice(0, 500);
if (!Number.isSafeInteger(id) || id < 1 || !["paid", "rejected"].includes(status)) {
  console.error("Usage: node scripts/set-withdrawal-status.js <withdrawal-id> <paid|rejected> [operator note]");
  process.exit(1);
}
const tx = db.transaction(() => {
  const row = db.prepare("SELECT * FROM withdrawals WHERE id=?").get(id);
  if (!row) throw new Error("Withdrawal not found.");
  if (row.status !== "pending") throw new Error("Only pending requests can be updated.");
  db.prepare("UPDATE withdrawals SET status=?,updated_at=?,operator_note=? WHERE id=?")
    .run(status, Math.floor(Date.now()/1000), note, id);
  if (status === "rejected") {
    db.prepare("UPDATE users SET points=points+? WHERE id=?").run(row.points, row.user_id);
  }
});
try { tx(); console.log(`Withdrawal ${id} marked ${status}.`); }
catch (e) { console.error(e.message); process.exitCode = 1; }
finally { db.close(); }
