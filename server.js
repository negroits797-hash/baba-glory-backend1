const express = require("express");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const jwt = require("jsonwebtoken");

const app = express();
app.use(helmet());
app.use(express.json({limit:"32kb"}));

const db = new Database(process.env.DB_FILE || "baba-glory.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS groups(id INTEGER PRIMARY KEY, name TEXT NOT NULL, invite_url TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, message TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS app_config(key TEXT PRIMARY KEY, value TEXT NOT NULL);
`);

const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) {
  console.error("Set JWT_SECRET to a random secret of at least 32 characters.");
  process.exit(1);
}
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  const exists = db.prepare("SELECT id FROM admins WHERE email=?").get(process.env.ADMIN_EMAIL);
  if (!exists) {
    const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
    db.prepare("INSERT INTO admins(email,password_hash) VALUES(?,?)").run(process.env.ADMIN_EMAIL, hash);
    console.log("Initial admin created from environment variables.");
  }
}

function auth(req,res,next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  try {
    const payload = jwt.verify(token, secret);
    if (payload.role !== "admin") throw new Error("bad role");
    req.admin = payload; next();
  } catch (_) { return res.status(401).json({error:"Unauthorized"}); }
}
const validText = (s,n=300) => typeof s === "string" && s.trim().length > 0 && s.length <= n;

app.get("/health", (_req,res) => res.json({ok:true, service:"BABA GLORY"}));

app.post("/api/admin/login", (req,res) => {
  const {email,password} = req.body || {};
  if (!validText(email,254) || !validText(password,200)) return res.status(400).json({error:"Email and password required"});
  const admin = db.prepare("SELECT * FROM admins WHERE email=?").get(email.trim().toLowerCase());
  if (!admin || !bcrypt.compareSync(password, admin.password_hash)) return res.status(401).json({error:"Invalid login"});
  const token = jwt.sign({sub:String(admin.id), role:"admin"}, secret, {expiresIn:"8h"});
  res.json({token, expiresIn:28800});
});

app.get("/api/admin/overview", auth, (_req,res) => {
  res.json({
    groups: db.prepare("SELECT COUNT(*) n FROM groups").get().n,
    announcements: db.prepare("SELECT COUNT(*) n FROM announcements WHERE active=1").get().n,
    service:"online"
  });
});

app.get("/api/admin/groups", auth, (_req,res) => {
  res.json(db.prepare("SELECT id,name,invite_url AS inviteUrl FROM groups ORDER BY id DESC").all());
});
app.post("/api/admin/groups", auth, (req,res) => {
  const {name,inviteUrl=""} = req.body || {};
  if (!validText(name,100) || typeof inviteUrl !== "string" || inviteUrl.length>500)
    return res.status(400).json({error:"Invalid group data"});
  const result = db.prepare("INSERT INTO groups(name,invite_url) VALUES(?,?)").run(name.trim(),inviteUrl.trim());
  res.status(201).json({id:result.lastInsertRowid,name:name.trim(),inviteUrl:inviteUrl.trim()});
});
app.delete("/api/admin/groups/:id", auth, (req,res) => {
  const result = db.prepare("DELETE FROM groups WHERE id=?").run(Number(req.params.id));
  res.json({deleted:result.changes===1});
});

app.get("/api/admin/announcements", auth, (_req,res) => {
  res.json(db.prepare("SELECT id,message,active,created_at AS createdAt FROM announcements ORDER BY id DESC").all());
});
app.post("/api/admin/announcements", auth, (req,res) => {
  const {message} = req.body || {};
  if (!validText(message,1000)) return res.status(400).json({error:"Announcement required (max 1000 chars)"});
  const result = db.prepare("INSERT INTO announcements(message) VALUES(?)").run(message.trim());
  res.status(201).json({id:result.lastInsertRowid,message:message.trim(),active:1});
});
app.patch("/api/admin/announcements/:id", auth, (req,res) => {
  const active = req.body && req.body.active;
  if (![0,1,false,true].includes(active)) return res.status(400).json({error:"active must be boolean"});
  const result = db.prepare("UPDATE announcements SET active=? WHERE id=?").run(active?1:0,Number(req.params.id));
  res.json({updated:result.changes===1});
});

app.get("/api/admin/config", auth, (_req,res) => {
  res.json(Object.fromEntries(db.prepare("SELECT key,value FROM app_config").all().map(x=>[x.key,x.value])));
});
app.put("/api/admin/config/:key", auth, (req,res) => {
  const key=req.params.key;
  const {value}=req.body||{};
  if (!/^[a-zA-Z0-9_-]{1,50}$/.test(key) || typeof value!=="string" || value.length>1000)
    return res.status(400).json({error:"Invalid config"});
  db.prepare("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key,value);
  res.json({saved:true});
});

// Real Guild Glory intentionally remains unavailable until an authorized provider API
// contract and credentials are configured. Never return fabricated Glory values.
app.get("/api/guild/:region/:guildId", (_req,res) =>
  res.status(503).json({available:false,message:"Authorized Guild API is not configured"}));

const port=process.env.PORT||3000;
app.listen(port,()=>console.log(`BABA GLORY backend listening on ${port}`));
