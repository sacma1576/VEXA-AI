const express = require("express");
const nodemailer = require("nodemailer");
const crypto = require("crypto");

const { PORT = 3000, ALLOWED_ORIGIN = "", SMTP_HOST, SMTP_PORT = 587, SMTP_USER, SMTP_PASS, MAIL_FROM, SECRET } = process.env;
if (!SECRET || SECRET.length < 32 || !SMTP_HOST || !MAIL_FROM) {
  console.error("Eksik ayar: SECRET (en az 32 karakter), SMTP_HOST ve MAIL_FROM gerekli. .env dosyasını kontrol et.");
  process.exit(1);
}

const CODE_TTL = 10 * 60e3, RESEND_WAIT = 60e3, MAX_TRIES = 5, IP_LIMIT = 10, IP_WINDOW = 60 * 60e3, TOKEN_TTL = 30 * 60e3;
const EM = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const origins = ALLOWED_ORIGIN.split(",").map(s => s.trim()).filter(Boolean);

const mailer = nodemailer.createTransport({
  host: SMTP_HOST, port: Number(SMTP_PORT), secure: Number(SMTP_PORT) === 465,
  auth: SMTP_USER ? { user: SMTP_USER, pass: SMTP_PASS } : undefined
});

const codes = new Map(); // email -> {hash, exp, tries, sentAt}
const ips = new Map();   // ip -> [zaman damgaları]
const hmac = s => crypto.createHmac("sha256", SECRET).update(s).digest("hex");

setInterval(() => {
  const n = Date.now();
  for (const [k, v] of codes) if (v.exp < n) codes.delete(k);
  for (const [k, v] of ips) { const a = v.filter(t => n - t < IP_WINDOW); a.length ? ips.set(k, a) : ips.delete(k); }
}, 60e3).unref();

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "2kb" }));

app.use((req, res, next) => {
  const o = req.headers.origin;
  if (o && (origins.includes("*") || origins.includes(o))) {
    res.setHeader("Access-Control-Allow-Origin", origins.includes("*") ? "*" : o);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/health", (_, res) => res.json({ ok: true }));
app.get("/", (_, res) => res.sendFile(require("path").join(__dirname, "index.html")));

app.post("/api/send-code", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!EM.test(email) || email.length > 254) return res.status(400).json({ error: "invalid_email" });

  const now = Date.now(), hits = (ips.get(req.ip) || []).filter(t => now - t < IP_WINDOW);
  if (hits.length >= IP_LIMIT) return res.status(429).json({ error: "too_many" });

  const prev = codes.get(email);
  if (prev && now - prev.sentAt < RESEND_WAIT) {
    return res.status(429).json({ error: "wait", retryAfter: Math.ceil((RESEND_WAIT - (now - prev.sentAt)) / 1000) });
  }

  const code = String(crypto.randomInt(0, 1e6)).padStart(6, "0");
  codes.set(email, { hash: hmac(email + ":" + code), exp: now + CODE_TTL, tries: 0, sentAt: now });
  hits.push(now); ips.set(req.ip, hits);

  try {
    await mailer.sendMail({
      from: MAIL_FROM, to: email,
      subject: "VEXA AI doğrulama kodun: " + code,
      text: `VEXA AI doğrulama kodun: ${code}\nKod 10 dakika geçerlidir. Bu isteği sen yapmadıysan bu e-postayı yok sayabilirsin.`,
      html: `<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto;padding:24px">
<h2 style="margin:0 0 12px">VEXA AI</h2><p>E-posta adresini onaylamak için bu kodu kullan:</p>
<p style="font-size:32px;letter-spacing:8px;font-weight:bold;margin:16px 0">${code}</p>
<p style="color:#666;font-size:13px">Kod 10 dakika geçerlidir. Bu isteği sen yapmadıysan bu e-postayı yok sayabilirsin.</p></div>`
    });
    res.json({ ok: true });
  } catch (e) {
    codes.delete(email);
    console.error("Mail gönderilemedi:", e.message);
    res.status(502).json({ error: "mail_failed" });
  }
});

app.post("/api/verify-code", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const code = String(req.body?.code || "").trim();
  if (!EM.test(email) || !/^\d{6}$/.test(code)) return res.status(400).json({ error: "invalid" });

  const rec = codes.get(email);
  if (!rec || rec.exp < Date.now()) { codes.delete(email); return res.status(400).json({ error: "expired" }); }
  if (rec.tries >= MAX_TRIES) { codes.delete(email); return res.status(429).json({ error: "locked" }); }

  const ok = crypto.timingSafeEqual(Buffer.from(rec.hash), Buffer.from(hmac(email + ":" + code)));
  if (!ok) { rec.tries++; return res.status(400).json({ error: "invalid", left: MAX_TRIES - rec.tries }); }

  codes.delete(email);
  const body = Buffer.from(JSON.stringify({ e: email, exp: Date.now() + TOKEN_TTL })).toString("base64url");
  res.json({ ok: true, token: body + "." + hmac(body) });
});

app.listen(PORT, () => console.log("VEXA mail sunucusu çalışıyor: " + PORT));
                    
