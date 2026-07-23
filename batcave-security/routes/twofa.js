const express = require("express");
const crypto = require("crypto");
const qrcode = require("qrcode");
const { authenticator } = require("@otplib/preset-v11");
const db = require("../config/db");
const checkAuthApiNoTwoFA = require("../middlewares/checkAuthApiNoTwoFA");

const router = express.Router();

const COOKIE_OPTS = { httpOnly: true, sameSite: "strict" };

function issueTokens(res, user) {
  const jwt = require("jsonwebtoken");
  const accessToken = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "15m" }
  );
  const refreshToken = crypto.randomBytes(64).toString("hex");
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
    .toISOString()
    .replace("T", " ")
    .slice(0, 19);

  db.prepare(
    "INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)"
  ).run(refreshToken, user.id, expiresAt);

  res.cookie("access_token", accessToken, {
    ...COOKIE_OPTS,
    maxAge: 15 * 60 * 1000,
  });
  res.cookie("refresh_token", refreshToken, {
    ...COOKIE_OPTS,
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

router.get("/setup", checkAuthApiNoTwoFA, async (req, res) => {
  const secret = authenticator.generateSecret();
  const otpauthUrl = authenticator.keyuri(req.user.username, "Batcave", secret);
  db.prepare("UPDATE users SET two_factor_secret = ? WHERE id = ?").run(
    secret,
    req.user.id
  );
  const qrDataUrl = await qrcode.toDataURL(otpauthUrl);

  res.json({
    qrCode: qrDataUrl,
  });
});
router.post("/confirm", checkAuthApiNoTwoFA, (req, res) => {
  const { totpCode } = req.body;
  if (!totpCode) {
    return res.status(400).json({ error: "Code TOTP requis." });
  }

  const user = db
    .prepare("SELECT two_factor_secret FROM users WHERE id = ?")
    .get(req.user.id);

  if (!user?.two_factor_secret) {
    return res.status(400).json({
      error: "2FA non initialisée. Appelez d'abord GET /api/2fa/setup.",
    });
  }
  const isValid = authenticator.verify({
    token: String(totpCode),
    secret: user.two_factor_secret,
  });

  if (!isValid) {
    return res.status(401).json({ error: "Code invalide ou expiré." });
  }

  db.prepare("UPDATE users SET two_factor_enabled = 1 WHERE id = ?").run(
    req.user.id
  );

  res.json({
    message:
      "2FA activée avec succès. Elle sera requise à la prochaine connexion.",
  });
});

router.post("/verify", (req, res) => {
  const { username, totpCode } = req.body;

  if (!username || !totpCode) {
    return res.status(400).json({ error: "username et totpCode requis." });
  }

  const user = db
    .prepare(
      "SELECT id, username, role, two_factor_secret, two_factor_enabled FROM users WHERE username = ?"
    )
    .get(username);

  if (!user || !user.two_factor_enabled || !user.two_factor_secret) {
    return res
      .status(401)
      .json({ error: "Utilisateur introuvable ou 2FA non activée." });
  }

  const isValid = authenticator.verify({
    token: String(totpCode),
    secret: user.two_factor_secret,
  });

  if (!isValid) {
    return res.status(401).json({ error: "Code TOTP invalide ou expiré." });
  }

  issueTokens(res, user);
  db.prepare(
    "INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'LOGIN', ?, ?)"
  ).run(username, req.ip, req.headers["user-agent"]);
  res.json({ ok: true, message: "Authentification complète." });
});

module.exports = router;
