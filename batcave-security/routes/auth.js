const express = require("express");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const path = require("path");
const db = require("../config/db");

const COOKIE_OPTS = {
  httpOnly: true,
  sameSite: "strict",
};

const router = express.Router();

const failedAttempts = {};
const MAX_ATTEMPTS = 3;
const BLOCK_DURATION = 30 * 1000;

router.get("/login", (_req, res) => {
  res.sendFile(path.join(__dirname, "../views/login.html"));
});

router.post("/login", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.redirect("/auth/login?error=Identifiants+manquants");
  }

  const attempt = failedAttempts[username];
  if (attempt && attempt.blockedUntil > Date.now()) {
    const remaining = Math.ceil((attempt.blockedUntil - Date.now()) / 1000);
    return res.redirect(
      `/auth/login?error=Compte+bloqué.+Réessayez+dans+${remaining}s`
    );
  }

  const user = db
    .prepare("SELECT * FROM users WHERE username = ?")
    .get(username.trim());

  if (user && (await bcrypt.compare(password, user.password_hash))) {
    delete failedAttempts[username];

    const accessToken = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "15s" }
    );

    const refreshToken = crypto.randomBytes(64).toString("hex");
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
      .toISOString()
      .replace("T", " ")
      .slice(0, 19);

    db.prepare(
      "INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)"
    ).run(refreshToken, user.id, expiresAt);

    db.prepare("INSERT INTO logs (username, route) VALUES (?, ?)").run(
      user.username,
      "/auth/login"
    );
    db.prepare(
      "INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'LOGIN', ?, ?)"
    ).run(user.username, req.ip, req.headers["user-agent"]);

    res.cookie("access_token", accessToken, {
      ...COOKIE_OPTS,
      maxAge: 15 * 1000,
    });
    res.cookie("refresh_token", refreshToken, {
      ...COOKIE_OPTS,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return res.redirect("/bat-computer");
  } else {
    if (!failedAttempts[username])
      failedAttempts[username] = { count: 0, blockedUntil: 0 };
    failedAttempts[username].count += 1;
    if (failedAttempts[username].count >= MAX_ATTEMPTS) {
      failedAttempts[username].blockedUntil = Date.now() + BLOCK_DURATION;
      return res.redirect(
        "/auth/login?error=Trop+de+tentatives.+Compte+bloqué+30+secondes"
      );
    }
    return res.redirect("/auth/login?error=Identifiants+invalides");
  }
});

router.get("/logout", (req, res) => {
  const refreshToken = req.cookies?.refresh_token;

  if (refreshToken) {
    const row = db
      .prepare(
        "SELECT users.username FROM refresh_tokens JOIN users ON users.id = refresh_tokens.user_id WHERE refresh_tokens.token = ?"
      )
      .get(refreshToken);

    db.prepare("DELETE FROM refresh_tokens WHERE token = ?").run(refreshToken);

    if (row) {
      db.prepare(
        "INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'LOGOUT', ?, ?)"
      ).run(row.username, req.ip, req.headers["user-agent"]);
    }
  }

  res.clearCookie("access_token");
  res.clearCookie("refresh_token");
  res.redirect("/auth/login");
});

router.post("/refresh", (req, res) => {
  const token = req.cookies?.refresh_token;

  if (!token) {
    return res.status(401).json({ error: "Refresh token manquant" });
  }

  const row = db
    .prepare(
      `SELECT refresh_tokens.expires_at, users.id, users.username, users.role
     FROM refresh_tokens
     JOIN users ON users.id = refresh_tokens.user_id
     WHERE refresh_tokens.token = ?`
    )
    .get(token);

  if (!row) {
    return res.status(401).json({ error: "Refresh token invalide" });
  }

  if (new Date(row.expires_at) < new Date()) {
    db.prepare("DELETE FROM refresh_tokens WHERE token = ?").run(token);
    res.clearCookie("access_token");
    res.clearCookie("refresh_token");
    return res.status(401).json({ error: "Refresh token expiré" });
  }

  const accessToken = jwt.sign(
    { id: row.id, username: row.username, role: row.role },
    process.env.JWT_SECRET,
    { expiresIn: "15s" }
  );

  res.cookie("access_token", accessToken, {
    ...COOKIE_OPTS,
    maxAge: 15 * 1000,
  });
  return res.json({ ok: true });
});

router.get("/register", (_req, res) => {
  res.sendFile(path.join(__dirname, "../views/register.html"));
});

router.post("/register", async (req, res) => {
  const { username, password } = req.body;

  const trimmedUsername = username.trim();
  if (trimmedUsername.includes(" ") || trimmedUsername === "") {
    return res.redirect(
      "/auth/register?error=Le+nom+ne+doit+pas+contenir+d'espaces"
    );
  }

  if (password.length < 8) {
    return res.redirect(
      "/auth/register?error=Mot+de+passe+trop+court+(8+caractères+minimum)"
    );
  }

  try {
    const existingUser = db
      .prepare("SELECT * FROM users WHERE username = ?")
      .get(trimmedUsername);
    if (existingUser) {
      return res.redirect("/auth/register?error=Ce+nom+est+déjà+pris");
    }

    const hash = await bcrypt.hash(password, 10);
    const result = db
      .prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)")
      .run(trimmedUsername, hash);

    const newUserId = result.lastInsertRowid;

    const accessToken = jwt.sign(
      { id: newUserId, username: trimmedUsername, role: "USER" },
      process.env.JWT_SECRET,
      { expiresIn: "15s" }
    );

    const refreshToken = crypto.randomBytes(64).toString("hex");
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
      .toISOString()
      .replace("T", " ")
      .slice(0, 19);

    db.prepare(
      "INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)"
    ).run(refreshToken, newUserId, expiresAt);

    res.cookie("access_token", accessToken, {
      ...COOKIE_OPTS,
      maxAge: 15 * 1000,
    });
    res.cookie("refresh_token", refreshToken, {
      ...COOKIE_OPTS,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    res.redirect("/bat-computer");
  } catch (err) {
    if (err.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.redirect("/auth/register?error=Ce+nom+est+déjà+pris");
    }
    console.error("Erreur inscription :", err);
    res.redirect("/auth/register?error=Erreur+serveur");
  }
});

module.exports = router;
