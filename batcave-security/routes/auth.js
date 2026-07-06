const express = require("express");
const bcrypt = require("bcrypt");
const path = require("path");
const db = require("../config/db");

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

    req.session.regenerate((err) => {
      if (err) return res.redirect("/auth/login?error=Erreur+serveur");
      req.session.user = {
        id: user.id,
        username: user.username,
        role: user.role,
        ip: req.ip,
        userAgent: req.headers["user-agent"],
      };
      db.prepare("INSERT INTO logs (username, route) VALUES (?, ?)").run(user.username, "/auth/login");
      db.prepare("INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'LOGIN', ?, ?)").run(user.username, req.ip, req.headers["user-agent"]);
      req.session.save(() => res.redirect("/bat-computer"));
    });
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
  const username = req.session?.user?.username;
  const ip = req.ip;
  const ua = req.headers["user-agent"];
  req.session.destroy(() => {
    if (username) {
      db.prepare("INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'LOGOUT', ?, ?)").run(username, ip, ua);
    }
    res.clearCookie("bat_identity");
    res.redirect("/auth/login");
  });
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

    req.session.regenerate((err) => {
      if (err) return res.redirect("/auth/login");
      req.session.user = {
        id: result.lastInsertRowid,
        username: trimmedUsername,
        role: "USER",
        ip: req.ip,
        userAgent: req.headers["user-agent"],
      };
      req.session.save(() => res.redirect("/bat-computer"));
    });
  } catch (err) {
    if (err.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.redirect("/auth/register?error=Ce+nom+est+déjà+pris");
    }
    console.error("Erreur inscription :", err);
    res.redirect("/auth/register?error=Erreur+serveur");
  }
});

module.exports = router;
