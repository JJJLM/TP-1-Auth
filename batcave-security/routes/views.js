const express = require("express");
const path = require("path");
const isAuthenticated = require("../middlewares/authCheck");
const checkAdmin = require("../middlewares/checkAdmin");
const db = require("../config/db");

const router = express.Router();

router.get("/", (_req, res) => {
  res.redirect("/auth/login");
});

router.get("/setup-2fa", (_req, res) => {
  res.sendFile(path.join(__dirname, "../views/setup-2fa.html"));
});

router.get("/bat-computer", isAuthenticated, (_req, res) => {
  res.sendFile(path.join(__dirname, "../views/bat-computer.html"));
});

router.get("/admin/audit", isAuthenticated, checkAdmin, (_req, res) => {
  res.sendFile(path.join(__dirname, "../views/audit.html"));
});

router.get("/api/audit", isAuthenticated, checkAdmin, (_req, res) => {
  const logs = db.prepare("SELECT * FROM connexions_audit ORDER BY timestamp DESC LIMIT 200").all();
  res.json(logs);
});

module.exports = router;
