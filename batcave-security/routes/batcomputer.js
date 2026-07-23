const express = require("express");
const bcrypt = require("bcrypt");
const db = require("../config/db");
const checkAuthApi = require("../middlewares/checkAuthApi");
const checkAdmin = require("../middlewares/checkAdmin");

// ANSSI : 12 cars min, 1 maj, 1 min, 1 chiffre, 1 spécial
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^a-zA-Z\d]).{12,}$/;

const router = express.Router();

router.get("/me", checkAuthApi, (req, res) => {
  res.json({ id: req.user.id, username: req.user.username, role: req.user.role });
});

router.get("/secrets", checkAuthApi, (_req, res) => {
  const secrets = db.prepare("SELECT * FROM secrets").all();
  res.json(secrets);
});

router.post("/secrets", checkAuthApi, checkAdmin, (req, res) => {
  const { name, desc } = req.body;
  if (!name || !desc) {
    return res.status(400).json({ error: "Les champs name et desc sont requis." });
  }
  db.prepare("INSERT INTO secrets (name, desc) VALUES (?, ?)").run(name.trim(), desc.trim());
  res.status(201).json({ message: "Secret ajouté." });
});

router.get("/reports", checkAuthApi, (req, res) => {
  const reports = db.prepare("SELECT * FROM reports WHERE user_id = ? ORDER BY created_at DESC").all(req.user.id);
  res.json(reports);
});

router.post("/reports", checkAuthApi, checkAdmin, (req, res) => {
  const { content } = req.body;
  if (!content || content.trim() === "") {
    return res.status(400).json({ error: "Le contenu du rapport est requis." });
  }
  db.prepare("INSERT INTO reports (user_id, content) VALUES (?, ?)").run(req.user.id, content.trim());
  res.status(201).json({ message: "Rapport enregistré." });
});

router.post("/auth/change-password", checkAuthApi, async (req, res) => {
  const { oldPassword, newPassword } = req.body;

  if (!oldPassword || !newPassword) {
    return res.status(400).json({ error: "Les deux mots de passe sont requis." });
  }

  // 1. Récupère le hash actuel depuis la BDD (req.user vient du JWT, pas de la BDD)
  const user = db.prepare("SELECT password_hash FROM users WHERE id = ?").get(req.user.id);
  if (!user) {
    return res.status(404).json({ error: "Utilisateur introuvable." });
  }

  // 2. Authenticité : l'ancien mot de passe correspond-il au hash stocké ?
  const match = await bcrypt.compare(oldPassword, user.password_hash);
  if (!match) {
    return res.status(401).json({ error: "Ancien mot de passe incorrect." });
  }

  // 3. Robustesse ANSSI : validation exclusivement côté serveur
  if (!PASSWORD_REGEX.test(newPassword)) {
    return res.status(400).json({
      error: "Le nouveau mot de passe doit contenir au moins 12 caractères, une majuscule, une minuscule, un chiffre et un caractère spécial.",
    });
  }

  // 4. Hachage et mise à jour
  const newHash = await bcrypt.hash(newPassword, 10);
  db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(newHash, req.user.id);

  return res.json({ message: "Mot de passe modifié avec succès." });
});

module.exports = router;
