const jwt = require("jsonwebtoken");
const db = require("../config/db");

const checkAuthApi = (req, res, next) => {
  const token = req.cookies?.access_token;

  if (!token) {
    return res.status(401).json({ error: "Authentification requise" });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return res.status(401).json({ error: "Token invalide ou expiré" });
  }

  const user = db
    .prepare("SELECT two_factor_enabled FROM users WHERE id = ?")
    .get(req.user.id);
  if (!user || !user.two_factor_enabled) {
    return res
      .status(403)
      .json({
        error:
          "2FA non activée. Veuillez configurer votre double authentification.",
        requires2FASetup: true,
      });
  }

  next();
};

module.exports = checkAuthApi;
