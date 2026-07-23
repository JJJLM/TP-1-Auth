const jwt = require("jsonwebtoken");

const checkAuthApiNoTwoFA = (req, res, next) => {
  const token = req.cookies?.access_token;

  if (!token) {
    return res.status(401).json({ error: "Authentification requise" });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Token invalide ou expiré" });
  }
};

module.exports = checkAuthApiNoTwoFA;
