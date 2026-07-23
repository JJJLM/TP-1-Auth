const jwt = require("jsonwebtoken");
const db = require("../config/db");

const isAuthenticated = (req, res, next) => {
  const token = req.cookies?.access_token;

  if (!token) {
    return res.redirect("/auth/login");
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return res.redirect("/auth/login");
  }

  const user = db
    .prepare("SELECT two_factor_enabled FROM users WHERE id = ?")
    .get(req.user.id);
  if (!user || !user.two_factor_enabled) {
    return res.redirect("/setup-2fa");
  }

  next();
};

module.exports = isAuthenticated;
