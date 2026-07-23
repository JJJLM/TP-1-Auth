const jwt = require("jsonwebtoken");

const isAuthenticated = (req, res, next) => {
  const token = req.cookies?.access_token;

  if (!token) {
    return res.status(401).redirect("/auth/login");
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).redirect("/auth/login");
  }
};

module.exports = isAuthenticated;
