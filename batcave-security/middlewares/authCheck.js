const isAuthenticated = (req, res, next) => {
  if (!req.session || !req.session.user) {
    return res.status(401).redirect("/auth/login");
  }
  req.user = req.session.user;
  next();
};

module.exports = isAuthenticated;
