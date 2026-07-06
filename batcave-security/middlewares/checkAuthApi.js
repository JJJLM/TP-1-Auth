const checkAuthApi = (req, res, next) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: "Authentification requise" });
  }
  req.user = req.session.user;
  next();
};

module.exports = checkAuthApi;
