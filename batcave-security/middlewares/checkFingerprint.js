const db = require("../config/db");

const checkFingerprint = (req, res, next) => {
  if (!req.session || !req.session.user) return next();

  const sessionIp = req.session.user.ip;
  const sessionAgent = req.session.user.userAgent;
  const currentIp = req.ip;
  const currentAgent = req.headers["user-agent"];

  if (sessionIp !== currentIp || sessionAgent !== currentAgent) {
    console.warn(`FRAUDE détectée — user: ${req.session.user.username}, IP session: ${sessionIp} → actuelle: ${currentIp}`);

    db.prepare(
      "INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'FRAUD', ?, ?)"
    ).run(req.session.user.username, currentIp, currentAgent);

    req.session.destroy(() => {
      res.clearCookie("bat_identity");
      res.status(401).redirect("/auth/login?error=Session+suspecte+détectée.+Reconnectez-vous.");
    });
    return;
  }

  next();
};

module.exports = checkFingerprint;
