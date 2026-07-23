const express = require("express");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const db = require("../config/db");

const router = express.Router();

const COOKIE_OPTS = { httpOnly: true, sameSite: "lax" };

function generateCodeVerifier() {
  return crypto.randomBytes(32).toString("base64url");
}

function generateCodeChallenge(verifier) {
  return crypto.createHash("sha256").update(verifier).digest("base64url");
}

function issueTokens(res, user) {
  const accessToken = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "15m" }
  );
  const refreshToken = crypto.randomBytes(64).toString("hex");
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
    .toISOString()
    .replace("T", " ")
    .slice(0, 19);

  db.prepare(
    "INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)"
  ).run(refreshToken, user.id, expiresAt);

  res.cookie("access_token", accessToken, {
    ...COOKIE_OPTS,
    maxAge: 15 * 60 * 1000,
  });
  res.cookie("refresh_token", refreshToken, {
    ...COOKIE_OPTS,
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

// Cookies de courte durée pour transporter state + code_verifier pendant le flow OAuth.
// On utilise des cookies dédiés plutôt que la session car le cookie de session (bat_identity)
// n'est pas garanti d'être renvoyé par le navigateur lors du callback cross-site via Google.
const OAUTH_COOKIE_OPTS = {
  httpOnly: true,
  sameSite: "lax",
  maxAge: 5 * 60 * 1000, // 5 minutes, juste le temps du flow OAuth
};

router.get("/google", (req, res) => {
  const state = crypto.randomBytes(16).toString("hex");
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);

  res.cookie("oauth_state", state, OAUTH_COOKIE_OPTS);
  res.cookie("oauth_verifier", codeVerifier, OAUTH_COOKIE_OPTS);

  const params = new URLSearchParams({
    client_id: process.env.GOOGLE_CLIENT_ID,
    redirect_uri: process.env.GOOGLE_REDIRECT_URI,
    response_type: "code",
    scope: "openid email profile",
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });

  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params}`);
});

router.get("/google/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    return res.redirect("/auth/login?error=Connexion+Google+annulée");
  }

  const savedState = req.cookies.oauth_state;
  const codeVerifier = req.cookies.oauth_verifier;

  // On supprime les cookies OAuth dès que possible (usage unique)
  res.clearCookie("oauth_state");
  res.clearCookie("oauth_verifier");

  if (!state || !savedState || state !== savedState) {
    return res.redirect(
      "/auth/login?error=Erreur+de+sécurité+(state+invalide)"
    );
  }

  try {
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: process.env.GOOGLE_REDIRECT_URI,
        grant_type: "authorization_code",
        code_verifier: codeVerifier,
      }),
    });

    if (!tokenRes.ok) {
      throw new Error("Échec de l'échange du code Google");
    }

    const { access_token: googleAccessToken } = await tokenRes.json();

    const profileRes = await fetch(
      "https://openidconnect.googleapis.com/v1/userinfo",
      {
        headers: { Authorization: `Bearer ${googleAccessToken}` },
      }
    );

    if (!profileRes.ok) {
      throw new Error("Impossible de récupérer le profil Google");
    }

    const profile = await profileRes.json();
    const providerId = profile.sub;

    let oauthAccount = db
      .prepare(
        "SELECT user_id FROM oauth_accounts WHERE provider = 'google' AND provider_id = ?"
      )
      .get(providerId);

    let user;

    if (oauthAccount) {
      user = db
        .prepare("SELECT * FROM users WHERE id = ?")
        .get(oauthAccount.user_id);
    } else {
      // Compte le nombre d'agents Google existants pour générer le prochain numéro
      const { count } = db
        .prepare("SELECT COUNT(*) as count FROM users WHERE username LIKE 'GoogleSecretAgent-%'")
        .get();
      const finalUsername = `GoogleSecretAgent-${count + 1}`;

      const newResult = db
        .prepare(
          "INSERT INTO users (username, password_hash, role, two_factor_enabled) VALUES (?, NULL, 'USER', 1)"
        )
        .run(finalUsername);

      db.prepare(
        "INSERT INTO oauth_accounts (user_id, provider, provider_id) VALUES (?, 'google', ?)"
      ).run(newResult.lastInsertRowid, providerId);

      user = db
        .prepare("SELECT * FROM users WHERE id = ?")
        .get(newResult.lastInsertRowid);
    }

    db.prepare(
      "INSERT INTO connexions_audit (username, action, ip_address, user_agent) VALUES (?, 'LOGIN', ?, ?)"
    ).run(user.username, req.ip, req.headers["user-agent"]);

    issueTokens(res, user);
    res.redirect("/bat-computer");
  } catch (err) {
    console.error("Erreur OAuth Google :", err.message);
    res.redirect("/auth/login?error=Erreur+lors+de+la+connexion+Google");
  }
});

module.exports = router;
