require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const session = require("express-session");
const SqliteStore = require("better-sqlite3-session-store")(session);
const Database = require("better-sqlite3");
const path = require("path");

const authRouter = require("./routes/auth");
const apiRouter = require("./routes/batcomputer");
const twofaRouter = require("./routes/twofa");
const oauthRouter = require("./routes/oauth");
const viewsRouter = require("./routes/views");

const app = express();
app.use(helmet());
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));

const sessionDb = new Database("database.db");

app.use(session({
  name: "bat_identity",
  secret: process.env.SESSION_SECRET,
  resave: true,          // force la réécriture en store à chaque requête
  saveUninitialized: true, // sauvegarde même les sessions vides (nécessaire pour OAuth)
  store: new SqliteStore({ client: sessionDb }),
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    maxAge: 1800000,
  },
}));

app.use("/auth", authRouter);
app.use("/auth", oauthRouter);
app.use("/api", apiRouter);
app.use("/api/2fa", twofaRouter);
app.use(viewsRouter);

app.use((_req, res) => {
  res.status(404).sendFile(path.join(__dirname, "public/404.html"));
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`);
});
