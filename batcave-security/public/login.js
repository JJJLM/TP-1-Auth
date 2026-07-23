let pendingUsername = null;

function showError(msg) {
  const el = document.getElementById("login-error");
  el.textContent = msg;
  el.style.display = "";
}

function hideError() {
  document.getElementById("login-error").style.display = "none";
}

async function handleLogin() {
  hideError();

  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;

  const res = await fetch("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });

  const data = await res.json();

  if (res.status === 403 && data.requires2FASetup) {
    window.location.href = `/setup-2fa?username=${encodeURIComponent(
      username
    )}`;
    return;
  }

  if (!res.ok) {
    showError(data.error || "Identifiants invalides.");
    return;
  }

  if (data.requires2FA) {
    pendingUsername = data.username;
    document.getElementById("login-form").style.display = "none";
    document.getElementById("totp-form").style.display = "";
    document.getElementById("totp-code").focus();
    return;
  }

  window.location.href = "/bat-computer";
}

document.getElementById("login-btn").addEventListener("click", handleLogin);

document.getElementById("totp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideError();

  const totpCode = document.getElementById("totp-code").value.trim();

  const res = await fetch("/api/2fa/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: pendingUsername, totpCode }),
  });

  const data = await res.json();

  if (!res.ok) {
    showError(data.error || "Code TOTP invalide.");
    document.getElementById("totp-code").value = "";
    document.getElementById("totp-code").focus();
    return;
  }

  window.location.href = "/bat-computer";
});

const params = new URLSearchParams(window.location.search);
const urlError = params.get("error");
if (urlError) showError(urlError);
