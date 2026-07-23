fetch("/api/2fa/setup")
  .then((r) => {
    if (r.status === 401) {
      window.location.href = "/auth/login";
      return null;
    }
    return r.json();
  })
  .then((data) => {
    if (!data) return;

    document.getElementById("qr-status").style.display = "none";

    const img = document.getElementById("qr-img");
    img.src = data.qrCode;
    img.style.display = "block";

    document.getElementById("secret-fallback").style.display = "none";

    document.getElementById("confirm-form").style.display = "";
  })
  .catch(() => {
    document.getElementById("qr-status").textContent =
      "Erreur lors du chargement du QR code.";
  });

document.getElementById("confirm-form").onsubmit = async (e) => {
  e.preventDefault();

  const totpCode = document.getElementById("totp-code").value.trim();
  const errorEl = document.getElementById("confirm-error");
  errorEl.style.display = "none";

  const res = await fetch("/api/2fa/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ totpCode }),
  });

  const data = await res.json();

  if (!res.ok) {
    errorEl.textContent = data.error || "Code invalide.";
    errorEl.style.display = "";
    document.getElementById("totp-code").value = "";
    document.getElementById("totp-code").focus();
    return;
  }

  window.location.href = "/bat-computer";
};
