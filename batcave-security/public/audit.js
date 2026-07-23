fetch("/api/audit")
  .then((r) => {
    if (r.status === 403) throw new Error("Accès refusé");
    if (!r.ok) throw new Error("Erreur réseau");
    return r.json();
  })
  .then((logs) => {
    document.getElementById("log-count").textContent =
      `${logs.length} entrée${logs.length !== 1 ? "s" : ""} (200 max)`;

    const tbody = document.getElementById("audit-body");
    if (logs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:#888;text-align:center;">Aucun log enregistré</td></tr>`;
      return;
    }

    tbody.innerHTML = logs
      .map(
        (log) => `
      <tr>
        <td style="color:#555">${log.id}</td>
        <td><strong>${escHtml(log.username)}</strong></td>
        <td><span class="badge badge-${log.action}">${log.action}</span></td>
        <td>${escHtml(log.ip_address || "—")}</td>
        <td><span class="ua" title="${escHtml(log.user_agent || "")}">${escHtml(log.user_agent || "—")}</span></td>
        <td>${formatDate(log.timestamp)}</td>
      </tr>`
      )
      .join("");
  })
  .catch((err) => {
    document.getElementById("log-count").textContent = err.message;
  });

function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDate(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (isNaN(d)) return ts;
  return d.toLocaleString("fr-FR", {
    day: "2-digit", month: "2-digit", year: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}
