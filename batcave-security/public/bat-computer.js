async function loadMe() {
  const res = await apiFetch("/api/me");
  if (!res.ok) { window.location.href = "/auth/login"; return; }
  const { username, role } = await res.json();
  document.getElementById("welcome").textContent = `Bienvenue, Justicier ${username}`;
  if (role === "ADMIN") {
    document.getElementById("secret-form-title").style.display = "";
    document.getElementById("secret-form").style.display = "";
    document.getElementById("report-form").style.display = "";
    document.getElementById("nav-audit").style.display = "";
  }
}

async function loadGadgets() {
  try {
    const response = await apiFetch("/api/secrets");
    if (!response.ok) throw new Error();
    const gadgets = await response.json();
    const list = document.getElementById("gadgets-list");
    list.innerHTML = "";
    gadgets.forEach((gadget) => {
      const li = document.createElement("li");
      li.className = "gadget-card";
      li.innerHTML = `<strong>${gadget.name}</strong><span>${gadget.desc}</span>`;
      list.appendChild(li);
    });
  } catch {
    document.getElementById("gadgets-list").innerHTML =
      "<li style='color: #f44336;'>Erreur : Accès non autorisé</li>";
  }
}

async function loadReports() {
  const res = await apiFetch("/api/reports");
  if (!res.ok) return;
  const reports = await res.json();
  const list = document.getElementById("reports-list");
  if (reports.length === 0) {
    list.innerHTML = "<li>Aucun rapport pour l'instant.</li>";
  } else {
    list.innerHTML = reports.map((r) => `
      <li class="report-card">
        <span class="report-date">${new Date(r.created_at).toLocaleString("fr-FR")}</span>
        <span class="report-content">${r.content}</span>
      </li>
    `).join("");
  }
}

document.getElementById("report-form").onsubmit = async (e) => {
  e.preventDefault();
  const content = document.getElementById("report-content").value;
  const res = await apiFetch("/api/reports", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content }),
  });
  const msg = document.getElementById("report-message");
  const data = await res.json();
  msg.className = res.ok ? "success" : "error";
  msg.textContent = res.ok ? "Rapport enregistré." : data.error;
  if (res.ok) {
    document.getElementById("report-content").value = "";
    loadReports();
  }
};

document.getElementById("secret-form").onsubmit = async (e) => {
  e.preventDefault();
  const name = document.getElementById("secret-name").value;
  const desc = document.getElementById("secret-desc").value;
  const res = await apiFetch("/api/secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, desc }),
  });
  const msg = document.getElementById("secret-message");
  const data = await res.json();
  msg.className = res.ok ? "success" : "error";
  msg.textContent = res.ok ? "Secret ajouté." : data.error;
  if (res.ok) {
    e.target.reset();
    loadGadgets();
  }
};

loadMe();
loadGadgets();
loadReports();
