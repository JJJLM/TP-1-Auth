async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);

  if (res.status !== 401) {
    return res;
  }

  const refreshRes = await fetch("/auth/refresh", { method: "POST" });

  if (!refreshRes.ok) {
    window.location.href = "/auth/login";
    return new Response(JSON.stringify({ error: "Session expirée" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  return fetch(url, options);
}
