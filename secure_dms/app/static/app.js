"use strict";
// SECURITY NOTE: this file never parses HTML strings. All server-provided text (filenames, usernames,
// audit details) is inserted as text nodes, so it cannot execute as markup (XSS defence).
const $ = (s) => document.querySelector(s);
const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (typeof v === "function") e.addEventListener(k, v);
    else e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) e.append(kid);
  return e;
};
const btn = (text, fn, cls = "") => el("button", { type: "button", class: cls, click: fn }, text);
const fmtSize = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");
const fmtTime = (t) => (t || "").replace("T", " ").replace("+00:00", "");

let csrf = "", me = null;

function toast(text, bad = false) {
  const m = $("#msg");
  m.textContent = text;
  m.className = bad ? "bad" : "ok";
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { m.textContent = ""; m.className = ""; }, 7000);
}

async function api(method, url, body, isForm = false) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET") opt.headers["X-CSRF-Token"] = csrf;
  if (body) {
    if (isForm) opt.body = body;
    else { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  }
  const r = await fetch(url, opt);
  if (r.status === 401 && me) { me = null; await refreshCsrf(); show("auth"); toast("Session expired. Please log in again.", true); }
  return r;
}
const errText = async (r) => { try { return (await r.json()).error || r.statusText; } catch { return r.statusText; } };
async function refreshCsrf() { csrf = (await (await fetch("/api/auth/csrf", { credentials: "same-origin" })).json()).csrf; }

function show(view) {
  for (const id of ["auth", "docs", "admin", "account"]) $("#" + id).hidden = id !== view;
  $("#nav").hidden = view === "auth";
  $("#tab-admin").hidden = !(me && me.role === "admin");
  if (view === "docs") loadDocs();
  if (view === "admin") loadAdmin();
}
function enterApp() { $("#who").textContent = `${me.username} (${me.role})`; show("docs"); }

// ---------- auth ----------
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await api("POST", "/api/auth/login", { username: f.get("username"), password: f.get("password") });
  if (!r.ok) return toast(await errText(r), true);
  me = await r.json(); csrf = me.csrf; e.target.reset(); enterApp();
});
$("#register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await api("POST", "/api/auth/register", { username: f.get("username"), password: f.get("password") });
  if (!r.ok) return toast(await errText(r), true);
  e.target.reset(); toast("Account created. You can log in now.");
});
$("#btn-logout").addEventListener("click", async () => {
  await api("POST", "/api/auth/logout"); me = null; await refreshCsrf(); show("auth");
});
$("#tab-docs").addEventListener("click", () => show("docs"));
$("#tab-admin").addEventListener("click", () => show("admin"));
$("#tab-account").addEventListener("click", () => show("account"));
$("#pw-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await api("POST", "/api/auth/change-password", { old_password: f.get("old"), new_password: f.get("new") });
  if (!r.ok) return toast(await errText(r), true);
  e.target.reset(); me = null; await refreshCsrf(); show("auth"); toast("Password changed. Please log in again.");
});

// ---------- documents ----------
async function loadDocs() {
  const r = await api("GET", "/api/documents");
  if (!r.ok) return;
  const docs = await r.json(), tb = $("#doc-rows");
  tb.replaceChildren();
  if (!docs.length) return tb.append(el("tr", {}, el("td", { colspan: "6", class: "empty" }, "No documents yet.")));
  for (const d of docs) {
    const actions = el("td", {}, btn("Download", () => download(d)), btn("Verify", () => verify(d), "secondary"));
    if (d.permission !== "viewer") actions.append(btn("Replace", () => replace(d), "secondary"));
    if (d.permission === "owner") actions.append(btn("Share", () => shareDialog(d), "secondary"), btn("Delete", () => del(d), "danger"));
    tb.append(el("tr", {}, el("td", {}, d.name), el("td", {}, d.owner), el("td", {}, fmtSize(d.size)),
      el("td", {}, el("span", { class: "pill " + d.permission }, d.permission)), el("td", {}, fmtTime(d.created_at)), actions));
  }
}
$("#upload-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("POST", "/api/documents", new FormData(e.target), true);
  if (!r.ok) return toast(await errText(r), true);
  e.target.reset(); toast("Uploaded and encrypted."); loadDocs();
});
async function download(d) {
  const r = await api("GET", "/api/documents/" + d.id);
  if (!r.ok) return toast(await errText(r), true);
  const url = URL.createObjectURL(await r.blob());
  const a = el("a", { href: url, download: d.name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast("Downloaded " + d.name + ". Note: the saved copy is no longer protected by the vault.");
}
async function verify(d) {
  const r = await api("GET", `/api/documents/${d.id}/verify`);
  r.ok ? toast(`Integrity check passed for ${d.name}.`) : toast(await errText(r), true);
}
function replace(d) {
  const input = el("input", { type: "file" });
  input.addEventListener("change", async () => {
    if (!input.files.length) return;
    const fd = new FormData(); fd.append("file", input.files[0]);
    const r = await api("PUT", "/api/documents/" + d.id, fd, true);
    r.ok ? (toast("Content replaced."), loadDocs()) : toast(await errText(r), true);
  });
  input.click();
}
async function del(d) {
  if (!confirm(`Permanently delete "${d.name}" for everyone?`)) return;
  const r = await api("DELETE", "/api/documents/" + d.id);
  r.ok ? (toast("Deleted."), loadDocs()) : toast(await errText(r), true);
}
async function shareDialog(d) {
  const dlg = $("#dlg"), list = el("ul", { class: "shares" });
  dlg.replaceChildren();
  const form = el("form", {
    submit: async (e) => {
      e.preventDefault();
      const f = new FormData(form), mins = f.get("mins");
      const body = { username: String(f.get("username")).trim(), permission: f.get("permission") };
      if (mins) body.expires_in_seconds = Math.round(Number(mins) * 60);
      const r = await api("POST", `/api/documents/${d.id}/share`, body);
      if (!r.ok) return toast(await errText(r), true);
      toast("Shared with " + body.username); form.reset(); refresh();
    },
  },
    el("label", {}, "Username", el("input", { name: "username", required: "", maxlength: "32" })),
    el("label", {}, "Permission", el("select", { name: "permission" },
      el("option", { value: "viewer" }, "Viewer (read only)"), el("option", { value: "editor" }, "Editor (read + replace)"))),
    el("label", {}, "Expires after (minutes, optional)", el("input", { name: "mins", type: "number", min: "1", max: "43200" })),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Share"), btn("Close", () => dlg.close(), "secondary")));
  async function refresh() {
    const r = await api("GET", `/api/documents/${d.id}/shares`);
    list.replaceChildren();
    if (!r.ok) return;
    const rows = await r.json();
    if (!rows.length) list.append(el("li", { class: "empty" }, "Not shared with anyone."));
    for (const s of rows) {
      const exp = s.expires_at ? ` (expires ${new Date(s.expires_at * 1000).toLocaleString()})` : "";
      list.append(el("li", {}, el("span", {}, `${s.username} — ${s.permission}${exp}`),
        btn("Revoke", async () => {
          if (!confirm(`Revoke ${s.username}? The document key will be rotated.`)) return;
          const rr = await api("DELETE", `/api/documents/${d.id}/share/${encodeURIComponent(s.username)}`);
          if (!rr.ok) return toast(await errText(rr), true);
          toast("Access revoked and document key rotated."); refresh();
        }, "danger")));
    }
  }
  dlg.append(el("h2", {}, `Share “${d.name}”`), form, el("h3", {}, "Current access"), list);
  dlg.showModal(); refresh();
}

// ---------- admin ----------
async function loadAdmin() {
  const [ur, dr] = await Promise.all([api("GET", "/api/admin/users"), api("GET", "/api/admin/documents")]);
  if (ur.ok) {
    const tb = $("#user-rows"); tb.replaceChildren();
    for (const u of await ur.json()) {
      tb.append(el("tr", {}, el("td", {}, u.id), el("td", {}, u.username), el("td", {}, u.role), el("td", {}, fmtTime(u.created_at)),
        el("td", {}, u.locked ? "LOCKED" : "active"),
        el("td", {}, u.locked ? btn("Unlock", async () => {
          const r = await api("POST", `/api/admin/users/${u.id}/unlock`);
          r.ok ? (toast("Unlocked."), loadAdmin()) : toast(await errText(r), true);
        }) : "")));
    }
  }
  if (dr.ok) {
    const tb = $("#admindoc-rows"); tb.replaceChildren();
    for (const d of await dr.json()) {
      tb.append(el("tr", {}, el("td", {}, d.id.slice(0, 8) + "…"), el("td", {}, d.owner), el("td", {}, fmtSize(d.size_bytes)),
        el("td", {}, d.grants), el("td", {}, fmtTime(d.created_at)),
        el("td", {}, btn("Take down", async () => {
          if (!confirm("Delete this document for all users? (Admins cannot read it; this only removes it.)")) return;
          const r = await api("DELETE", "/api/admin/documents/" + d.id);
          r.ok ? (toast("Document removed."), loadAdmin()) : toast(await errText(r), true);
        }, "danger"))));
    }
  }
  loadSuspicious();
  loadAudit();
}
async function loadSuspicious() {
  const r = await api("GET", "/api/admin/suspicious");
  if (!r.ok) return;
  const j = await r.json(), tb = $("#suspicious-rows");
  tb.replaceChildren();
  if (!j.findings.length) return tb.append(el("tr", {}, el("td", { colspan: "7", class: "empty" }, "Nothing suspicious in this period.")));
  for (const f of j.findings) {
    tb.append(el("tr", {}, el("td", {}, el("span", { class: "pill " + f.severity }, f.severity)), el("td", {}, f.rule), el("td", {}, f.subject),
      el("td", {}, f.count), el("td", {}, fmtTime(f.first_seen)), el("td", {}, fmtTime(f.last_seen)), el("td", {}, f.hint)));
  }
}
async function loadAudit() {
  const f = new FormData($("#audit-form")), p = new URLSearchParams();
  for (const k of ["action", "outcome"]) if (f.get(k)) p.set(k, f.get(k));
  const r = await api("GET", "/api/admin/audit?" + p);
  if (!r.ok) return;
  const j = await r.json(), chain = $("#chain");
  chain.textContent = j.chain_ok ? "chain verified ✓" : `TAMPERING DETECTED at #${j.first_bad_id}`;
  chain.className = "pill " + (j.chain_ok ? "ok" : "bad");
  const tb = $("#audit-rows"); tb.replaceChildren();
  for (const a of j.entries) {
    tb.append(el("tr", {}, el("td", {}, a.id), el("td", {}, fmtTime(a.ts)), el("td", {}, a.actor_id ?? "—"), el("td", {}, a.action),
      el("td", {}, a.target ?? ""), el("td", {}, a.outcome), el("td", {}, a.ip ?? ""), el("td", {}, a.detail ?? "")));
  }
}
$("#btn-suspicious").addEventListener("click", loadSuspicious);
$("#audit-form").addEventListener("submit", (e) => { e.preventDefault(); loadAudit(); });

// ---------- start ----------
(async () => {
  await refreshCsrf();
  const r = await fetch("/api/auth/me", { credentials: "same-origin" });
  if (r.ok) { me = await r.json(); enterApp(); } else show("auth");
})();
