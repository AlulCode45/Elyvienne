(() => {
  const TOKEN_KEY = "elyvienne_admin_token";
  let currentTab = "overview";
  let allClients = [];
  let activeKeysClientId = null;
  let activeCredsClientId = null;
  let authOffset = 0;
  let auditOffset = 0;
  const PAGE_SIZE = 50;
  let autoRefreshTimer = null;

  const authGate = document.getElementById("auth-gate");
  const appShell = document.getElementById("app-shell");
  const loginForm = document.getElementById("login-form");
  const tokenInput = document.getElementById("admin-token-input");
  const loginError = document.getElementById("login-error");
  const toastEl = document.getElementById("toast");

  function getToken() {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  }

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.hidden = false;
    setTimeout(() => {
      toastEl.hidden = true;
    }, 3500);
  }

  function esc(str) {
    const div = document.createElement("div");
    div.textContent = str ?? "";
    return div.innerHTML;
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign(
      { Authorization: `Bearer ${getToken()}` },
      options.headers || {}
    );
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (resp.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      appShell.hidden = true;
      authGate.hidden = false;
      throw new Error("Unauthorized: invalid or expired admin token");
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg = data?.error?.message || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return data;
  }

  async function loadOverview() {
    const d = await apiFetch("/api/v1/admin/overview");
    document.getElementById("overview-timestamp").textContent = `Server time: ${d.server_time}`;
    document.getElementById("kpi-total-clients").textContent = d.total_clients;
    document.getElementById("kpi-active-clients").textContent = d.active_clients;
    document.getElementById("kpi-suspended-clients").textContent = d.suspended_clients;
    document.getElementById("kpi-revoked-clients").textContent = d.revoked_clients;
    document.getElementById("kpi-total-auth").textContent = d.total_authorizations;
    document.getElementById("kpi-allow-auth").textContent = d.successful_decryptions;
    document.getElementById("kpi-deny-auth").textContent = d.failed_authorizations;
    document.getElementById("kpi-rotations").textContent = d.key_rotations_count;

    const totalC = Math.max(d.total_clients, 1);
    document.getElementById("bar-client-summary").textContent =
      `Active ${d.active_clients} / Suspended ${d.suspended_clients} / Revoked ${d.revoked_clients} / Expired ${d.expired_clients}`;
    document.getElementById("client-status-bar").innerHTML = `
      <div class="bar-seg-active" style="width:${(d.active_clients / totalC) * 100}%"></div>
      <div class="bar-seg-suspended" style="width:${(d.suspended_clients / totalC) * 100}%"></div>
      <div class="bar-seg-revoked" style="width:${(d.revoked_clients / totalC) * 100}%"></div>
      <div class="bar-seg-expired" style="width:${(d.expired_clients / totalC) * 100}%"></div>
    `;

    const totalA = Math.max(d.total_authorizations, 1);
    document.getElementById("bar-auth-summary").textContent =
      `ALLOW ${d.successful_decryptions} / DENY ${d.failed_authorizations}`;
    document.getElementById("auth-decision-bar").innerHTML = `
      <div class="bar-seg-active" style="width:${(d.successful_decryptions / totalA) * 100}%"></div>
      <div class="bar-seg-revoked" style="width:${(d.failed_authorizations / totalA) * 100}%"></div>
    `;

    try {
      const resp = await fetch("/api/v1/admin/metrics", {
        headers: { Authorization: `Bearer ${getToken()}` },
      });
      if (resp.ok) {
        const text = await resp.text();
        const metrics = {};
        text.split("\n").forEach((line) => {
          if (line && !line.startsWith("#")) {
            const [k, v] = line.split(" ");
            if (k && v !== undefined) metrics[k] = v;
          }
        });
        document.getElementById("overview-metrics-strip").innerHTML = `
          <span>Core Allow: <strong class="mono">${esc(metrics.elyvienne_core_auth_allow_total || "0")}</strong></span>
          <span>Core Deny: <strong class="mono">${esc(metrics.elyvienne_core_auth_deny_total || "0")}</strong></span>
          <span>Replay Blocked: <strong class="mono">${esc(metrics.elyvienne_core_replay_rejected_total || "0")}</strong></span>
          <span>Rotations: <strong class="mono">${esc(metrics.elyvienne_core_key_rotations_total || "0")}</strong></span>
          <span>Revocations: <strong class="mono">${esc(metrics.elyvienne_core_client_revocations_total || "0")}</strong></span>
        `;
      }
    } catch (_) {}
  }

  function renderClients(list) {
    const query = (document.getElementById("client-search").value || "").toLowerCase();
    const filtered = list.filter(
      (c) =>
        c.client_id.toLowerCase().includes(query) ||
        c.name.toLowerCase().includes(query)
    );
    const tbody = document.getElementById("clients-tbody");
    tbody.innerHTML = filtered
      .map((c) => {
        const fpShort = `${c.mtls_cert_sha256.slice(0, 12)}…${c.mtls_cert_sha256.slice(-8)}`;
        const isRevoked = c.status === "REVOKED";
        const toggleBtn =
          c.status === "ACTIVE"
            ? `<button class="btn btn-warn btn-sm" data-action="suspend" data-id="${esc(c.client_id)}">Suspend</button>`
            : c.status === "SUSPENDED" || c.status === "EXPIRED"
            ? `<button class="btn btn-primary btn-sm" data-action="activate" data-id="${esc(c.client_id)}">Activate</button>`
            : "";

        return `
          <tr>
            <td class="mono">${esc(c.client_id)}</td>
            <td>${esc(c.name)}</td>
            <td><span class="badge badge-${esc(c.status)}">${esc(c.status)}</span></td>
            <td class="mono">v${c.active_key_version}</td>
            <td class="mono" title="${esc(c.mtls_cert_sha256)}">${esc(fpShort)}</td>
            <td class="mono">${esc(c.updated_at)}</td>
            <td>
              <div class="actions-row">
                <button class="btn btn-ghost btn-sm" data-action="keys" data-id="${esc(c.client_id)}">Keys</button>
                ${
                  isRevoked
                    ? ""
                    : `<button class="btn btn-ghost btn-sm" data-action="creds" data-id="${esc(c.client_id)}">Credentials</button>`
                }
                ${toggleBtn}
                ${
                  isRevoked
                    ? ""
                    : `<button class="btn btn-danger btn-sm" data-action="revoke" data-id="${esc(c.client_id)}">Revoke</button>`
                }
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  async function loadClients() {
    allClients = await apiFetch("/api/v1/clients");
    renderClients(allClients);
  }

  async function openKeysModal(clientId) {
    activeKeysClientId = clientId;
    document.getElementById("keys-modal-client").textContent = clientId;
    const keys = await apiFetch(`/api/v1/clients/${encodeURIComponent(clientId)}/keys`);
    document.getElementById("keys-tbody").innerHTML = keys
      .map(
        (k) => `
        <tr>
          <td class="mono">v${k.key_version}</td>
          <td><span class="badge badge-${esc(k.status)}">${esc(k.status)}</span></td>
          <td class="mono">${esc(k.created_at)}</td>
          <td class="mono">${esc(k.rotated_at || "—")}</td>
          <td class="mono">${esc(k.revoked_at || "—")}</td>
        </tr>
      `
      )
      .join("");
    document.getElementById("keys-modal").hidden = false;
  }

  async function loadAuthorizations() {
    const cid = document.getElementById("auth-filter-client").value.trim();
    const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(authOffset) });
    if (cid) qs.set("client_id", cid);
    const items = await apiFetch(`/api/v1/authorizations?${qs}`);
    document.getElementById("auth-page-label").textContent = `Page ${Math.floor(authOffset / PAGE_SIZE) + 1}`;
    document.getElementById("auth-prev-btn").disabled = authOffset === 0;
    document.getElementById("auth-next-btn").disabled = items.length < PAGE_SIZE;
    document.getElementById("auth-tbody").innerHTML = items
      .map(
        (a) => `
        <tr>
          <td><span class="badge badge-${esc(a.decision)}">${esc(a.decision)}</span></td>
          <td class="mono">${esc(a.client_id)}</td>
          <td class="mono">${esc(a.resource_id)}</td>
          <td class="mono">v${a.key_version}</td>
          <td class="mono">${esc(a.deny_reason || "—")}</td>
          <td class="mono">${esc(a.issued_at)}</td>
          <td class="mono">${esc(a.expires_at)}</td>
        </tr>
      `
      )
      .join("");
  }

  async function loadAuditLogs() {
    const cid = document.getElementById("audit-filter-client").value.trim();
    const evt = document.getElementById("audit-filter-event").value.trim();
    const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(auditOffset) });
    if (cid) qs.set("client_id", cid);
    if (evt) qs.set("event_type", evt);
    const items = await apiFetch(`/api/v1/audit-logs?${qs}`);
    document.getElementById("audit-page-label").textContent = `Page ${Math.floor(auditOffset / PAGE_SIZE) + 1}`;
    document.getElementById("audit-prev-btn").disabled = auditOffset === 0;
    document.getElementById("audit-next-btn").disabled = items.length < PAGE_SIZE;
    document.getElementById("audit-tbody").innerHTML = items
      .map(
        (l) => `
        <tr>
          <td class="mono">${l.id}</td>
          <td class="mono">${esc(l.event_type)}</td>
          <td><span class="badge badge-${esc(l.outcome)}">${esc(l.outcome)}</span></td>
          <td class="mono">${esc(l.client_id || "—")}</td>
          <td class="mono">${esc(l.resource_id || "—")}</td>
          <td class="mono">${esc(l.actor)}</td>
          <td class="mono">${esc(l.detail_json)}</td>
          <td class="mono">${esc(l.created_at)}</td>
        </tr>
      `
      )
      .join("");
  }

  async function loadAdmins() {
    const users = await apiFetch("/api/v1/admin/users");
    document.getElementById("admins-tbody").innerHTML = users
      .map((u) => {
        const statusBadge = u.active
          ? '<span class="badge badge-ACTIVE">ACTIVE</span>'
          : '<span class="badge badge-REVOKED">INACTIVE</span>';
        const actionBtn = u.active
          ? `<button class="btn btn-danger btn-sm" data-admin-action="deactivate" data-uid="${esc(u.user_id)}">Deactivate</button>`
          : "";
        return `
          <tr>
            <td class="mono">${esc(u.user_id)}</td>
            <td>${esc(u.email)}</td>
            <td><span class="badge badge-neutral">${esc(u.role)}</span></td>
            <td class="mono">${esc(u.oidc_subject || "—")}</td>
            <td>${statusBadge}</td>
            <td class="mono">${esc(u.created_at)}</td>
            <td>${actionBtn}</td>
          </tr>
        `;
      })
      .join("");
  }

  async function refreshCurrentTab() {
    try {
      if (currentTab === "overview") await loadOverview();
      else if (currentTab === "clients") await loadClients();
      else if (currentTab === "authorizations") await loadAuthorizations();
      else if (currentTab === "audit") await loadAuditLogs();
      else if (currentTab === "admins") await loadAdmins();
    } catch (err) {
      showToast(err.message);
    }
  }

  function switchTab(tab) {
    currentTab = tab;
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      const active = p.id === `tab-${tab}`;
      p.hidden = !active;
      p.classList.toggle("active", active);
    });
    refreshCurrentTab();
  }

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.hidden = true;
    sessionStorage.setItem(TOKEN_KEY, tokenInput.value.trim());
    try {
      await loadOverview();
      tokenInput.value = "";
      authGate.hidden = true;
      appShell.hidden = false;
      switchTab("overview");
    } catch (err) {
      loginError.textContent = err.message;
      loginError.hidden = false;
    }
  });

  document.getElementById("logout-btn").addEventListener("click", () => {
    if (autoRefreshTimer) {
      clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
    }
    sessionStorage.removeItem(TOKEN_KEY);
    appShell.hidden = true;
    authGate.hidden = false;
  });

  document.getElementById("autorefresh-btn").addEventListener("click", (e) => {
    if (autoRefreshTimer) {
      clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
      e.target.textContent = "Auto-Refresh: Off";
    } else {
      autoRefreshTimer = setInterval(refreshCurrentTab, 10000);
      e.target.textContent = "Auto-Refresh: 10s";
    }
  });

  document.getElementById("refresh-btn").addEventListener("click", refreshCurrentTab);
  document.querySelectorAll(".tab").forEach((btn) =>
    btn.addEventListener("click", () => switchTab(btn.dataset.tab))
  );

  document.getElementById("client-search").addEventListener("input", () => renderClients(allClients));
  document.getElementById("auth-filter-btn").addEventListener("click", () => {
    authOffset = 0;
    loadAuthorizations();
  });
  document.getElementById("auth-prev-btn").addEventListener("click", () => {
    authOffset = Math.max(0, authOffset - PAGE_SIZE);
    loadAuthorizations();
  });
  document.getElementById("auth-next-btn").addEventListener("click", () => {
    authOffset += PAGE_SIZE;
    loadAuthorizations();
  });
  document.getElementById("audit-filter-btn").addEventListener("click", () => {
    auditOffset = 0;
    loadAuditLogs();
  });
  document.getElementById("audit-prev-btn").addEventListener("click", () => {
    auditOffset = Math.max(0, auditOffset - PAGE_SIZE);
    loadAuditLogs();
  });
  document.getElementById("audit-next-btn").addEventListener("click", () => {
    auditOffset += PAGE_SIZE;
    loadAuditLogs();
  });

  document.getElementById("open-register-btn").addEventListener("click", () => {
    document.getElementById("register-modal").hidden = false;
  });

  document.getElementById("open-create-admin-btn").addEventListener("click", () => {
    document.getElementById("create-admin-modal").hidden = false;
  });

  document.getElementById("create-admin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      email: fd.get("email").trim(),
      role: fd.get("role"),
      oidc_subject: fd.get("oidc_subject").trim() || null,
    };
    try {
      const res = await apiFetch("/api/v1/admin/users", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      e.target.reset();
      document.getElementById("create-admin-modal").hidden = true;
      document.getElementById("generated-admin-token").textContent = res.api_token;
      document.getElementById("admin-token-banner").hidden = false;
      showToast(`Created admin ${res.user.email}`);
      await loadAdmins();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("admins-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-admin-action]");
    if (!btn) return;
    const uid = btn.dataset.uid;
    if (!confirm(`Deactivate admin user "${uid}"?`)) return;
    try {
      await apiFetch(`/api/v1/admin/users/${encodeURIComponent(uid)}/deactivate`, {
        method: "POST",
      });
      showToast(`Deactivated ${uid}`);
      await loadAdmins();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.querySelectorAll(".close-modal").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById(btn.dataset.close).hidden = true;
    });
  });

  document.getElementById("register-client-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      client_id: fd.get("client_id").trim(),
      name: fd.get("name").trim(),
      mtls_cert_sha256: fd.get("mtls_cert_sha256").trim(),
      ed25519_public_key: fd.get("ed25519_public_key").trim(),
      expires_at: fd.get("expires_at").trim() || null,
    };
    try {
      await apiFetch("/api/v1/clients", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      e.target.reset();
      document.getElementById("register-modal").hidden = true;
      showToast(`Registered client ${payload.client_id}`);
      await loadClients();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("clients-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;

    try {
      if (action === "keys") {
        await openKeysModal(id);
      } else if (action === "creds") {
        activeCredsClientId = id;
        document.getElementById("creds-modal-client").textContent = id;
        document.getElementById("creds-form").reset();
        document.getElementById("creds-modal").hidden = false;
      } else if (action === "suspend") {
        await apiFetch(`/api/v1/clients/${encodeURIComponent(id)}/status`, {
          method: "PATCH",
          body: JSON.stringify({ status: "SUSPENDED" }),
        });
        showToast(`Suspended ${id}`);
        await loadClients();
      } else if (action === "activate") {
        await apiFetch(`/api/v1/clients/${encodeURIComponent(id)}/status`, {
          method: "PATCH",
          body: JSON.stringify({ status: "ACTIVE" }),
        });
        showToast(`Activated ${id}`);
        await loadClients();
      } else if (action === "revoke") {
        if (!confirm(`Permanently revoke client "${id}" and all its keys? This cannot be undone.`)) {
          return;
        }
        await apiFetch(`/api/v1/clients/${encodeURIComponent(id)}/revoke`, {
          method: "POST",
          body: JSON.stringify({ reason: "revoked_via_dashboard" }),
        });
        showToast(`Revoked ${id}`);
        await loadClients();
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  async function rotateActiveClient(emergency) {
    if (!activeKeysClientId) return;
    if (
      emergency &&
      !confirm(`Emergency rotate "${activeKeysClientId}"? Existing active key will be REVOKED immediately.`)
    ) {
      return;
    }
    try {
      const res = await apiFetch(
        `/api/v1/clients/${encodeURIComponent(activeKeysClientId)}/keys/rotate`,
        {
          method: "POST",
          body: JSON.stringify({ emergency }),
        }
      );
      showToast(`Rotated ${activeKeysClientId}: v${res.previous_key_version} -> v${res.new_key_version}`);
      await openKeysModal(activeKeysClientId);
      await loadClients();
    } catch (err) {
      showToast(err.message);
    }
  }

  document.getElementById("creds-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!activeCredsClientId) return;
    const fd = new FormData(e.target);
    const fp = fd.get("mtls_cert_sha256").trim();
    const pk = fd.get("ed25519_public_key").trim();
    const exp = fd.get("expires_at").trim();
    const clearExp = Boolean(fd.get("clear_expires_at"));
    try {
      await apiFetch(`/api/v1/clients/${encodeURIComponent(activeCredsClientId)}/credentials`, {
        method: "PATCH",
        body: JSON.stringify({
          mtls_cert_sha256: fp || null,
          ed25519_public_key: pk || null,
          expires_at: exp || null,
          clear_expires_at: clearExp,
        }),
      });
      document.getElementById("creds-modal").hidden = true;
      showToast(`Updated credentials for ${activeCredsClientId}`);
      await loadClients();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("rotate-normal-btn").addEventListener("click", () => rotateActiveClient(false));
  document.getElementById("rotate-emergency-btn").addEventListener("click", () => rotateActiveClient(true));

  // Auto-restore session if token already exists in sessionStorage
  if (getToken()) {
    loadOverview()
      .then(() => {
        authGate.hidden = true;
        appShell.hidden = false;
        switchTab("overview");
      })
      .catch(() => {
        authGate.hidden = false;
        appShell.hidden = true;
      });
  }
})();
