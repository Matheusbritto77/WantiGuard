const state = {
  refreshMs: 4000
};

async function getJson(url) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`Falha em ${url}: ${response.status}`);
  }
  return response.json();
}

async function postJson(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body.error ?? body.Error ?? `Falha em ${url}: ${response.status}`);
  }

  return body;
}

async function deletePath(path) {
  const response = await fetch(`/api/watch-paths?path=${encodeURIComponent(path)}`, {
    method: "DELETE"
  });

  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body.error ?? body.Error ?? `Falha ao remover path`);
  }
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&#039;");
}

function setMetric(id, value) {
  const node = document.getElementById(id);
  if (!node) return;
  node.textContent = String(value);
  node.classList.remove("pulse");
  void node.offsetWidth;
  node.classList.add("pulse");
}

function formatUptime(value) {
  if (!value) return "-";
  return value.toString();
}

function renderOverview(overview) {
  setMetric("metric-files", overview.filesScanned ?? 0);
  setMetric("metric-alerts", overview.alerts ?? 0);
  setMetric("metric-external", overview.externalConnections ?? 0);
  setMetric("metric-ports", overview.openPorts ?? 0);
  setMetric("metric-processes", overview.activeProcesses ?? 0);
  setMetric("metric-services", overview.services ?? 0);

  document.title = `WantiGuard | Alerts: ${overview.alerts ?? 0} | Uptime ${formatUptime(overview.uptime)}`;
}

function renderProtectionStatus(status) {
  const node = document.getElementById("protection-status");
  if (!node) return;

  const guard = status.runtimeGuardEnabled ? "ON" : "OFF";
  const kill = status.terminateHighRiskProcess ? "ON" : "OFF";
  const quarantine = status.quarantineEnabled ? "ON" : "OFF";
  node.textContent = `Protection mode: RuntimeGuard ${guard} | AutoBlock ${kill} | Quarentena ${quarantine} | Alert >= ${status.alertRiskThreshold} | Block >= ${status.blockRiskThreshold}`;
}

function renderJobs(jobs) {
  const tbody = document.getElementById("jobs-body");
  if (!tbody) return;

  tbody.innerHTML = jobs.slice(0, 20).map((job) => `
    <tr>
      <td class="mono">${escapeHtml(job.id?.slice(0, 8) ?? "-")}</td>
      <td>${escapeHtml(job.type ?? "-")}</td>
      <td><span class="pill pill-${String(job.status ?? "").toLowerCase()}">${escapeHtml(job.status ?? "-")}</span></td>
      <td>${escapeHtml(job.progressPercent ?? 0)}%</td>
      <td>${escapeHtml(job.message ?? "-")}</td>
    </tr>
  `).join("");
}

function renderAlerts(alerts) {
  const tbody = document.getElementById("alerts-body");
  if (!tbody) return;

  tbody.innerHTML = alerts.slice(0, 40).map((alert) => `
    <tr>
      <td class="mono">${escapeHtml(new Date(alert.timestamp).toLocaleTimeString())}</td>
      <td><span class="pill pill-${String(alert.severity ?? "").toLowerCase()}">${escapeHtml(alert.severity ?? "-")}</span></td>
      <td>${escapeHtml(alert.source ?? "-")}</td>
      <td>${escapeHtml(alert.title ?? "")} - ${escapeHtml(alert.details ?? "")}</td>
    </tr>
  `).join("");
}

function renderConnections(connections) {
  const tbody = document.getElementById("connections-body");
  if (!tbody) return;

  tbody.innerHTML = connections.slice(0, 60).map((connection) => `
    <tr class="${connection.isExternal ? "row-external" : ""}">
      <td>${escapeHtml(connection.processName ?? "unknown")} (${escapeHtml(connection.processId ?? "-")})</td>
      <td class="mono">${escapeHtml(connection.localAddress)}:${escapeHtml(connection.localPort)}</td>
      <td class="mono">${escapeHtml(connection.remoteAddress)}:${escapeHtml(connection.remotePort)}</td>
      <td>${escapeHtml(connection.state ?? "-")}</td>
    </tr>
  `).join("");
}

function renderProcesses(processes) {
  const tbody = document.getElementById("processes-body");
  if (!tbody) return;

  tbody.innerHTML = processes
    .filter((p) => p.isSuspicious)
    .slice(0, 40)
    .map((process) => `
      <tr class="row-suspicious">
        <td class="mono">${escapeHtml(process.processId ?? "-")}</td>
        <td>${escapeHtml(process.name ?? "-")}</td>
        <td>${escapeHtml(process.riskScore ?? 0)}</td>
        <td>${escapeHtml(process.workingSetMb ?? 0)}</td>
        <td class="mono">${escapeHtml(process.executablePath ?? "-")}</td>
      </tr>
    `).join("");
}

function renderServices(services) {
  const tbody = document.getElementById("services-body");
  if (!tbody) return;

  tbody.innerHTML = services.slice(0, 80).map((service) => `
    <tr>
      <td>${escapeHtml(service.serviceName ?? "-")}</td>
      <td><span class="pill pill-${String(service.status ?? "").toLowerCase()}">${escapeHtml(service.status ?? "-")}</span></td>
    </tr>
  `).join("");
}

function renderWatchPaths(paths) {
  const list = document.getElementById("watch-path-list");
  if (!list) return;

  list.innerHTML = "";
  for (const path of paths) {
    const item = document.createElement("li");
    item.className = "watch-item";
    item.innerHTML = `
      <span class="mono">${escapeHtml(path)}</span>
      <button type="button" class="danger">Remover</button>
    `;

    item.querySelector("button")?.addEventListener("click", async () => {
      try {
        await deletePath(path);
        await refreshDashboard();
      } catch (error) {
        alert(error.message);
      }
    });

    list.appendChild(item);
  }
}

async function refreshDashboard() {
  const [overview, alerts, connections, processes, services, jobs, watchPaths, protection] = await Promise.all([
    getJson("/api/overview"),
    getJson("/api/alerts?take=120"),
    getJson("/api/network/connections"),
    getJson("/api/system/processes"),
    getJson("/api/system/services"),
    getJson("/api/scans/jobs"),
    getJson("/api/watch-paths"),
    getJson("/api/protection/status")
  ]);

  renderOverview(overview);
  renderAlerts(alerts);
  renderConnections(connections);
  renderProcesses(processes);
  renderServices(services);
  renderJobs(jobs);
  renderWatchPaths(watchPaths);
  renderProtectionStatus(protection);
}

async function startScan(type) {
  let target = null;
  if (type === "FileSystem") {
    const input = prompt("Path opcional para scan (arquivo ou pasta). Deixe vazio para paths padrao:");
    target = input && input.trim().length > 0 ? input.trim() : null;
  }

  await postJson("/api/scans/start", { type, target });
  await refreshDashboard();
}

function bindActions() {
  document.getElementById("scan-files-btn")?.addEventListener("click", async () => {
    try {
      await startScan("FileSystem");
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById("scan-processes-btn")?.addEventListener("click", async () => {
    try {
      await startScan("ProcessMemory");
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById("scan-network-btn")?.addEventListener("click", async () => {
    try {
      await startScan("Network");
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById("watch-path-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = document.getElementById("watch-path-input");
    const path = input?.value?.trim();
    if (!path) return;

    try {
      await postJson("/api/watch-paths", { path });
      input.value = "";
      await refreshDashboard();
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById("precheck-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = document.getElementById("precheck-input");
    const path = input?.value?.trim();
    if (!path) return;

    try {
      const result = await postJson("/api/protection/precheck", { path });
      const node = document.getElementById("precheck-result");
      if (node) {
        const decision = result.allowedToExecute ? "PERMITIDO" : "BLOQUEAR";
        node.textContent = `${decision} | Score ${result.riskScore} | Signed: ${result.isSigned ?? "n/a"} | Motivos: ${(result.reasons ?? []).slice(0, 4).join("; ")}`;
      }
    } catch (error) {
      alert(error.message);
    }
  });
}

bindActions();
refreshDashboard().catch((error) => {
  console.error(error);
});

setInterval(() => {
  refreshDashboard().catch((error) => {
    console.error(error);
  });
}, state.refreshMs);
