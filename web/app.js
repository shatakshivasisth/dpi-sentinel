(() => {
  "use strict";

  const state = {
    ssePaused: false,
    eventSource: null,
    alertTypeFilter: "all",
    flowSearch: "",
    flowStateFilter: "all",
    ppsHistory: [],
    alertHistory: [],
    maxPoints: 45,
    lastAlertCount: 0,
    expandedAlertIds: new Set(),
  };

  const el = (id) => document.getElementById(id);

  function fmtUptime(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    const h = String(Math.floor(s / 3600)).padStart(2, "0");
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const sec = String(s % 60).padStart(2, "0");
    return `UP ${h}:${m}:${sec}`;
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shortHash(h, len = 12) {
    if (!h) return "—";
    return h.length > len ? `${h.slice(0, len)}…` : h;
  }

  function drawChart() {
    const canvas = el("telemetry-chart");
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return;

    canvas.width = Math.floor(rect.width * dpr);
    canvas.height = Math.floor(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const pad = { top: 14, right: 16, bottom: 22, left: 42 };
    const cw = w - pad.left - pad.right;
    const ch = h - pad.top - pad.bottom;

    ctx.clearRect(0, 0, w, h);

    // Grid lines
    const maxPps = Math.max(20, ...state.ppsHistory, 10);
    ctx.strokeStyle = "rgba(35, 48, 70, 0.7)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#8b9bb4";
    ctx.font = "10px monospace";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (ch * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(w - pad.right, y);
      ctx.stroke();
      const val = Math.round(maxPps * (1 - i / 4));
      ctx.fillText(String(val), 4, y + 3);
    }

    const n = state.ppsHistory.length;
    if (n < 2) {
      ctx.fillStyle = "#8b9bb4";
      ctx.font = "12px sans-serif";
      ctx.fillText("Collecting live samples…", pad.left + 14, pad.top + ch / 2);
      return;
    }

    const stepX = cw / (state.maxPoints - 1);
    const offset = state.maxPoints - n;

    // PPS area + line
    ctx.beginPath();
    state.ppsHistory.forEach((v, idx) => {
      const x = pad.left + (offset + idx) * stepX;
      const y = pad.top + ch - (v / maxPps) * ch;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.lineTo(pad.left + (offset + n - 1) * stepX, pad.top + ch);
    ctx.lineTo(pad.left + offset * stepX, pad.top + ch);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + ch);
    grad.addColorStop(0, "rgba(56, 189, 248, 0.28)");
    grad.addColorStop(1, "rgba(56, 189, 248, 0.0)");
    ctx.fillStyle = grad;
    ctx.fill();

    // Alert markers (red bars along bottom axis)
    state.alertHistory.forEach((delta, idx) => {
      if (delta <= 0) return;
      const x = pad.left + (offset + idx) * stepX;
      const barH = Math.min(ch, 16 + delta * 14);
      ctx.fillStyle = "rgba(248, 113, 113, 0.85)";
      ctx.fillRect(x - 2, pad.top + ch - barH, 4, barH);
    });
  }

  function applyTelemetry(data) {
    el("mode-badge").textContent = `MODE: ${String(data.mode || "demo").toUpperCase()}`;
    el("uptime-readout").textContent = fmtUptime(data.uptime_s);
    el("kpi-pps").textContent = Number(data.pps || 0).toFixed(1);
    el("kpi-total-pkts").textContent = `${data.total_packets || 0} total packets`;
    el("kpi-flows").textContent = String(data.active_flows || 0);
    el("kpi-ja").textContent = `${data.unique_ja3 || 0} / ${data.unique_ja4 || 0}`;
    el("kpi-alerts").textContent = String(data.alerts_total || 0);
    el("kpi-drops").textContent = String(data.ring_drops || 0);

    const ppsVal = Number(data.pps || 0);
    const alertTotal = Number(data.alerts_total || 0);
    const delta = Math.max(0, alertTotal - state.lastAlertCount);
    state.lastAlertCount = alertTotal;

    state.ppsHistory.push(ppsVal);
    state.alertHistory.push(delta);
    if (state.ppsHistory.length > state.maxPoints) {
      state.ppsHistory.shift();
      state.alertHistory.shift();
    }
    drawChart();

    if (data.protocols) {
      renderProtocols(data.protocols);
    }
  }

  function renderProtocols(protos) {
    const entries = [
      ["TCP", Number(protos.tcp || 0), "#38bdf8"],
      ["UDP", Number(protos.udp || 0), "#34d399"],
      ["ARP", Number(protos.arp || 0), "#fbbf24"],
      ["ICMP", Number(protos.icmp || 0), "#a78bfa"],
    ];
    const total = Math.max(1, entries.reduce((acc, [, v]) => acc + v, 0));
    el("proto-dist").innerHTML = entries
      .map(([name, val, color]) => {
        const pct = Math.round((val / total) * 100);
        return `
          <div class="proto-row">
            <span class="mono">${name}</span>
            <div class="proto-track">
              <div class="proto-fill" style="width:${pct}%;background:${color}"></div>
            </div>
            <span class="mono muted" style="text-align:right">${val}</span>
          </div>`;
      })
      .join("");
  }

  async function refreshStatsAndHealth() {
    try {
      const [hRes, sRes] = await Promise.all([fetch("/api/health"), fetch("/api/stats")]);
      if (hRes.ok) {
        const h = await hRes.json();
        el("status-badge").textContent = "● ONLINE";
        el("status-badge").className = "pill pill-online";
        el("kpi-health-mem").textContent = `${Number(h.memory_rss_mb || 0).toFixed(1)} MB RSS`;
      }
      if (sRes.ok) {
        const s = await sRes.json();
        el("kpi-evicted").textContent = `${s.evicted_flows || 0} evicted`;
        el("kpi-tls").textContent = `${s.tls_client_hellos || 0} TLS ClientHellos`;
        const bt = s.alerts_by_type || {};
        el("kpi-alert-breakdown").textContent =
          `DNS ${bt.dns_tunneling || 0} · ARP ${bt.arp_spoofing || 0} · C2 ${bt.c2_beaconing || 0}`;
        if (s.protocols) renderProtocols(s.protocols);

        const top = s.top_ja3 || [];
        el("top-ja3-list").innerHTML = top.length
          ? top
              .map(
                (item) => `
              <div class="mini-row">
                <div style="min-width:0">
                  <div class="mono" title="${esc(item.hash)}">${esc(shortHash(item.hash, 18))}</div>
                  <div class="muted small">${esc(item.label || "Unknown")}</div>
                </div>
                <span class="pill pill-mode">${item.count}</span>
              </div>`
              )
              .join("")
          : '<div class="empty-state">No TLS sessions yet.</div>';
      }
    } catch {
      el("status-badge").textContent = "● OFFLINE";
      el("status-badge").className = "pill pill-offline";
    }
  }

  async function refreshAlerts() {
    try {
      const params = new URLSearchParams({ type: state.alertTypeFilter, limit: "50" });
      const res = await fetch(`/api/alerts?${params.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      const alerts = data.alerts || [];
      const container = el("alerts-list");
      if (!alerts.length) {
        container.innerHTML = '<div class="empty-state">No alerts matching this filter.</div>';
        return;
      }
      container.innerHTML = alerts
        .map((a) => {
          const expanded = state.expandedAlertIds.has(a.id);
          const sliceBtn = a.slice_id
            ? `<a class="btn btn-secondary btn-xs" href="/api/slices/${esc(a.slice_id)}" onclick="event.stopPropagation()">Download .pcap</a>`
            : `<span class="muted small">No slice</span>`;
          return `
            <div class="alert-item">
              <div class="alert-summary" data-alert-id="${a.id}">
                <span class="sev-badge sev-${esc(a.severity)}">${esc(a.severity)}</span>
                <div style="min-width:0">
                  <div class="alert-title">${esc(a.type)} — ${esc(a.title)}</div>
                  <div class="alert-reason">${esc(a.reason)} · ${esc(a.src_ip)}${a.src_port ? ":" + a.src_port : ""} → ${esc(a.dst_ip)}${a.dst_port ? ":" + a.dst_port : ""}</div>
                </div>
                <span class="mono small muted">score ${Number(a.score || 0).toFixed(0)}</span>
                ${sliceBtn}
              </div>
              ${expanded ? `<pre class="alert-evidence">${esc(JSON.stringify(a.evidence || {}, null, 2))}</pre>` : ""}
            </div>`;
        })
        .join("");

      container.querySelectorAll(".alert-summary").forEach((node) => {
        node.addEventListener("click", () => {
          const id = Number(node.getAttribute("data-alert-id"));
          if (state.expandedAlertIds.has(id)) state.expandedAlertIds.delete(id);
          else state.expandedAlertIds.add(id);
          refreshAlerts();
        });
      });
    } catch {
      /* ignore transient fetch error */
    }
  }

  async function refreshFlows() {
    try {
      const params = new URLSearchParams({
        q: state.flowSearch,
        state: state.flowStateFilter,
        limit: "80",
      });
      const res = await fetch(`/api/flows?${params.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      const flows = data.flows || [];
      const tbody = el("flows-tbody");
      if (!flows.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No flows matching filters.</td></tr>';
        return;
      }
      tbody.innerHTML = flows
        .map((f) => {
          const alertDot = f.alert_count > 0 ? '<span style="color:#f87171" title="Flagged">● </span>' : "";
          const sliceLink = f.slice_id
            ? `<a class="btn btn-secondary btn-xs" href="/api/slices/${esc(f.slice_id)}">.pcap</a>`
            : "—";
          return `
            <tr>
              <td class="mono">${alertDot}${esc(f.src_ip)}:${f.src_port} → ${esc(f.dst_ip)}:${f.dst_port}</td>
              <td><span class="state-badge state-${esc(f.tcp_state)}">${esc(f.protocol)} · ${esc(f.tcp_state)}</span></td>
              <td class="mono">${f.packets} / ${f.bytes}B</td>
              <td class="mono">${esc(f.sni || "—")}</td>
              <td>${esc(f.client_label || "Unknown")}</td>
              <td class="mono" title="${esc(f.ja3)}">${esc(shortHash(f.ja3, 12))}</td>
              <td class="mono" title="${esc(f.ja4)}">${esc(shortHash(f.ja4, 18))}</td>
              <td>${sliceLink}</td>
            </tr>`;
        })
        .join("");
    } catch {
      /* ignore */
    }
  }

  function connectSSE() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    if (state.ssePaused) return;

    const es = new EventSource("/events");
    es.addEventListener("telemetry", (ev) => {
      try {
        applyTelemetry(JSON.parse(ev.data));
      } catch {
        /* ignore malformed frame */
      }
    });
    es.addEventListener("alert", () => {
      refreshAlerts();
      refreshFlows();
    });
    es.onerror = () => {
      el("status-badge").textContent = "● RECONNECTING";
      el("status-badge").className = "pill pill-offline";
    };
    state.eventSource = es;
  }

  // Upload handling
  function uploadFile(file) {
    if (!file) return;
    const progressWrap = el("upload-progress-wrap");
    const progressBar = el("upload-progress-bar");
    const summaryEl = el("upload-summary");

    progressWrap.classList.remove("hidden");
    progressBar.style.width = "0%";
    summaryEl.classList.add("hidden");

    const form = new FormData();
    form.append("file", file);

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/upload", true);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        progressBar.style.width = `${Math.round((e.loaded / e.total) * 100)}%`;
      }
    };
    xhr.onload = () => {
      progressBar.style.width = "100%";
      let payload = {};
      try {
        payload = JSON.parse(xhr.responseText);
      } catch {
        payload = { error: "Unexpected server response" };
      }
      summaryEl.classList.remove("hidden");
      if (xhr.status >= 200 && xhr.status < 300) {
        const alertLinks = (payload.alerts || [])
          .filter((a) => a.slice_id)
          .map((a) => `<a href="/api/slices/${esc(a.slice_id)}" class="btn btn-secondary btn-xs">${esc(a.type)} .pcap</a>`)
          .join(" ");
        summaryEl.innerHTML = `
          <div><strong>Analyzed:</strong> ${esc(payload.filename)}</div>
          <div class="mono small muted">Packets: ${payload.total_packets} · Flows: ${payload.flows_seen} · TLS CH: ${payload.tls_client_hellos} · Alerts: ${(payload.alerts || []).length}</div>
          ${alertLinks ? `<div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap">${alertLinks}</div>` : ""}
        `;
        refreshAlerts();
        refreshFlows();
        refreshStatsAndHealth();
      } else {
        summaryEl.innerHTML = `<span style="color:#f87171">${esc(payload.error || "Upload failed")}</span>`;
      }
    };
    xhr.onerror = () => {
      summaryEl.classList.remove("hidden");
      summaryEl.innerHTML = '<span style="color:#f87171">Network error while uploading file.</span>';
    };
    xhr.send(form);
  }

  function wireEvents() {
    el("sse-toggle").addEventListener("click", () => {
      state.ssePaused = !state.ssePaused;
      el("sse-toggle").textContent = state.ssePaused ? "Resume SSE" : "Pause SSE";
      if (state.ssePaused && state.eventSource) {
        state.eventSource.close();
        state.eventSource = null;
      } else {
        connectSSE();
      }
    });

    el("alert-filters").querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        el("alert-filters").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        btn.classList.add("active");
        state.alertTypeFilter = btn.getAttribute("data-type");
        refreshAlerts();
      });
    });

    let searchTimer = null;
    el("flow-search").addEventListener("input", (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.flowSearch = e.target.value.trim();
        refreshFlows();
      }, 180);
    });
    el("flow-state-filter").addEventListener("change", (e) => {
      state.flowStateFilter = e.target.value;
      refreshFlows();
    });

    // Dropzone
    const dz = el("dropzone");
    const fi = el("file-input");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") fi.click();
    });
    fi.addEventListener("change", () => uploadFile(fi.files[0]));
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        uploadFile(e.dataTransfer.files[0]);
      }
    });

    // Admin modal
    const modal = el("admin-modal");
    const modeSelect = el("mode-select");
    const ifaceField = el("iface-field");
    const tokenField = el("token-field");
    const feedback = el("mode-feedback");

    const syncModeFields = () => {
      const isLive = modeSelect.value === "live";
      ifaceField.classList.toggle("hidden", !isLive);
      tokenField.classList.toggle("hidden", !isLive);
    };
    const closeModal = () => {
      modal.classList.add("hidden");
      el("token-input").value = "";
      feedback.classList.add("hidden");
    };

    el("live-mode-btn").addEventListener("click", () => {
      syncModeFields();
      modal.classList.remove("hidden");
    });
    el("modal-close").addEventListener("click", closeModal);
    el("modal-cancel").addEventListener("click", closeModal);
    modeSelect.addEventListener("change", syncModeFields);

    el("mode-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      feedback.classList.add("hidden");
      const mode = modeSelect.value;
      const headers = { "Content-Type": "application/json" };
      if (mode === "live") {
        headers["X-Admin-Token"] = el("token-input").value;
      }
      const res = await fetch("/api/mode", {
        method: "POST",
        headers,
        body: JSON.stringify({ mode, interface: el("iface-input").value.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      feedback.classList.remove("hidden");
      if (res.ok) {
        feedback.className = "feedback ok";
        feedback.textContent = `Switched engine mode to '${data.mode}'.`;
        el("token-input").value = "";
        refreshStatsAndHealth();
        refreshAlerts();
        refreshFlows();
        setTimeout(closeModal, 900);
      } else {
        feedback.className = "feedback err";
        feedback.textContent = data.error || `HTTP ${res.status}`;
      }
    });

    window.addEventListener("resize", drawChart);
  }

  // Bootstrap
  wireEvents();
  refreshStatsAndHealth();
  refreshAlerts();
  refreshFlows();
  connectSSE();
  setInterval(() => {
    refreshStatsAndHealth();
    refreshAlerts();
    refreshFlows();
  }, 2500);
})();
