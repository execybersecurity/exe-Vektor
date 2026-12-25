/**
 * Vektor AI — browser API client.
 *
 * A thin, dependency-free wrapper over the FastAPI backend. The dashboard
 * (index.html) ships with built-in demo data so it renders with no backend;
 * include this module and call `VektorAPI.connect()` to drive it from a live
 * server instead.
 *
 *   <script src="static/api.js"></script>
 *   <script>
 *     const api = new VektorAPI("http://localhost:8000");
 *     await api.login("operator@vektor.local", "vektor-demo");
 *     const findings = await api.listFindings("acme-corp-q2");
 *   </script>
 */
(function (global) {
  "use strict";

  class VektorAPI {
    constructor(baseUrl = "http://localhost:8000") {
      this.baseUrl = baseUrl.replace(/\/$/, "");
      this.token = localStorage.getItem("vektor_token") || null;
    }

    _headers(extra = {}) {
      const h = { "Content-Type": "application/json", ...extra };
      if (this.token) h["Authorization"] = `Bearer ${this.token}`;
      return h;
    }

    async _request(method, path, body) {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: this._headers(),
        body: body ? JSON.stringify(body) : undefined,
      });
      if (!res.ok) {
        const detail = await res.json().catch(() => ({ detail: res.statusText }));
        throw new Error(detail.detail || `HTTP ${res.status}`);
      }
      return res.status === 204 ? null : res.json();
    }

    // ── auth ──────────────────────────────────────────────────────────────
    async login(email, password) {
      const data = await this._request("POST", "/api/auth/login", { email, password });
      this.token = data.access_token;
      localStorage.setItem("vektor_token", this.token);
      return data;
    }

    logout() {
      this.token = null;
      localStorage.removeItem("vektor_token");
    }

    me() {
      return this._request("GET", "/api/auth/me");
    }

    // ── workspaces ──────────────────────────────────────────────────────────
    listWorkspaces() {
      return this._request("GET", "/api/workspaces");
    }

    createWorkspace(payload) {
      return this._request("POST", "/api/workspaces", payload);
    }

    workspaceStats(slug) {
      return this._request("GET", `/api/workspaces/${slug}/stats`);
    }

    // ── scans ─────────────────────────────────────────────────────────────
    launchScan(slug, { target, mode, options, authorized, authorizedBy }) {
      return this._request("POST", `/api/workspaces/${slug}/scans`, {
        target,
        mode,
        options,
        authorized,
        authorized_by: authorizedBy,
      });
    }

    listScans(slug) {
      return this._request("GET", `/api/workspaces/${slug}/scans`);
    }

    cancelScan(slug, scanId) {
      return this._request("POST", `/api/workspaces/${slug}/scans/${scanId}/cancel`);
    }

    /** Subscribe to the live console WebSocket for a scan. */
    streamConsole(scanId, onLine) {
      const wsBase = this.baseUrl.replace(/^http/, "ws");
      const ws = new WebSocket(`${wsBase}/ws/scans/${scanId}/console`);
      ws.onmessage = (ev) => onLine(JSON.parse(ev.data));
      return ws;
    }

    // ── findings / triage ───────────────────────────────────────────────────
    listFindings(slug, params = {}) {
      const q = new URLSearchParams(params).toString();
      return this._request("GET", `/api/workspaces/${slug}/findings${q ? "?" + q : ""}`);
    }

    triageSummary(slug) {
      return this._request("GET", `/api/workspaces/${slug}/findings/summary`);
    }

    attackChains(slug) {
      return this._request("GET", `/api/workspaces/${slug}/findings/chains`);
    }

    setFindingStatus(slug, findingId, status) {
      return this._request(
        "PATCH",
        `/api/workspaces/${slug}/findings/${findingId}/status?new_status=${status}`
      );
    }

    // ── reports / forecast ──────────────────────────────────────────────────
    generateReport(slug, payload) {
      return this._request("POST", `/api/workspaces/${slug}/reports`, payload);
    }

    listReports(slug) {
      return this._request("GET", `/api/workspaces/${slug}/reports`);
    }

    forecast(slug, horizon = 30) {
      return this._request("GET", `/api/workspaces/${slug}/forecast?horizon=${horizon}`);
    }
  }

  global.VektorAPI = VektorAPI;
})(typeof window !== "undefined" ? window : globalThis);
