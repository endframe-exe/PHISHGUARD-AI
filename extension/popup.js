"use strict";

const DEFAULT_BACKEND_URL = "http://127.0.0.1:8000";
const DEFAULT_FRONTEND_URL = "http://localhost:5173";

const statusPill = document.getElementById("status-pill");
const settingsToggle = document.getElementById("settings-toggle");
const settingsPanel = document.getElementById("settings-panel");
const backendUrlInput = document.getElementById("backend-url-input");
const frontendUrlInput = document.getElementById("frontend-url-input");
const saveSettingsBtn = document.getElementById("save-settings-btn");
const settingsMsg = document.getElementById("settings-msg");

const scanPageBtn = document.getElementById("scan-page-btn");
const investigateBtn = document.getElementById("investigate-btn");
const errorBanner = document.getElementById("error-banner");
const emptyState = document.getElementById("empty-state");
const resultsContainer = document.getElementById("results-container");

const targetUrlEl = document.getElementById("target-url");
const domainMetaEl = document.getElementById("domain-meta");
const classificationBadge = document.getElementById("classification-badge");
const riskLevelVal = document.getElementById("risk-level-val");
const riskScoreVal = document.getElementById("risk-score-val");

const investigationMeta = document.getElementById("investigation-meta");
const confidenceLine = document.getElementById("confidence-line");
const intentLine = document.getElementById("intent-line");
const explanationHeadline = document.getElementById("explanation-headline");
const explanationNarrative = document.getElementById("explanation-narrative");
const dashboardLink = document.getElementById("dashboard-link");

const evidenceCountEl = document.getElementById("evidence-count");
const evidenceListEl = document.getElementById("evidence-list");
const recommendationsListEl = document.getElementById("recommendations-list");
const limitationsListEl = document.getElementById("limitations-list");

let lastTargetUrl = null;

async function getConfig() {
  const stored = await chrome.storage.sync.get({
    backendUrl: DEFAULT_BACKEND_URL,
    frontendUrl: DEFAULT_FRONTEND_URL
  });
  return {
    backendUrl: (stored.backendUrl || DEFAULT_BACKEND_URL).trim().replace(/\/+$/, ""),
    frontendUrl: (stored.frontendUrl || DEFAULT_FRONTEND_URL).trim().replace(/\/+$/, "")
  };
}

function isSupportedHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.classList.remove("hidden");
}

function clearError() {
  errorBanner.textContent = "";
  errorBanner.classList.add("hidden");
}

function extractApiError(status, body) {
  if (status === 429) {
    return "Rate limit exceeded (HTTP 429). Please wait before scanning again.";
  }
  if (body && Array.isArray(body.detail) && body.detail.length > 0 && body.detail[0].msg) {
    return body.detail[0].msg;
  }
  if (body && typeof body.detail === "string") {
    return body.detail;
  }
  return `Backend error (HTTP ${status}).`;
}

function mapClassificationClass(classification) {
  const val = String(classification || "inconclusive").toLowerCase();
  if (val === "safe" || val === "low_risk_or_benign" || val === "benign") {
    return "badge-safe";
  }
  if (val === "suspicious") {
    return "badge-suspicious";
  }
  if (val === "malicious" || val === "likely_phishing") {
    return "badge-malicious";
  }
  return "badge-inconclusive";
}

function renderListItems(container, items, emptyText) {
  container.textContent = "";
  if (!Array.isArray(items) || items.length === 0) {
    const li = document.createElement("li");
    li.textContent = emptyText;
    container.appendChild(li);
    return;
  }
  for (const text of items) {
    const li = document.createElement("li");
    li.textContent = String(text);
    container.appendChild(li);
  }
}

function renderEvidenceItems(items) {
  evidenceListEl.textContent = "";
  const list = Array.isArray(items) ? items : [];
  evidenceCountEl.textContent = String(list.length);

  if (list.length === 0) {
    const li = document.createElement("li");
    li.className = "evidence-item";
    const p = document.createElement("p");
    p.className = "evidence-detail";
    p.textContent = "No static risk indicators detected for this URL.";
    li.appendChild(p);
    evidenceListEl.appendChild(li);
    return;
  }

  for (const ev of list) {
    const li = document.createElement("li");
    li.className = "evidence-item";

    const header = document.createElement("div");
    header.className = "evidence-header";

    const title = document.createElement("span");
    title.className = "evidence-title";
    title.textContent = ev.title || ev.category || ev.type || "Indicator";

    const sev = document.createElement("span");
    sev.className = "evidence-sev";
    const weightLabel = typeof ev.weight === "number" ? `w=${ev.weight.toFixed(2)}` : null;
    sev.textContent = ev.severity || weightLabel || "info";

    header.appendChild(title);
    header.appendChild(sev);

    const detail = document.createElement("p");
    detail.className = "evidence-detail";
    detail.textContent = ev.description || ev.detail || "";

    li.appendChild(header);
    li.appendChild(detail);
    evidenceListEl.appendChild(li);
  }
}

function renderUrlAnalysis(data, urlDisplay) {
  emptyState.classList.add("hidden");
  resultsContainer.classList.remove("hidden");
  investigationMeta.classList.add("hidden");

  lastTargetUrl = data.normalized_url || urlDisplay;
  targetUrlEl.textContent = lastTargetUrl;
  const regDomain = data.features?.registered_domain || data.hostname || "N/A";
  domainMetaEl.textContent = `Registered Domain: ${regDomain} | Source: /api/analyze/url`;

  const classification = data.classification || "inconclusive";
  classificationBadge.textContent = classification;
  classificationBadge.className = `badge ${mapClassificationClass(classification)}`;

  riskLevelVal.textContent = data.risk_level || "inconclusive";
  riskScoreVal.textContent =
    data.risk_score === null || data.risk_score === undefined
      ? "Inconclusive (null)"
      : `${data.risk_score} / 100`;

  renderEvidenceItems(data.evidence);
  renderListItems(recommendationsListEl, data.recommendations, "No recommendations returned.");
  renderListItems(limitationsListEl, data.limitations, "No limitations reported.");
}

async function renderFullInvestigation(report, urlDisplay) {
  emptyState.classList.add("hidden");
  resultsContainer.classList.remove("hidden");
  investigationMeta.classList.remove("hidden");

  lastTargetUrl = urlDisplay;
  targetUrlEl.textContent = urlDisplay;
  const brandNote = report.suspected_brand ? `Suspected Brand: ${report.suspected_brand}` : "No brand target flagged";
  domainMetaEl.textContent = `${brandNote} | Incident: ${report.incident_id}`;

  const classification = report.threat_classification || "inconclusive";
  classificationBadge.textContent = classification.replaceAll("_", " ");
  classificationBadge.className = `badge ${mapClassificationClass(classification)}`;

  riskLevelVal.textContent = report.severity || "low";
  riskScoreVal.textContent = `${report.risk_score} / 100`;

  confidenceLine.textContent = `Confidence: ${report.confidence_level} (${Number(report.confidence_score).toFixed(2)}) | External VT: ${report.external_reputation_status}`;
  intentLine.textContent = `Hypothesis (${report.attacker_intent?.label || "hypothesis_not_proof"}): ${report.attacker_intent?.primary_objective || "undetermined"}`;
  explanationHeadline.textContent = report.explanation?.headline || "";
  explanationNarrative.textContent = report.explanation?.narrative || "";

  const { frontendUrl } = await getConfig();
  if (report.incident_id) {
    dashboardLink.href = `${frontendUrl}/incidents/${encodeURIComponent(report.incident_id)}`;
    dashboardLink.classList.remove("hidden");
  } else {
    dashboardLink.classList.add("hidden");
  }

  renderEvidenceItems(report.evidence);
  renderListItems(recommendationsListEl, report.recommended_actions, "No actions returned.");
  renderListItems(limitationsListEl, report.limitations, "No limitations reported.");
}

async function checkBackendHealth() {
  statusPill.textContent = "Checking...";
  statusPill.className = "status-pill status-checking";

  const { backendUrl } = await getConfig();
  try {
    const resp = await fetch(`${backendUrl}/api/health`);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    if (data.status === "healthy") {
      statusPill.textContent = "Protected (Online)";
      statusPill.className = "status-pill status-online";
      return true;
    }
  } catch {
    // Fall through to offline pill
  }
  statusPill.textContent = "API Offline";
  statusPill.className = "status-pill status-offline";
  return false;
}

async function getActiveTabUrl() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0]?.url || "";
}

async function runStaticUrlScan(targetUrl) {
  clearError();
  if (!isSupportedHttpUrl(targetUrl)) {
    showError("Active page is not an HTTP/HTTPS URL (browser internal pages cannot be scanned).");
    return;
  }

  scanPageBtn.disabled = true;
  scanPageBtn.textContent = "Scanning...";
  try {
    const { backendUrl } = await getConfig();
    const resp = await fetch(`${backendUrl}/api/analyze/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl })
    });
    const body = await resp.json().catch(() => null);
    if (!resp.ok) {
      throw new Error(extractApiError(resp.status, body));
    }

    await chrome.storage.local.set({
      latestScan: {
        mode: "url_analysis",
        source: "popup",
        targetUrl,
        result: body,
        error: null,
        timestamp: new Date().toISOString()
      }
    });
    renderUrlAnalysis(body, targetUrl);
  } catch (err) {
    showError(err instanceof Error ? err.message : "Failed to reach PhishGuard backend.");
  } finally {
    scanPageBtn.disabled = false;
    scanPageBtn.textContent = "Scan Current Page";
  }
}

async function runFullInvestigation(targetUrl) {
  clearError();
  if (!isSupportedHttpUrl(targetUrl)) {
    showError("Active page is not an HTTP/HTTPS URL.");
    return;
  }

  investigateBtn.disabled = true;
  investigateBtn.textContent = "Investigating...";
  try {
    const { backendUrl } = await getConfig();
    const resp = await fetch(`${backendUrl}/api/investigate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl })
    });
    const body = await resp.json().catch(() => null);
    if (!resp.ok) {
      throw new Error(extractApiError(resp.status, body));
    }

    await chrome.storage.local.set({
      latestScan: {
        mode: "full_investigation",
        source: "popup",
        targetUrl,
        result: body,
        error: null,
        timestamp: new Date().toISOString()
      }
    });
    await renderFullInvestigation(body, targetUrl);
  } catch (err) {
    showError(err instanceof Error ? err.message : "Full investigation failed.");
  } finally {
    investigateBtn.disabled = false;
    investigateBtn.textContent = "Open Full Investigation";
  }
}

settingsToggle.addEventListener("click", () => {
  settingsPanel.classList.toggle("hidden");
});

saveSettingsBtn.addEventListener("click", async () => {
  const newBackend = backendUrlInput.value.trim().replace(/\/+$/, "") || DEFAULT_BACKEND_URL;
  const newFrontend = frontendUrlInput.value.trim().replace(/\/+$/, "") || DEFAULT_FRONTEND_URL;

  try {
    const parsed = new URL(newBackend);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      settingsMsg.textContent = "Must be http:// or https://";
      return;
    }
    const originPattern = `${parsed.origin}/*`;
    const isLocal = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
    if (!isLocal && chrome.permissions?.request) {
      await chrome.permissions.request({ origins: [originPattern] });
    }
  } catch {
    settingsMsg.textContent = "Invalid URL format";
    return;
  }

  await chrome.storage.sync.set({
    backendUrl: newBackend,
    frontendUrl: newFrontend
  });
  settingsMsg.textContent = "Saved";
  await checkBackendHealth();
});

scanPageBtn.addEventListener("click", async () => {
  const activeUrl = await getActiveTabUrl();
  await runStaticUrlScan(activeUrl);
});

investigateBtn.addEventListener("click", async () => {
  const target = lastTargetUrl || (await getActiveTabUrl());
  await runFullInvestigation(target);
});

document.addEventListener("DOMContentLoaded", async () => {
  const cfg = await getConfig();
  backendUrlInput.value = cfg.backendUrl;
  frontendUrlInput.value = cfg.frontendUrl;

  await checkBackendHealth();

  const { latestScan } = await chrome.storage.local.get("latestScan");
  if (latestScan) {
    if (latestScan.error) {
      showError(latestScan.error);
    } else if (latestScan.result) {
      if (latestScan.mode === "full_investigation") {
        await renderFullInvestigation(latestScan.result, latestScan.targetUrl);
      } else {
        renderUrlAnalysis(latestScan.result, latestScan.targetUrl);
      }
    }
  }
});
