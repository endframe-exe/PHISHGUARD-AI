"use strict";

const DEFAULT_BACKEND_URL = "http://127.0.0.1:8000";
const DEFAULT_FRONTEND_URL = "http://localhost:5173";
const CONTEXT_MENU_ID = "phishguard-check-link";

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

function extractApiError(status, body) {
  if (status === 429) {
    return "Rate limit exceeded (HTTP 429). Please wait a moment before scanning again.";
  }
  if (body && Array.isArray(body.detail) && body.detail.length > 0 && body.detail[0].msg) {
    return body.detail[0].msg;
  }
  if (body && typeof body.detail === "string") {
    return body.detail;
  }
  return `Backend returned HTTP ${status}.`;
}

async function analyzeUrlWithBackend(targetUrl) {
  if (!isSupportedHttpUrl(targetUrl)) {
    throw new Error("Only HTTP and HTTPS URLs can be analyzed by PhishGuard AI.");
  }

  const { backendUrl } = await getConfig();
  const response = await fetch(`${backendUrl}/api/analyze/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: targetUrl })
  });

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    throw new Error(extractApiError(response.status, payload));
  }
  return payload;
}

function updateBadgeFromAnalysis(data, hasError) {
  if (hasError) {
    chrome.action.setBadgeText({ text: "ERR" });
    chrome.action.setBadgeBackgroundColor({ color: "#dc2626" });
    return;
  }
  const evidenceCount = Array.isArray(data?.evidence) ? data.evidence.length : 0;
  if (evidenceCount > 0) {
    chrome.action.setBadgeText({ text: String(evidenceCount) });
    chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
  } else {
    chrome.action.setBadgeText({ text: "OK" });
    chrome.action.setBadgeBackgroundColor({ color: "#0ea5e9" });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: "Check link with PhishGuard AI",
      contexts: ["link"]
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== CONTEXT_MENU_ID) {
    return;
  }

  const targetUrl = info.linkUrl || "";
  try {
    const result = await analyzeUrlWithBackend(targetUrl);
    await chrome.storage.local.set({
      latestScan: {
        mode: "url_analysis",
        source: "context_menu",
        targetUrl,
        result,
        error: null,
        timestamp: new Date().toISOString()
      }
    });
    updateBadgeFromAnalysis(result, false);
  } catch (err) {
    await chrome.storage.local.set({
      latestScan: {
        mode: "url_analysis",
        source: "context_menu",
        targetUrl,
        result: null,
        error: err instanceof Error ? err.message : "Failed to contact PhishGuard backend.",
        timestamp: new Date().toISOString()
      }
    });
    updateBadgeFromAnalysis(null, true);
  }

  if (typeof chrome.action.openPopup === "function") {
    try {
      await chrome.action.openPopup();
    } catch {
      // Some Chrome versions disallow programmatic openPopup outside certain gestures;
      // badge + stored latestScan remain ready when the user clicks the toolbar icon.
    }
  }
});

async function fetchJsonWithTimeout(url, options, timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    if (!response.ok) {
      throw new Error(extractApiError(response.status, payload));
    }
    return payload;
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("PhishGuard backend request timed out.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function handleGmailEmailScan(payload) {
  const sender = typeof payload?.sender === "string" ? payload.sender.trim() : "";
  const subject = typeof payload?.subject === "string" ? payload.subject.trim() : "";
  const body = typeof payload?.body === "string" ? payload.body.trim() : "";
  const rawUrls = Array.isArray(payload?.urls) ? payload.urls : [];
  const validUrls = rawUrls.filter((u) => isSupportedHttpUrl(u)).slice(0, 5);

  if (!body && validUrls.length === 0) {
    return {
      ok: false,
      error: "Email body is empty and contains no valid HTTP/HTTPS URLs to scan."
    };
  }

  const { backendUrl, frontendUrl } = await getConfig();
  const parts = [];
  if (subject) parts.push(`Subject: ${subject}`);
  if (sender) parts.push(`From: ${sender}`);
  if (body) parts.push(body);
  const combinedMessage = parts.join("\n").slice(0, 18000);

  const investigateBody = {
    message: combinedMessage || validUrls[0],
    ...(validUrls[0] ? { url: validUrls[0] } : {})
  };

  let report = null;
  let urlResults = [];
  try {
    const [investigateRes, perUrlRes] = await Promise.all([
      fetchJsonWithTimeout(
        `${backendUrl}/api/investigate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(investigateBody)
        },
        35000
      ),
      Promise.all(
        validUrls.map(async (u) => {
          try {
            const res = await fetchJsonWithTimeout(
              `${backendUrl}/api/analyze/url`,
              {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: u })
              },
              15000
            );
            return {
              url: u,
              classification: res.classification,
              risk_level: res.risk_level,
              risk_score: res.risk_score
            };
          } catch (err) {
            return {
              url: u,
              error: err instanceof Error ? err.message : "URL analysis failed"
            };
          }
        })
      )
    ]);
    report = investigateRes;
    urlResults = perUrlRes;
  } catch (err) {
    return {
      ok: false,
      error:
        err instanceof Error
          ? err.message
          : "PhishGuard backend is unavailable. Unable to scan email."
    };
  }

  return {
    ok: true,
    report,
    urlResults,
    frontendUrl
  };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.type !== "PG_SCAN_EMAIL") {
    return false;
  }
  handleGmailEmailScan(message.payload)
    .then((res) => sendResponse(res))
    .catch((err) =>
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : "Email scan failed."
      })
    );
  return true;
});
