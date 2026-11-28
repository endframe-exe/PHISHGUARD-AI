"use strict";

(function initPhishGuardGmail(globalScope) {
  const CONTAINER_ATTR = "data-phishguard-gmail-container";
  const MAX_BODY_CHARS = 15000;
  const MAX_EXTRACTED_URLS = 10;
  const URL_TEXT_RE = /\bhttps?:\/\/[^\s<>"'`)\]}]+/gi;

  let activeScanInFlight = false;
  let observerInstance = null;
  let debounceTimer = null;

  function normalizeExtractedUrl(raw) {
    if (!raw || typeof raw !== "string") {
      return null;
    }
    const cleaned = raw.trim().replace(/[.,;:!?)"'\]}>]+$/, "");
    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return null;
      }
      // Unwrap Google redirect links passively without making any network request.
      if (
        (parsed.hostname === "www.google.com" || parsed.hostname === "google.com") &&
        parsed.pathname === "/url"
      ) {
        const target = parsed.searchParams.get("q") || parsed.searchParams.get("url");
        if (target) {
          return normalizeExtractedUrl(target);
        }
      }
      return parsed.toString();
    } catch {
      return null;
    }
  }

  function extractUrlsFromContainer(bodyEl, bodyText) {
    const seen = new Set();
    const results = [];

    if (bodyEl && typeof bodyEl.querySelectorAll === "function") {
      const anchors = bodyEl.querySelectorAll("a[href]");
      for (const anchor of anchors) {
        const href = anchor.getAttribute("href");
        const norm = normalizeExtractedUrl(href);
        if (norm && !seen.has(norm)) {
          seen.add(norm);
          results.push(norm);
          if (results.length >= MAX_EXTRACTED_URLS) {
            return results;
          }
        }
      }
    }

    if (bodyText) {
      const matches = bodyText.match(URL_TEXT_RE) || [];
      for (const match of matches) {
        const norm = normalizeExtractedUrl(match);
        if (norm && !seen.has(norm)) {
          seen.add(norm);
          results.push(norm);
          if (results.length >= MAX_EXTRACTED_URLS) {
            return results;
          }
        }
      }
    }

    return results;
  }

  function extractGmailEmailData(docRoot) {
    const root = docRoot || (typeof document !== "undefined" ? document : null);
    if (!root) {
      return null;
    }

    const mainEl = root.querySelector('div[role="main"]') || root;
    const bodyEl =
      mainEl.querySelector(".a3s.aiL") ||
      mainEl.querySelector(".a3s") ||
      mainEl.querySelector('[data-message-id] .ii');

    if (!bodyEl) {
      return null;
    }

    const subjectEl =
      mainEl.querySelector("h2.hP") ||
      mainEl.querySelector('[data-thread-perm-id] h2') ||
      root.querySelector("h2.hP");

    const senderEl =
      mainEl.querySelector(".gD") ||
      mainEl.querySelector("span[email]") ||
      mainEl.querySelector("[data-hovercard-id]");

    const rawSenderEmail = senderEl
      ? senderEl.getAttribute("email") || senderEl.getAttribute("data-hovercard-id") || ""
      : "";
    const rawSenderName = senderEl ? (senderEl.textContent || "").trim() : "";
    const sender =
      rawSenderEmail && rawSenderName && !rawSenderName.includes(rawSenderEmail)
        ? `${rawSenderName} <${rawSenderEmail}>`
        : rawSenderEmail || rawSenderName || "Unknown sender";

    const subject = subjectEl ? (subjectEl.textContent || "").trim() : "No subject";
    const rawBody = (bodyEl.innerText || bodyEl.textContent || "").trim();
    const body = rawBody.length > MAX_BODY_CHARS ? rawBody.slice(0, MAX_BODY_CHARS) : rawBody;
    const urls = extractUrlsFromContainer(bodyEl, body);

    const anchorParent =
      bodyEl.closest(".gs") || bodyEl.closest(".adn") || bodyEl.parentElement || mainEl;

    return {
      sender,
      subject: subject || "No subject",
      body,
      urls,
      anchorParent,
      bodyEl,
    };
  }

  function mapDisplayClassification(rawClassification) {
    const val = String(rawClassification || "inconclusive").toLowerCase();
    if (val === "likely_phishing" || val === "phishing" || val === "malicious") {
      return { label: "Phishing", badgeClass: "pg-badge-phishing" };
    }
    if (val === "suspicious") {
      return { label: "Suspicious", badgeClass: "pg-badge-suspicious" };
    }
    if (val === "low_risk_or_benign" || val === "safe" || val === "legitimate") {
      return { label: "Legitimate", badgeClass: "pg-badge-safe" };
    }
    return { label: "Inconclusive", badgeClass: "pg-badge-inconclusive" };
  }

  function mapDisplayRiskLevel(rawRiskLevel) {
    const val = String(rawRiskLevel || "inconclusive").toLowerCase();
    if (val === "critical") return { label: "Critical", badgeClass: "pg-badge-phishing" };
    if (val === "high") return { label: "High", badgeClass: "pg-badge-phishing" };
    if (val === "medium") return { label: "Medium", badgeClass: "pg-badge-suspicious" };
    if (val === "low") return { label: "Low", badgeClass: "pg-badge-safe" };
    return { label: "Inconclusive", badgeClass: "pg-badge-inconclusive" };
  }

  function renderResultPanel(panelEl, data, emailMeta) {
    panelEl.textContent = "";
    panelEl.hidden = false;

    if (!data || !data.ok) {
      const errBox = document.createElement("div");
      errBox.className = "pg-gmail-error";
      errBox.textContent =
        (data && data.error) ||
        "PhishGuard backend is unavailable. Unable to verify this email.";
      panelEl.appendChild(errBox);
      return;
    }

    const report = data.report;
    const classInfo = mapDisplayClassification(
      report ? report.threat_classification : data.fallbackClassification
    );
    const riskInfo = mapDisplayRiskLevel(
      report ? report.severity : data.fallbackRiskLevel
    );

    const head = document.createElement("div");
    head.className = "pg-gmail-panel-head";

    const badges = document.createElement("div");
    badges.className = "pg-gmail-badges";

    const classBadge = document.createElement("span");
    classBadge.className = `pg-gmail-badge ${classInfo.badgeClass}`;
    classBadge.textContent = classInfo.label;

    const riskBadge = document.createElement("span");
    riskBadge.className = `pg-gmail-badge ${riskInfo.badgeClass}`;
    riskBadge.textContent = `Risk: ${riskInfo.label}`;

    badges.appendChild(classBadge);
    badges.appendChild(riskBadge);
    head.appendChild(badges);

    const scoreWrap = document.createElement("div");
    scoreWrap.style.fontSize = "12px";
    scoreWrap.style.fontWeight = "600";
    if (report && typeof report.risk_score === "number") {
      const confPart =
        typeof report.confidence_score === "number"
          ? ` | Confidence: ${report.confidence_level} (${report.confidence_score.toFixed(2)})`
          : "";
      scoreWrap.textContent = `Score: ${report.risk_score}/100${confPart}`;
    } else {
      scoreWrap.textContent = "Score: Inconclusive";
    }
    head.appendChild(scoreWrap);
    panelEl.appendChild(head);

    const meta = document.createElement("div");
    meta.className = "pg-gmail-meta";
    const senderDiv = document.createElement("div");
    const senderStrong = document.createElement("strong");
    senderStrong.textContent = "Sender: ";
    senderDiv.appendChild(senderStrong);
    senderDiv.appendChild(document.createTextNode(emailMeta.sender || "Unknown"));

    const subjectDiv = document.createElement("div");
    const subjectStrong = document.createElement("strong");
    subjectStrong.textContent = "Subject: ";
    subjectDiv.appendChild(subjectStrong);
    subjectDiv.appendChild(document.createTextNode(emailMeta.subject || "No subject"));

    meta.appendChild(senderDiv);
    meta.appendChild(subjectDiv);
    panelEl.appendChild(meta);

    if (report && report.explanation && report.explanation.headline) {
      const summary = document.createElement("div");
      summary.style.color = "#e2e8f0";
      summary.textContent = report.explanation.headline;
      panelEl.appendChild(summary);
    }

    const urlItems = Array.isArray(data.urlResults) ? data.urlResults : [];
    const urlSection = document.createElement("div");
    const urlTitle = document.createElement("div");
    urlTitle.className = "pg-gmail-section-title";
    urlTitle.textContent = `Extracted URLs (${urlItems.length})`;
    urlSection.appendChild(urlTitle);

    if (urlItems.length === 0) {
      const noneP = document.createElement("div");
      noneP.style.fontSize = "12px";
      noneP.style.color = "#94a3b8";
      noneP.textContent = "No HTTP/HTTPS URLs detected in this email.";
      urlSection.appendChild(noneP);
    } else {
      const ul = document.createElement("ul");
      ul.className = "pg-gmail-list";
      for (const u of urlItems) {
        const li = document.createElement("li");
        const statusText = u.classification
          ? ` [${u.classification}${typeof u.risk_score === "number" ? `, ${u.risk_score}/100` : ""}]`
          : u.error
            ? ` [error: ${u.error}]`
            : "";
        li.textContent = `${u.url}${statusText}`;
        ul.appendChild(li);
      }
      urlSection.appendChild(ul);
    }
    panelEl.appendChild(urlSection);

    const evidenceList = report && Array.isArray(report.evidence) ? report.evidence : [];
    const evSection = document.createElement("div");
    const evTitle = document.createElement("div");
    evTitle.className = "pg-gmail-section-title";
    evTitle.textContent = `Evidence & Reasons (${evidenceList.length})`;
    evSection.appendChild(evTitle);

    if (evidenceList.length === 0) {
      const noEv = document.createElement("div");
      noEv.style.fontSize = "12px";
      noEv.style.color = "#94a3b8";
      noEv.textContent = "No phishing evidence indicators returned by backend.";
      evSection.appendChild(noEv);
    } else {
      const ul = document.createElement("ul");
      ul.className = "pg-gmail-list";
      for (const ev of evidenceList.slice(0, 6)) {
        const li = document.createElement("li");
        li.textContent = `[${ev.source}/${ev.category}] ${ev.detail}`;
        ul.appendChild(li);
      }
      evSection.appendChild(ul);
    }
    panelEl.appendChild(evSection);

    const footer = document.createElement("div");
    footer.className = "pg-gmail-footer";
    const note = document.createElement("span");
    note.textContent =
      "User-triggered scan only. Links are never opened automatically.";
    footer.appendChild(note);

    if (report && report.incident_id && data.frontendUrl) {
      const link = document.createElement("a");
      link.className = "pg-gmail-link";
      link.href = `${data.frontendUrl}/?incident=${encodeURIComponent(report.incident_id)}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Open Full Report";
      footer.appendChild(link);
    }
    panelEl.appendChild(footer);
  }

  function isExtensionContextValid() {
    return (
      typeof chrome !== "undefined" &&
      Boolean(chrome.runtime && chrome.runtime.id && typeof chrome.runtime.sendMessage === "function")
    );
  }

  async function handleScanClick(scanBtn, panelEl, docRoot) {
    if (activeScanInFlight) {
      return;
    }

    const emailData = extractGmailEmailData(docRoot);
    if (!emailData) {
      renderResultPanel(
        panelEl,
        { ok: false, error: "Could not locate an open Gmail message to scan." },
        { sender: "Unknown", subject: "No subject" }
      );
      return;
    }

    if (!isExtensionContextValid()) {
      renderResultPanel(
        panelEl,
        {
          ok: false,
          error:
            "PhishGuard extension was reloaded or updated. Please refresh this Gmail tab (F5) and click Scan Email again."
        },
        emailData
      );
      return;
    }

    if (!emailData.body && emailData.urls.length === 0) {
      renderResultPanel(
        panelEl,
        {
          ok: false,
          error: "Email body is empty and contains no URLs to analyze.",
        },
        emailData
      );
      return;
    }

    activeScanInFlight = true;
    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning...";

    try {
      const response = await chrome.runtime.sendMessage({
        type: "PG_SCAN_EMAIL",
        payload: {
          sender: emailData.sender,
          subject: emailData.subject,
          body: emailData.body,
          urls: emailData.urls,
        },
      });
      if (chrome.runtime.lastError) {
        throw new Error(chrome.runtime.lastError.message);
      }
      renderResultPanel(panelEl, response, emailData);
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "";
      const friendlyMsg = /context invalidated/i.test(rawMsg)
        ? "PhishGuard extension was reloaded or updated. Please refresh this Gmail tab (F5) and click Scan Email again."
        : rawMsg || "Failed to communicate with PhishGuard extension background worker.";
      renderResultPanel(
        panelEl,
        {
          ok: false,
          error: friendlyMsg,
        },
        emailData
      );
    } finally {
      activeScanInFlight = false;
      scanBtn.disabled = false;
      scanBtn.textContent = "Scan Email with PhishGuard AI";
    }
  }

  function injectGmailScanControls(docRoot) {
    const root = docRoot || (typeof document !== "undefined" ? document : null);
    if (!root) {
      return false;
    }

    const emailData = extractGmailEmailData(root);
    if (!emailData || !emailData.anchorParent) {
      return false;
    }

    // Prevent duplicate injection in the same opened email container.
    if (emailData.anchorParent.querySelector(`[${CONTAINER_ATTR}="true"]`)) {
      return false;
    }

    const container = root.createElement("div");
    container.className = "pg-gmail-container";
    container.setAttribute(CONTAINER_ATTR, "true");

    const bar = root.createElement("div");
    bar.className = "pg-gmail-bar";

    const brand = root.createElement("div");
    brand.className = "pg-gmail-brand";
    const dot = root.createElement("span");
    dot.className = "pg-gmail-dot";
    const title = root.createElement("span");
    title.textContent = "PhishGuard AI";
    const privacy = root.createElement("span");
    privacy.className = "pg-gmail-privacy";
    privacy.textContent = "On-demand email inspection";
    brand.appendChild(dot);
    brand.appendChild(title);
    brand.appendChild(privacy);

    const scanBtn = root.createElement("button");
    scanBtn.type = "button";
    scanBtn.className = "pg-gmail-btn";
    scanBtn.textContent = "Scan Email with PhishGuard AI";

    bar.appendChild(brand);
    bar.appendChild(scanBtn);

    const panel = root.createElement("div");
    panel.className = "pg-gmail-panel";
    panel.hidden = true;

    scanBtn.addEventListener("click", () => {
      void handleScanClick(scanBtn, panel, root);
    });

    container.appendChild(bar);
    container.appendChild(panel);
    emailData.anchorParent.insertBefore(container, emailData.anchorParent.firstChild);
    return true;
  }

  function startObserver() {
    if (typeof document === "undefined" || !document.body) {
      return;
    }
    injectGmailScanControls(document);

    if (observerInstance) {
      observerInstance.disconnect();
    }
    observerInstance = new MutationObserver(() => {
      if (!isExtensionContextValid()) {
        observerInstance.disconnect();
        return;
      }
      if (debounceTimer) {
        clearTimeout(debounceTimer);
      }
      debounceTimer = setTimeout(() => {
        if (!isExtensionContextValid()) {
          observerInstance.disconnect();
          return;
        }
        injectGmailScanControls(document);
      }, 250);
    });
    observerInstance.observe(document.body, { childList: true, subtree: true });

    if (typeof window !== "undefined") {
      window.addEventListener("hashchange", () => {
        if (!isExtensionContextValid()) {
          return;
        }
        setTimeout(() => injectGmailScanControls(document), 200);
      });
    }
  }

  const exported = {
    normalizeExtractedUrl,
    extractUrlsFromContainer,
    extractGmailEmailData,
    mapDisplayClassification,
    mapDisplayRiskLevel,
    injectGmailScanControls,
    renderResultPanel,
    handleScanClick,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  } else {
    globalScope.__PHISHGUARD_GMAIL__ = exported;
    startObserver();
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
