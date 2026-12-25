/* ============================================================================
   ScamShield AI — Frontend Controller (XSS-Safe, CSP-Compliant)
   Uses textContent & DOM APIs instead of unsafe innerHTML interpolation.
   ============================================================================ */

(function () {
  "use strict";

  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 52; // r = 52 => ~326.73
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const langMeta = document.querySelector('meta[name="active-lang"]');

  let currentLang = langMeta ? langMeta.getAttribute("content") || "en" : "en";
  let lastScanResult = null;
  let activeStrings = {};

  function getHeaders() {
    const headers = { "Content-Type": "application/json" };
    if (csrfMeta) {
      const token = csrfMeta.getAttribute("content");
      if (token) headers["X-CSRF-Token"] = token;
    }
    return headers;
  }

  function clearEl(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function applyTranslations(strings) {
    if (!strings) return;
    activeStrings = strings;
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (key && Object.prototype.hasOwnProperty.call(strings, key)) {
        node.textContent = strings[key];
      }
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      const key = node.getAttribute("data-i18n-placeholder");
      if (key && Object.prototype.hasOwnProperty.call(strings, key)) {
        node.setAttribute("placeholder", strings[key]);
      }
    });
  }

  async function fetchCurrentTranslations(lang) {
    try {
      const res = await fetch(`/api/translations/${encodeURIComponent(lang)}`);
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.strings) {
        applyTranslations(data.strings);
      }
    } catch (_err) {
      // Keep existing rendered strings on network error
    }
  }

  async function switchLanguage(newLang) {
    try {
      const res = await fetch("/api/set-language", {
        method: "POST",
        headers: getHeaders(),
        body: JSON.stringify({ language: newLang }),
      });
      if (!res.ok) return;
      const data = await res.json();
      currentLang = data.language;
      if (langMeta) langMeta.setAttribute("content", currentLang);
      applyTranslations(data.strings);

      // Re-run active scan without saving a duplicate history row so explanations
      // immediately switch language (EN / KN / HI)!
      if (lastScanResult && lastScanResult.scan_type === "message" && lastScanResult.submitted_text) {
        await runMessageScan(lastScanResult.submitted_text, lastScanResult.channel || "general", false);
      } else if (lastScanResult && lastScanResult.scan_type === "url" && lastScanResult.submitted_url) {
        await runUrlScan(lastScanResult.submitted_url, false);
      }
    } catch (_err) {
      // Ignore silently if offline request fails
    }
  }

  function colorForRisk(level) {
    if (level === "HIGH") return "#ef4444";
    if (level === "MEDIUM") return "#f59e0b";
    return "#10b981";
  }

  function buildGauge(score, riskLevel) {
    const wrap = el("div", "gauge-wrapper");
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "gauge-svg");
    svg.setAttribute("viewBox", "0 0 120 120");

    const bg = document.createElementNS(svgNS, "circle");
    bg.setAttribute("class", "gauge-bg");
    bg.setAttribute("cx", "60");
    bg.setAttribute("cy", "60");
    bg.setAttribute("r", "52");

    const prog = document.createElementNS(svgNS, "circle");
    prog.setAttribute("class", "gauge-progress");
    prog.setAttribute("cx", "60");
    prog.setAttribute("cy", "60");
    prog.setAttribute("r", "52");
    prog.setAttribute("stroke", colorForRisk(riskLevel));
    prog.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    prog.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);

    svg.appendChild(bg);
    svg.appendChild(prog);

    const center = el("div", "gauge-center");
    const num = el("div", "gauge-score", String(score));
    num.style.color = colorForRisk(riskLevel);
    const maxLbl = el("div", "gauge-max", "/ 100");
    center.appendChild(num);
    center.appendChild(maxLbl);

    wrap.appendChild(svg);
    wrap.appendChild(center);

    // Trigger smooth animation on next frame
    requestAnimationFrame(() => {
      const clamped = Math.max(0, Math.min(100, Number(score) || 0));
      const offset = GAUGE_CIRCUMFERENCE * (1 - clamped / 100);
      prog.style.strokeDashoffset = String(offset);
    });

    return wrap;
  }

  function buildHighlightedText(rawText, highlights) {
    const box = el("div", "highlight-box");
    if (!highlights || !highlights.length) {
      box.textContent = rawText;
      return box;
    }

    let cursor = 0;
    highlights.forEach((span) => {
      const start = Math.max(cursor, span.start);
      const end = Math.min(rawText.length, span.end);
      if (start > cursor) {
        box.appendChild(document.createTextNode(rawText.slice(cursor, start)));
      }
      if (end > start) {
        const sev = span.severity === "high" ? "hl-high" : span.severity === "medium" ? "hl-medium" : "hl-low";
        const mark = el("mark", sev, rawText.slice(start, end));
        box.appendChild(mark);
        cursor = end;
      }
    });
    if (cursor < rawText.length) {
      box.appendChild(document.createTextNode(rawText.slice(cursor)));
    }
    return box;
  }

  function buildReportText(data) {
    const lines = [
      "ScamShield AI — Fraud Risk Assessment Report",
      "---------------------------------------------",
      `Scan Type: ${data.scan_type.toUpperCase()}`,
      `Risk Score: ${data.score}/100 (${data.risk_label || data.risk_level})`,
      `Engine: ${data.engine ? data.engine.label : "Offline Rules + NLP"}`,
      "",
      `Explanation: ${data.explanation}`,
      "",
      "Detected Warning Signs:",
    ];
    if (data.findings && data.findings.length) {
      data.findings.forEach((f) => lines.push(`- ${f.title} (+${f.weight} pts)`));
    } else {
      lines.push("- None detected by current offline rules.");
    }
    lines.push("", "Safety Recommendations:");
    (data.recommendations || []).forEach((r) => lines.push(`- ${r}`));
    lines.push("", `Note: ${data.disclaimer || "Automated assessment, not a guarantee of safety."}`);
    return lines.join("\n");
  }

  function renderResult(container, data) {
    clearEl(container);
    const card = el("div", "result-card");

    // Top summary row with animated gauge
    const top = el("div", "result-top");
    top.appendChild(buildGauge(data.score, data.risk_level));

    const summary = el("div", "result-summary");
    const badge = el("span", `risk-badge ${data.risk_level}`, data.risk_label || `${data.risk_level} RISK`);
    const exp = el("p", "result-explanation", data.explanation);
    summary.appendChild(badge);
    summary.appendChild(exp);
    top.appendChild(summary);
    card.appendChild(top);

    // Highlighted message section (for message scans)
    if (data.scan_type === "message" && data.submitted_text) {
      const sec = el("div", "result-section");
      sec.appendChild(el("h3", "", activeStrings.highlighted_text || "Highlighted Message Analysis"));
      sec.appendChild(buildHighlightedText(data.submitted_text, data.highlights || []));
      card.appendChild(sec);
    }

    // Parsed URL breakdown (for URL scans)
    if (data.scan_type === "url" && data.parsed_url) {
      const sec = el("div", "result-section");
      sec.appendChild(el("h3", "", activeStrings.url_details_title || "Parsed URL Breakdown (Never Executed)"));
      const grid = el("div", "url-meta-grid");
      const metaEntries = [
        ["Scheme", data.parsed_url.scheme || "unknown"],
        ["Hostname", data.parsed_url.host || "invalid"],
        ["Port", data.parsed_url.port ? String(data.parsed_url.port) : "default"],
        ["Path", data.parsed_url.path || "/"],
        ["URL Length", `${data.parsed_url.length || 0} chars`],
        ["Has Query Params", data.parsed_url.has_query ? "Yes" : "No"],
      ];
      metaEntries.forEach(([k, v]) => {
        const item = el("div", "url-meta-item");
        item.appendChild(el("div", "url-meta-key", k));
        item.appendChild(el("div", "url-meta-val", v));
        grid.appendChild(item);
      });
      sec.appendChild(grid);
      card.appendChild(sec);
    }

    // Detected Indicators
    const indSec = el("div", "result-section");
    indSec.appendChild(el("h3", "", activeStrings.detected_indicators || "Detected Warning Signs"));
    if (data.findings && data.findings.length) {
      const list = el("div", "indicator-list");
      data.findings.forEach((f) => {
        const item = el("div", `indicator-item sev-${f.severity || "medium"}`);
        const head = el("div", "indicator-head");
        head.appendChild(el("span", "indicator-title", f.title));
        head.appendChild(el("span", "indicator-pts", `+${f.weight} pts`));
        item.appendChild(head);
        item.appendChild(el("p", "indicator-detail", f.detail));
        if (f.evidence) {
          item.appendChild(el("div", "indicator-evidence", `Matched: ${f.evidence}`));
        }
        list.appendChild(item);
      });
      indSec.appendChild(list);
    } else {
      indSec.appendChild(
        el("p", "result-explanation", activeStrings.no_indicators || "No configured suspicious patterns were found.")
      );
    }
    card.appendChild(indSec);

    // Embedded URLs inside messages
    if (data.scan_type === "message" && data.embedded_urls && data.embedded_urls.length) {
      const urlSec = el("div", "result-section");
      urlSec.appendChild(el("h3", "", activeStrings.embedded_urls || "Embedded URLs Checked"));
      const ul = el("ul", "clean-list");
      data.embedded_urls.forEach((u) => {
        ul.appendChild(el("li", "", `${u.url} — structural score: ${u.score}/100 (not visited)`));
      });
      urlSec.appendChild(ul);
      card.appendChild(urlSec);
    }

    // Why this score was generated
    if (data.score_breakdown && data.score_breakdown.length) {
      const whySec = el("div", "result-section");
      whySec.appendChild(el("h3", "", activeStrings.why_score || "Why This Score Was Generated"));
      const ul = el("ul", "clean-list");
      data.score_breakdown.forEach((line) => ul.appendChild(el("li", "", line)));
      whySec.appendChild(ul);
      card.appendChild(whySec);
    }

    // Local ML Classifier note (honest reporting)
    if (data.ml_result && data.ml_result.available) {
      const mlSec = el("div", "result-section");
      mlSec.appendChild(el("h3", "", activeStrings.ml_label || "Offline ML Classifier"));
      mlSec.appendChild(
        el(
          "p",
          "indicator-detail",
          `Estimated scam probability: ${data.ml_result.probability}% — ${data.ml_result.note}`
        )
      );
      card.appendChild(mlSec);
    }

    // Recommendations
    const recSec = el("div", "result-section");
    recSec.appendChild(el("h3", "", activeStrings.recommendations || "Safety Recommendations"));
    const recList = el("ul", "clean-list");
    (data.recommendations || []).forEach((r) => recList.appendChild(el("li", "", r)));
    recSec.appendChild(recList);
    card.appendChild(recSec);

    // Assessment notice
    const notice = el("div", "notice-banner warning");
    notice.style.marginTop = "16px";
    notice.style.marginBottom = "0";
    notice.textContent = data.disclaimer || activeStrings.assessment_notice || "Automated assessment, not a guarantee.";
    card.appendChild(notice);

    // Footer bar: engine label + copy report button
    const footerBar = el("div", "result-footer-bar");
    const engineLabel = el(
      "span",
      "char-count",
      `${activeStrings.engine_status || "Engine"}: ${data.engine ? data.engine.label : "Offline Engine"}`
    );
    const copyBtn = el("button", "btn btn-secondary btn-sm", activeStrings.btn_copy_report || "Copy Safety Report");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(buildReportText(data));
        copyBtn.textContent = activeStrings.btn_copied || "Report Copied!";
        setTimeout(() => {
          copyBtn.textContent = activeStrings.btn_copy_report || "Copy Safety Report";
        }, 2000);
      } catch (_err) {
        copyBtn.textContent = "Copy unavailable";
      }
    });
    footerBar.appendChild(engineLabel);
    footerBar.appendChild(copyBtn);
    card.appendChild(footerBar);

    container.appendChild(card);
  }

  function showError(errBox, msg) {
    if (!errBox) return;
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }

  function hideError(errBox) {
    if (!errBox) return;
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }

  function setLoading(button, isLoading, defaultText) {
    if (!button) return;
    clearEl(button);
    button.disabled = isLoading;
    if (isLoading) {
      button.appendChild(el("span", "spinner"));
      button.appendChild(document.createTextNode(" Analyzing..."));
    } else {
      button.textContent = defaultText;
    }
  }

  // -------------------------------------------------------------------------
  // Message Scanner Handler
  // -------------------------------------------------------------------------
  const msgForm = document.getElementById("message-scan-form");
  const msgInput = document.getElementById("message-input");
  const msgChannel = document.getElementById("message-channel");
  const msgCount = document.getElementById("message-char-count");
  const msgResult = document.getElementById("message-result-container");
  const msgError = document.getElementById("message-error");
  const msgBtn = document.getElementById("message-scan-btn");
  const msgClearBtn = document.getElementById("message-clear-btn");

  async function runMessageScan(text, channel, saveHistory = true) {
    hideError(msgError);
    setLoading(msgBtn, true, activeStrings.btn_analyze || "Analyze Now");
    try {
      const res = await fetch("/api/scan-message", {
        method: "POST",
        headers: getHeaders(),
        body: JSON.stringify({
          message: text,
          channel,
          language: currentLang,
          save_history: saveHistory,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showError(msgError, data.error || "Unable to analyze message.");
        return;
      }
      lastScanResult = data;
      renderResult(msgResult, data);
    } catch (_err) {
      showError(msgError, "Network error while contacting local Flask server.");
    } finally {
      setLoading(msgBtn, false, activeStrings.btn_analyze || "Analyze Now");
    }
  }

  if (msgForm && msgInput) {
    const updateMsgCount = () => {
      if (msgCount) msgCount.textContent = `${msgInput.value.length} / 5000`;
    };
    msgInput.addEventListener("input", updateMsgCount);
    updateMsgCount();

    msgForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const text = msgInput.value.trim();
      if (!text) {
        showError(msgError, "Please paste a message to analyze.");
        return;
      }
      runMessageScan(text, msgChannel ? msgChannel.value : "general", true);
    });

    if (msgClearBtn) {
      msgClearBtn.addEventListener("click", () => {
        msgInput.value = "";
        updateMsgCount();
        hideError(msgError);
        lastScanResult = null;
      });
    }

    document.querySelectorAll("[data-sample-msg]").forEach((btn) => {
      btn.addEventListener("click", () => {
        msgInput.value = btn.getAttribute("data-sample-msg") || "";
        const ch = btn.getAttribute("data-sample-channel");
        if (msgChannel && ch) msgChannel.value = ch;
        updateMsgCount();
        hideError(msgError);
        runMessageScan(msgInput.value, msgChannel ? msgChannel.value : "general", true);
      });
    });
  }

  // -------------------------------------------------------------------------
  // URL Scanner Handler
  // -------------------------------------------------------------------------
  const urlForm = document.getElementById("url-scan-form");
  const urlInput = document.getElementById("url-input");
  const urlResult = document.getElementById("url-result-container");
  const urlError = document.getElementById("url-error");
  const urlBtn = document.getElementById("url-scan-btn");
  const urlClearBtn = document.getElementById("url-clear-btn");

  async function runUrlScan(url, saveHistory = true) {
    hideError(urlError);
    setLoading(urlBtn, true, activeStrings.btn_analyze || "Analyze Now");
    try {
      const res = await fetch("/api/scan-url", {
        method: "POST",
        headers: getHeaders(),
        body: JSON.stringify({
          url,
          language: currentLang,
          save_history: saveHistory,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showError(urlError, data.error || "Unable to inspect URL.");
        return;
      }
      lastScanResult = data;
      renderResult(urlResult, data);
    } catch (_err) {
      showError(urlError, "Network error while contacting local Flask server.");
    } finally {
      setLoading(urlBtn, false, activeStrings.btn_analyze || "Analyze Now");
    }
  }

  if (urlForm && urlInput) {
    urlForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const val = urlInput.value.trim();
      if (!val) {
        showError(urlError, "Please enter a URL to inspect.");
        return;
      }
      runUrlScan(val, true);
    });

    if (urlClearBtn) {
      urlClearBtn.addEventListener("click", () => {
        urlInput.value = "";
        hideError(urlError);
        lastScanResult = null;
      });
    }

    document.querySelectorAll("[data-sample-url]").forEach((btn) => {
      btn.addEventListener("click", () => {
        urlInput.value = btn.getAttribute("data-sample-url") || "";
        hideError(urlError);
        runUrlScan(urlInput.value, true);
      });
    });
  }

  // -------------------------------------------------------------------------
  // History Page Handlers (Filter, Delete Single, Clear All)
  // -------------------------------------------------------------------------
  const historyBody = document.getElementById("history-tbody");
  const historyEmpty = document.getElementById("history-empty-state");
  const clearAllBtn = document.getElementById("clear-history-btn");

  function updateHistoryStats(stats) {
    if (!stats) return;
    const map = {
      "stat-total-val": stats.total_scans,
      "stat-high-val": stats.high_risk,
      "stat-medium-val": stats.medium_risk,
      "stat-low-val": stats.low_risk,
    };
    Object.keys(map).forEach((id) => {
      const node = document.getElementById(id);
      if (node) node.textContent = String(map[id]);
    });
  }

  function renderHistoryRows(items) {
    if (!historyBody) return;
    clearEl(historyBody);
    if (!items || !items.length) {
      if (historyEmpty) historyEmpty.classList.remove("hidden");
      return;
    }
    if (historyEmpty) historyEmpty.classList.add("hidden");

    items.forEach((row) => {
      const tr = document.createElement("tr");
      tr.setAttribute("data-row-id", String(row.id));

      const tdType = document.createElement("td");
      tdType.appendChild(el("span", "type-badge", row.scan_type));

      const tdPreview = el("td", "preview-cell", row.preview);
      if (row.sensitive_masked) {
        tdPreview.appendChild(el("span", "masked-chip", "Masked"));
      }

      const tdScore = el("td", "", `${row.risk_score}/100`);

      const tdRisk = document.createElement("td");
      tdRisk.appendChild(el("span", `risk-badge ${row.risk_level}`, row.risk_level));

      const tdDate = el("td", "", row.created_at);

      const tdAct = document.createElement("td");
      const delBtn = el("button", "btn btn-danger btn-sm", activeStrings.btn_delete || "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        const res = await fetch(`/api/history/${encodeURIComponent(row.id)}`, {
          method: "DELETE",
          headers: getHeaders(),
        });
        if (res.ok) {
          const data = await res.json();
          tr.remove();
          updateHistoryStats(data.stats);
          if (!historyBody.children.length && historyEmpty) {
            historyEmpty.classList.remove("hidden");
          }
        }
      });
      tdAct.appendChild(delBtn);

      tr.appendChild(tdType);
      tr.appendChild(tdPreview);
      tr.appendChild(tdScore);
      tr.appendChild(tdRisk);
      tr.appendChild(tdDate);
      tr.appendChild(tdAct);
      historyBody.appendChild(tr);
    });
  }

  async function loadHistory(typeFilter, riskFilter) {
    const params = new URLSearchParams();
    if (typeFilter) params.set("type", typeFilter);
    if (riskFilter) params.set("risk", riskFilter);
    const res = await fetch(`/api/history?${params.toString()}`);
    if (!res.ok) return;
    const data = await res.json();
    renderHistoryRows(data.items);
    updateHistoryStats(data.stats);
  }

  if (historyBody) {
    document.querySelectorAll("[data-filter-type]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-type]").forEach((b) => b.classList.remove("btn-primary"));
        btn.classList.add("btn-primary");
        const t = btn.getAttribute("data-filter-type") || "";
        loadHistory(t, "");
      });
    });

    document.querySelectorAll("[data-delete-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-delete-id");
        if (!id) return;
        const res = await fetch(`/api/history/${encodeURIComponent(id)}`, {
          method: "DELETE",
          headers: getHeaders(),
        });
        if (res.ok) {
          const data = await res.json();
          const row = btn.closest("tr");
          if (row) row.remove();
          updateHistoryStats(data.stats);
          if (!historyBody.children.length && historyEmpty) {
            historyEmpty.classList.remove("hidden");
          }
        }
      });
    });

    if (clearAllBtn) {
      clearAllBtn.addEventListener("click", async () => {
        if (!window.confirm("Delete all local scan history records? This cannot be undone.")) return;
        const res = await fetch("/api/history/clear", {
          method: "DELETE",
          headers: getHeaders(),
        });
        if (res.ok) {
          const data = await res.json();
          renderHistoryRows([]);
          updateHistoryStats(data.stats);
        }
      });
    }
  }

  // -------------------------------------------------------------------------
  // Global Navbar Controls
  // -------------------------------------------------------------------------
  const langSelect = document.getElementById("language-selector");
  if (langSelect) {
    langSelect.addEventListener("change", () => switchLanguage(langSelect.value));
  }

  const mobileToggle = document.getElementById("mobile-menu-toggle");
  const navLinks = document.getElementById("primary-nav-links");
  if (mobileToggle && navLinks) {
    mobileToggle.addEventListener("click", () => {
      navLinks.classList.toggle("open");
    });
  }

  // Initialize active strings cache on page load
  fetchCurrentTranslations(currentLang);
})();
