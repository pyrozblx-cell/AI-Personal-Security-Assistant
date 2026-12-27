const form = document.querySelector("#analysis-form");
const button = document.querySelector("#submit-button");
const clearButton = document.querySelector("#clear-button");
const contentInput = document.querySelector("#content");
const contentTypeSelect = document.querySelector("#content-type");
const charCountEl = document.querySelector("#char-count");
const result = document.querySelector("#result");
const errorBox = document.querySelector("#error");
const REQUEST_TIMEOUT_MS = 15000;

function updateCharCount() {
  if (!charCountEl || !contentInput) return;
  const len = typeof contentInput.value === "string" ? contentInput.value.length : 0;
  charCountEl.textContent = `${len.toLocaleString()} / 10,000`;
}

function showError(message, requestId) {
  const suffix = requestId ? ` (Reference ID: ${requestId})` : "";
  errorBox.textContent = `${message}${suffix}`;
  errorBox.hidden = false;
}

function clearError() {
  errorBox.textContent = "";
  errorBox.hidden = true;
}

function getRequestId(response) {
  if (!response || !response.headers || typeof response.headers.get !== "function") {
    return "";
  }
  const value = response.headers.get("x-request-id") || response.headers.get("X-Request-ID");
  return typeof value === "string" ? value.trim() : "";
}

function formatErrorDetail(detail, status) {
  if (typeof detail === "string" && detail.trim()) {
    return detail;
  }
  if (Array.isArray(detail) && detail.length > 0) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          const field = Array.isArray(item.loc)
            ? item.loc.filter((part) => part !== "body").join(".")
            : "";
          const msg = item.msg || "Invalid input";
          return field ? `${field}: ${msg}` : msg;
        }
        return "";
      })
      .filter(Boolean);
    if (messages.length > 0) {
      return `Invalid request (${status}): ${messages.join("; ")}`;
    }
  }
  return `The request could not be analyzed (HTTP ${status}).`;
}

async function parseResponseBody(response) {
  const rawText = await response.text();
  if (!rawText) return { data: null, isJson: false };
  try {
    return { data: JSON.parse(rawText), isJson: true };
  } catch {
    return { data: null, isJson: false };
  }
}

function formatModeLabel(mode) {
  if (mode === "hybrid_heuristic_ml") return "Rule checks + pattern model (hybrid_heuristic_ml)";
  if (mode === "hybrid_partial_ml") return "Rule checks + partial pattern model (hybrid_partial_ml)";
  return "Rule checks only (heuristic_only)";
}

function getRecommendedGuidance(riskLevel) {
  if (riskLevel === "high") {
    return {
      lead: "Strongly suspicious indicators detected — do not open the link or respond to this message.",
      items: [
        "Avoid clicking links, downloading attachments, or replying directly to the sender.",
        "Never share OTPs, verification codes, passwords, PINs, or payment information.",
        "If this claims to be from a real organization, verify using the official app or website you open yourself.",
        "Note: a high score indicates strong warning signs, not legal proof of fraud.",
      ],
    };
  }
  if (riskLevel === "medium") {
    return {
      lead: "Caution advised — some warning indicators need independent verification.",
      items: [
        "Review the specific warning signs listed below before taking any action.",
        "Do not click links or share sensitive details until you confirm the request through an official channel you open yourself.",
        "If you were not expecting this message or link, treat it with extra caution.",
      ],
    };
  }
  return {
    lead: "No suspicious indicators were detected by the current checks — this is NOT a safety certification.",
    items: [
      "This tool may miss new, subtle, non-English, or sophisticated attacks.",
      "Do not follow unexpected links or requests merely because the score is low.",
      "Always verify sensitive requests (logins, payments, OTPs) through independently accessed official channels.",
    ],
  };
}

function renderRecommendedAction(riskLevel) {
  const box = document.querySelector("#recommended-action");
  const leadEl = document.querySelector("#recommended-action-lead");
  const listEl = document.querySelector("#recommended-action-list");
  if (!box || !leadEl || !listEl) return;

  const guidance = getRecommendedGuidance(riskLevel);
  box.className = "action-box";
  if (riskLevel === "low" || riskLevel === "medium" || riskLevel === "high") {
    box.classList.add(`risk-${riskLevel}`);
  }
  leadEl.textContent = guidance.lead;
  listEl.replaceChildren();
  guidance.items.forEach((line) => {
    const li = document.createElement("li");
    li.textContent = line;
    listEl.appendChild(li);
  });
  box.hidden = false;
}

function createTag(text, className) {
  const tag = document.createElement("span");
  tag.className = className ? `factor-tag ${className}` : "factor-tag";
  tag.textContent = text;
  return tag;
}

function buildStatusChip(label, modelData, isEmbedded) {
  if (!modelData || typeof modelData !== "object") return null;
  const status = typeof modelData.status === "string" ? modelData.status : "unknown";
  const parts = [`${label}: ${status}`];

  if (modelData.model_version) {
    parts.push(`v=${modelData.model_version}`);
  }
  const scoreKey = isEmbedded ? "max_raw_score" : "raw_score";
  if (typeof modelData[scoreKey] === "number" && Number.isFinite(modelData[scoreKey])) {
    const scorePct = Math.round(modelData[scoreKey] * 100);
    const bandText = modelData.band ? `, ${modelData.band}` : "";
    parts.push(`score=${scorePct}/100${bandText}`);
  }
  if (isEmbedded && typeof modelData.evaluated_url_count === "number") {
    const skipped = typeof modelData.skipped_url_count === "number" ? modelData.skipped_url_count : 0;
    if (status === "disabled") {
      parts.push("rule-based link checks still run automatically");
    } else {
      parts.push(`urls=${modelData.evaluated_url_count} evaluated, ${skipped} skipped`);
    }
  }

  const chip = document.createElement("li");
  chip.className = `status-chip status-${status.replace(/[^a-z0-9_]/gi, "")}`;
  chip.textContent = parts.join(" · ");
  return chip;
}

function renderScoreSummary(data, mode, mlSignal, riskLevel) {
  const scoreEl = document.querySelector("#score");
  const breakdownEl = document.querySelector("#score-breakdown");
  const meterEl = document.querySelector("#score-meter");
  const rawScore = typeof data.score === "number" && Number.isFinite(data.score) ? data.score : 0;
  const finalScore = Math.max(0, Math.min(100, rawScore));
  const heuristicScore = typeof data.heuristic_score === "number" ? data.heuristic_score : null;
  const mlDelta = mlSignal && typeof mlSignal.ml_applied_delta === "number" ? mlSignal.ml_applied_delta : 0;
  const floorAdj = mlSignal && typeof mlSignal.floor_adjustment === "number" ? mlSignal.floor_adjustment : 0;

  if (mode === "hybrid_heuristic_ml") {
    scoreEl.textContent = `Combined risk score: ${finalScore}/100`;
  } else if (mode === "hybrid_partial_ml") {
    scoreEl.textContent = `Partial hybrid risk score: ${finalScore}/100`;
  } else {
    scoreEl.textContent = `Heuristic score: ${finalScore}/100`;
  }

  if (meterEl) {
    meterEl.style.width = `${finalScore}%`;
    meterEl.className = "score-meter";
    if (riskLevel === "low" || riskLevel === "medium" || riskLevel === "high") {
      meterEl.classList.add(`risk-${riskLevel}`);
    }
  }

  const details = [];
  if (heuristicScore !== null) {
    details.push(`Rule-check score: ${heuristicScore}/100`);
  }
  if (mlDelta > 0) {
    details.push(`Pattern-model adjustment: +${mlDelta}`);
  }
  if (floorAdj > 0) {
    details.push(`Minimum high-risk adjustment: +${floorAdj} (rule safety floor, not ML)`);
  }
  if (mode !== "heuristic_only" && mlDelta === 0) {
    details.push("Pattern-model adjustment: +0");
  }

  if (details.length > 0 && (mode !== "heuristic_only" || floorAdj > 0 || heuristicScore !== null)) {
    breakdownEl.textContent = details.join(" · ");
    breakdownEl.hidden = false;
  } else {
    breakdownEl.textContent = "";
    breakdownEl.hidden = true;
  }
}

function renderMlMetadata(data, mode, mlSignal) {
  const metaBox = document.querySelector("#analysis-meta");
  const modeEl = document.querySelector("#analysis-mode");
  const mlStatusEl = document.querySelector("#ml-overall-status");
  const versionEl = document.querySelector("#model-version");
  const chipsList = document.querySelector("#ml-statuses");
  const warningBox = document.querySelector("#embedded-url-warning");

  modeEl.textContent = `Analysis mode: ${formatModeLabel(mode)}`;
  const overallStatus = mlSignal && typeof mlSignal.status === "string" ? mlSignal.status : "disabled";
  mlStatusEl.textContent = `Optional ML status: ${overallStatus}`;

  if (typeof data.model_version === "string" && data.model_version.trim()) {
    versionEl.textContent = `Model version: ${data.model_version}`;
    versionEl.hidden = false;
  } else {
    versionEl.textContent = "";
    versionEl.hidden = true;
  }
  metaBox.hidden = false;

  chipsList.replaceChildren();
  if (mlSignal && typeof mlSignal === "object") {
    const chips = [
      buildStatusChip("URL pattern model", mlSignal.url_model, false),
      buildStatusChip("Message pattern model", mlSignal.message_model, false),
      buildStatusChip("Embedded link pattern model", mlSignal.embedded_url_model, true),
    ].filter(Boolean);
    chips.forEach((chip) => chipsList.appendChild(chip));
    chipsList.hidden = chips.length === 0;
  } else {
    chipsList.hidden = true;
  }

  if (mlSignal && typeof mlSignal.embedded_url_warning === "string" && mlSignal.embedded_url_warning.trim()) {
    warningBox.textContent = mlSignal.embedded_url_warning;
    warningBox.hidden = false;
  } else {
    warningBox.textContent = "";
    warningBox.hidden = true;
  }
}

function appendTagWithSep(header, text, className) {
  if (header.children.length > 0) {
    const sep = document.createElement("span");
    sep.className = "tag-sep";
    sep.textContent = " · ";
    header.appendChild(sep);
  }
  header.appendChild(createTag(text, className));
}

function renderFactors(factors) {
  const section = document.querySelector("#factors-section");
  const list = document.querySelector("#factors");
  list.replaceChildren();

  if (!Array.isArray(factors) || factors.length === 0) {
    section.hidden = true;
    return;
  }

  factors.forEach((factor) => {
    if (!factor || typeof factor !== "object") return;
    const item = document.createElement("li");
    item.className = "factor-item";

    const header = document.createElement("div");
    header.className = "factor-header";

    const source = factor.source === "ml" ? "ml" : "heuristic";
    const sourceLabel = source === "ml" ? "Pattern model" : "Rule check";
    appendTagWithSep(header, sourceLabel, `source-${source}`);

    if (typeof factor.severity === "string" && factor.severity.trim()) {
      appendTagWithSep(header, `${factor.severity} concern`, "");
    }

    if (factor.critical_floor === true) {
      appendTagWithSep(header, "Minimum high-risk score", "floor-tag");
    }

    if (factor.code === "ml_embedded_url_supporting") {
      appendTagWithSep(header, "Excluded from score", "excluded-tag");
    } else if (typeof factor.contribution === "number" && factor.contribution > 0) {
      const label = factor.code === "critical_floor_adjustment"
        ? `Safety floor +${factor.contribution}`
        : `+${factor.contribution} pts`;
      appendTagWithSep(header, label, factor.critical_floor ? "floor-tag" : "delta-tag");
    }

    const msg = document.createElement("p");
    msg.className = "factor-msg";
    msg.textContent = typeof factor.message === "string" ? factor.message : String(factor.code || "");

    item.appendChild(header);
    item.appendChild(msg);
    list.appendChild(item);
  });

  section.hidden = list.children.length === 0;
}

function renderThreatIntel(intel) {
  const section = document.querySelector("#threat-intel-section");
  const summaryEl = document.querySelector("#threat-intel-summary");
  const listEl = document.querySelector("#threat-intel-indicators");
  const limEl = document.querySelector("#threat-intel-limitations");
  if (!section || !summaryEl || !listEl || !limEl) return;

  listEl.replaceChildren();
  if (!intel || typeof intel !== "object" || intel.status === "disabled") {
    section.hidden = true;
    return;
  }

  const parts = [`Source: ${intel.source || "unknown"}`, `Status: ${intel.status || "unknown"}`];
  if (typeof intel.domain_age_days === "number") {
    parts.push(`Domain age: ${intel.domain_age_days} day(s)`);
  }
  if (intel.cached === true) {
    parts.push("cached");
  }
  summaryEl.textContent = `${parts.join(" · ")}${intel.summary ? " — " + intel.summary : ""}`;

  if (Array.isArray(intel.indicators)) {
    intel.indicators.forEach((ind) => {
      const item = document.createElement("li");
      item.textContent = String(ind);
      listEl.appendChild(item);
    });
  }
  limEl.textContent = typeof intel.limitations === "string" ? intel.limitations : "";
  section.hidden = false;
}

function renderResult(data) {
  const riskEl = document.querySelector("#risk");
  const riskLevel = typeof data.risk_level === "string" ? data.risk_level : "unknown";
  riskEl.textContent = `Risk level: ${riskLevel}`;
  riskEl.className = "risk-badge";
  if (riskLevel === "low" || riskLevel === "medium" || riskLevel === "high") {
    riskEl.classList.add(`risk-${riskLevel}`);
  }

  const mode = typeof data.analysis_mode === "string" ? data.analysis_mode : "heuristic_only";
  const mlSignal = data.ml_signal && typeof data.ml_signal === "object" ? data.ml_signal : null;

  renderScoreSummary(data, mode, mlSignal, riskLevel);
  renderRecommendedAction(riskLevel);
  renderMlMetadata(data, mode, mlSignal);
  renderThreatIntel(data.threat_intel);
  renderFactors(data.factors);

  const findingsList = document.querySelector("#findings");
  findingsList.replaceChildren();
  if (Array.isArray(data.findings)) {
    data.findings.forEach((finding) => {
      const item = document.createElement("li");
      item.textContent = String(finding);
      findingsList.appendChild(item);
    });
  }

  document.querySelector("#disclaimer").textContent = typeof data.disclaimer === "string" ? data.disclaimer : "";
  result.hidden = false;
}

if (contentInput && typeof contentInput.addEventListener === "function") {
  contentInput.addEventListener("input", updateCharCount);
  updateCharCount();
}

if (clearButton && typeof clearButton.addEventListener === "function") {
  clearButton.addEventListener("click", () => {
    if (contentInput) contentInput.value = "";
    clearError();
    result.hidden = true;
    updateCharCount();
    if (contentInput && typeof contentInput.focus === "function") {
      contentInput.focus();
    }
  });
}

if (typeof document.querySelectorAll === "function") {
  document.querySelectorAll(".example-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sampleType = btn.getAttribute("data-type");
      const sampleText = btn.getAttribute("data-sample");
      if (contentTypeSelect && (sampleType === "url" || sampleType === "message")) {
        contentTypeSelect.value = sampleType;
      }
      if (contentInput && typeof sampleText === "string") {
        contentInput.value = sampleText;
      }
      clearError();
      updateCharCount();
      if (contentInput && typeof contentInput.focus === "function") {
        contentInput.focus();
      }
    });
  });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();
  const content = (contentInput ? contentInput.value : "").trim();
  const content_type = contentTypeSelect ? contentTypeSelect.value : "url";
  if (!content) {
    showError("Please enter a URL or message to analyze.");
    return;
  }

  button.disabled = true;
  button.textContent = "Analyzing…";
  result.hidden = true;

  let controller = null;
  let timer = null;
  const fetchOptions = {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content, content_type }),
  };

  if (typeof AbortController !== "undefined" && typeof setTimeout === "function") {
    controller = new AbortController();
    fetchOptions.signal = controller.signal;
    timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  }

  let requestId = "";
  try {
    const response = await fetch("/api/analyze", fetchOptions);
    requestId = getRequestId(response);
    const { data, isJson } = await parseResponseBody(response);

    if (!response.ok) {
      if (isJson && data && "detail" in data) {
        throw new Error(formatErrorDetail(data.detail, response.status));
      }
      throw new Error(`Server returned an unexpected error (HTTP ${response.status}).`);
    }

    if (!isJson || !data || !Array.isArray(data.findings)) {
      throw new Error("Received an unexpected non-JSON or incomplete response from the server.");
    }

    renderResult(data);
  } catch (error) {
    if (error && error.name === "AbortError") {
      showError("The analysis request timed out. Please try again.");
    } else {
      showError(error instanceof Error ? error.message : "An unexpected error occurred.", requestId);
    }
  } finally {
    if (timer !== null && typeof clearTimeout === "function") {
      clearTimeout(timer);
    }
    button.disabled = false;
    button.textContent = "Analyze";
  }
});
