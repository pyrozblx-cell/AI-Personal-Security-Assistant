const form = document.querySelector("#analysis-form");
const button = document.querySelector("#submit-button");
const result = document.querySelector("#result");
const errorBox = document.querySelector("#error");

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function clearError() {
  errorBox.textContent = "";
  errorBox.hidden = true;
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

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();
  const content = document.querySelector("#content").value.trim();
  const content_type = document.querySelector("#content-type").value;
  if (!content) {
    showError("Please enter a URL or message to analyze.");
    return;
  }

  button.disabled = true;
  button.textContent = "Analyzing…";
  result.hidden = true;

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, content_type }),
    });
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

    document.querySelector("#risk").textContent = `Risk level: ${data.risk_level}`;
    document.querySelector("#score").textContent = `Heuristic score: ${data.score}/100`;
    const list = document.querySelector("#findings");
    list.replaceChildren();
    data.findings.forEach((finding) => {
      const item = document.createElement("li");
      item.textContent = finding;
      list.appendChild(item);
    });
    document.querySelector("#disclaimer").textContent = data.disclaimer;
    result.hidden = false;
  } catch (error) {
    showError(error instanceof Error ? error.message : "An unexpected error occurred.");
  } finally {
    button.disabled = false;
    button.textContent = "Analyze";
  }
});
