import { DEMO_FIXTURES } from "./fixtures.js";
import { sanitizeDomainInput } from "./input.js";
import { renderSpfGraph } from "./spf-graph.js";
import { buildMarkdownSummary, renderReport } from "./report.js";

const refs = {
  form: document.getElementById("scan-form"),
  input: document.getElementById("domain-input"),
  submit: document.getElementById("scan-submit"),
  statusBar: document.getElementById("status-bar"),
  errorBanner: document.getElementById("error-banner"),
  reportRoot: document.getElementById("report-root"),
  gradeBadge: document.getElementById("grade-badge"),
  reportDomain: document.getElementById("report-domain"),
  modePill: document.getElementById("report-mode-pill"),
  reportMeta: document.getElementById("report-meta"),
  spfMeter: document.getElementById("spf-meter"),
  spfGraphWrap: document.getElementById("spf-graph-wrap"),
  spfInspector: document.getElementById("spf-inspector"),
  cardEmail: document.getElementById("card-email"),
  cardHttp: document.getElementById("card-http"),
  cardOrigin: document.getElementById("card-origin"),
  fixesList: document.getElementById("fixes-list"),
  btnCopyMd: document.getElementById("btn-copy-md"),
  btnPrint: document.getElementById("btn-print"),
  btnShare: document.getElementById("btn-share"),
};

let activeController = null;
let currentReport = null;
let currentIsDemo = false;

function setLoading(loading, message = "") {
  refs.submit.disabled = loading;
  refs.submit.textContent = loading ? "Scanning…" : "Run X-Ray →";
  refs.statusBar.textContent = message;
}

function showError(message) {
  refs.errorBanner.textContent = message;
  refs.errorBanner.hidden = false;
}

function clearError() {
  refs.errorBanner.textContent = "";
  refs.errorBanner.hidden = true;
}

function displayReport(report, isDemo) {
  currentReport = report;
  currentIsDemo = isDemo;
  renderReport(report, isDemo, refs);
  renderSpfGraph(report.dns.spf, refs.spfGraphWrap, refs.spfInspector);
  document.title = `${report.domain} (${report.score.grade}) — Mail & Edge X-Ray`;
}

async function runLiveScan(rawDomain, pushHistory = true) {
  const domain = sanitizeDomainInput(rawDomain);
  if (!domain) {
    showError("Please enter a domain name (e.g. badtrip.software).");
    return;
  }

  if (activeController) {
    activeController.abort();
  }
  activeController = new AbortController();

  clearError();
  refs.modePill.hidden = true;
  refs.modePill.textContent = "";
  setLoading(true, `Running passive DNS & HTTP/TLS X-Ray for ${domain}…`);
  refs.input.value = domain;

  if (pushHistory) {
    const nextUrl = new URL(window.location.href);
    nextUrl.searchParams.set("d", domain);
    window.history.replaceState(null, "", nextUrl);
  }

  try {
    const resp = await fetch(`./api/scan?domain=${encodeURIComponent(domain)}`, {
      signal: activeController.signal,
      headers: { Accept: "application/json" },
    });

    if (resp.status === 429) {
      showError("Rate limit exceeded — please wait a few seconds before scanning again.");
      setLoading(false, "");
      return;
    }

    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }

    if (!resp.ok) {
      showError(data?.message || `Scan failed with HTTP ${resp.status}.`);
      setLoading(false, "");
      return;
    }

    if (!data || typeof data !== "object") {
      showError("Received an unexpected non-JSON response from /api/scan.");
      setLoading(false, "");
      return;
    }

    displayReport(data, false);
    setLoading(false, `Completed scan for ${data.domain} in ${data.durationMs} ms.`);
  } catch (err) {
    if (err?.name === "AbortError") return;
    showError("Network error while contacting /api/scan.");
    setLoading(false, "");
  }
}

function loadDemoFixture(key) {
  const fixture = DEMO_FIXTURES[key];
  if (!fixture) return;
  if (activeController) {
    activeController.abort();
  }
  clearError();
  refs.input.value = fixture.domain;
  setLoading(false, `Loaded synthetic demo fixture (${fixture.domain}).`);
  displayReport(fixture, true);
}

refs.form.addEventListener("submit", (e) => {
  e.preventDefault();
  runLiveScan(refs.input.value);
});

for (const chip of document.querySelectorAll("[data-live-domain]")) {
  chip.addEventListener("click", () => {
    const domain = chip.getAttribute("data-live-domain");
    if (domain) runLiveScan(domain);
  });
}

for (const chip of document.querySelectorAll("[data-fixture]")) {
  chip.addEventListener("click", () => {
    const key = chip.getAttribute("data-fixture");
    if (key) loadDemoFixture(key);
  });
}

refs.btnCopyMd.addEventListener("click", async () => {
  if (!currentReport) return;
  try {
    await navigator.clipboard.writeText(buildMarkdownSummary(currentReport));
    refs.btnCopyMd.textContent = "Copied Markdown!";
    setTimeout(() => {
      refs.btnCopyMd.textContent = "Copy Markdown Summary";
    }, 1500);
  } catch {
    showError("Clipboard write failed.");
  }
});

refs.btnPrint.addEventListener("click", () => {
  window.print();
});

refs.btnShare.addEventListener("click", async () => {
  if (!currentReport) return;
  if (currentIsDemo) {
    refs.statusBar.textContent = "Synthetic demo fixtures use .test domains; share links work for live domains.";
    return;
  }
  const shareUrl = new URL(window.location.href);
  shareUrl.searchParams.set("d", currentReport.domain);
  try {
    await navigator.clipboard.writeText(shareUrl.toString());
    refs.btnShare.textContent = "Link Copied!";
    setTimeout(() => {
      refs.btnShare.textContent = "Share Link";
    }, 1500);
  } catch {
    showError("Clipboard write failed.");
  }
});

const initialDomain = new URLSearchParams(window.location.search).get("d");
if (initialDomain && initialDomain.trim()) {
  runLiveScan(initialDomain, false);
}
