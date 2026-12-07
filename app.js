"use strict";

const CHAR_TYPE_LABELS = [
  ["lowercase", "Lowercase (a-z)"],
  ["uppercase", "Uppercase (A-Z)"],
  ["digits", "Digits (0-9)"],
  ["symbols", "Symbols (!@#...)"],
];

const TIER_CLASS = {
  "Very Weak": "very-weak",
  "Weak": "weak",
  "Moderate": "moderate",
  "Strong": "strong",
  "Very Strong": "very-strong",
};

function announce(message) {
  const statusEl = document.getElementById("sr-status");
  if (!statusEl) {
    return;
  }
  statusEl.textContent = "";
  window.setTimeout(() => {
    statusEl.textContent = message;
  }, 20);
}

async function postJson(url, payload, signal) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    cache: "no-store",
    signal,
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }
  return data;
}

function setError(el, message) {
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.hidden = false;
}

function renderList(container, items, emptyText) {
  const fragment = document.createDocumentFragment();
  const entries = items && items.length > 0 ? items : [emptyText];
  for (const item of entries) {
    const li = document.createElement("li");
    li.textContent = item;
    fragment.appendChild(li);
  }
  container.replaceChildren(fragment);
}

async function copyText(text, button, label) {
  try {
    await navigator.clipboard.writeText(text);
    const original = button.textContent;
    button.textContent = "Copied";
    announce(`${label} copied to clipboard.`);
    window.setTimeout(() => {
      button.textContent = original;
    }, 1500);
  } catch {
    announce(`Unable to copy ${label} automatically. Please copy manually.`);
  }
}

function initTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  function activateTab(selectedTab) {
    for (const tab of tabs) {
      const isSelected = tab === selectedTab;
      tab.setAttribute("aria-selected", String(isSelected));
      tab.tabIndex = isSelected ? 0 : -1;
    }
    for (const panel of panels) {
      panel.hidden = panel.id !== selectedTab.getAttribute("aria-controls");
    }
    selectedTab.focus();
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (event) => {
      const idx = tabs.indexOf(tab);
      if (event.key === "ArrowRight") {
        event.preventDefault();
        activateTab(tabs[(idx + 1) % tabs.length]);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        activateTab(tabs[(idx - 1 + tabs.length) % tabs.length]);
      } else if (event.key === "Home") {
        event.preventDefault();
        activateTab(tabs[0]);
      } else if (event.key === "End") {
        event.preventDefault();
        activateTab(tabs[tabs.length - 1]);
      }
    });
  }
}

function initCheckPanel() {
  const form = document.getElementById("check-form");
  const pwInput = document.getElementById("password-input");
  const toggleBtn = document.getElementById("toggle-visibility");
  const errorEl = document.getElementById("check-error");
  const output = document.getElementById("analysis-output");
  const badge = document.getElementById("strength-badge");
  const scoreValue = document.getElementById("score-value");
  const scoreBar = document.getElementById("score-bar");
  const scoreBarFill = document.getElementById("score-bar-fill");
  const metricLength = document.getElementById("metric-length");
  const metricEntropy = document.getElementById("metric-entropy");
  const metricShannon = document.getElementById("metric-shannon");
  const metricCrackTime = document.getElementById("metric-crack-time");
  const charList = document.getElementById("char-type-list");
  const issuesList = document.getElementById("issues-list");
  const suggestionsList = document.getElementById("suggestions-list");

  let activeController = null;

  toggleBtn.addEventListener("click", () => {
    const isHidden = pwInput.type === "password";
    pwInput.type = isHidden ? "text" : "password";
    toggleBtn.textContent = isHidden ? "Hide" : "Show";
    toggleBtn.setAttribute("aria-pressed", String(isHidden));
  });

  function renderAnalysis(data) {
    const tier = TIER_CLASS[data.strength] || "moderate";
    badge.textContent = data.strength;
    badge.className = `strength-badge tier-${tier}`;
    scoreValue.textContent = `${data.score} / 100`;

    scoreBar.setAttribute("aria-valuenow", String(data.score));
    scoreBar.setAttribute("aria-valuetext", `${data.score} out of 100, ${data.strength}`);
    scoreBarFill.style.width = `${data.score}%`;
    scoreBarFill.className = `progress-fill fill-${tier}`;

    metricLength.textContent = `${data.length} chars`;
    metricEntropy.textContent = `${data.entropy} bits`;
    metricShannon.textContent = `${data.shannon_entropy} bits`;
    metricCrackTime.textContent = data.crack_time_estimate;

    const fragment = document.createDocumentFragment();
    for (const [key, label] of CHAR_TYPE_LABELS) {
      const present = Boolean(data.char_types && data.char_types[key]);
      const li = document.createElement("li");
      const pill = document.createElement("span");
      pill.className = `pill ${present ? "pill-pass" : "pill-miss"}`;
      pill.textContent = present ? "PASS" : "MISS";
      const text = document.createElement("span");
      text.textContent = label;
      li.append(pill, text);
      fragment.appendChild(li);
    }
    charList.replaceChildren(fragment);

    renderList(issuesList, data.issues, "No issues detected.");
    renderList(suggestionsList, data.suggestions, "None.");

    output.hidden = false;
    announce(`Password strength: ${data.strength}, score ${data.score} out of 100.`);
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(errorEl, "");
    if (activeController) {
      activeController.abort();
    }
    activeController = new AbortController();
    form.setAttribute("aria-busy", "true");
    try {
      const data = await postJson("/api/analyze", { password: pwInput.value }, activeController.signal);
      renderAnalysis(data);
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(errorEl, err.message);
      }
    } finally {
      form.removeAttribute("aria-busy");
    }
  });
}

function initGeneratePanel() {
  const form = document.getElementById("generate-form");
  const submitBtn = form.querySelector('button[type="submit"]');
  const rangeInput = document.getElementById("gen-length");
  const numInput = document.getElementById("gen-length-number");
  const readout = document.getElementById("gen-length-readout");
  const errorEl = document.getElementById("generate-error");
  const output = document.getElementById("generated-output");
  const secretEl = document.getElementById("generated-password");
  const metaEl = document.getElementById("generated-meta");
  const copyBtn = document.getElementById("copy-password-btn");

  rangeInput.addEventListener("input", () => {
    numInput.value = rangeInput.value;
    readout.textContent = rangeInput.value;
  });

  numInput.addEventListener("input", () => {
    const parsed = Number.parseInt(numInput.value, 10);
    if (!Number.isNaN(parsed)) {
      rangeInput.value = String(Math.min(64, Math.max(4, parsed)));
      readout.textContent = String(parsed);
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(errorEl, "");
    submitBtn.disabled = true;
    form.setAttribute("aria-busy", "true");
    try {
      const data = await postJson("/api/generate", {
        length: Number.parseInt(numInput.value, 10),
        use_uppercase: document.getElementById("gen-upper").checked,
        use_lowercase: document.getElementById("gen-lower").checked,
        use_digits: document.getElementById("gen-digits").checked,
        use_symbols: document.getElementById("gen-symbols").checked,
        exclude_ambiguous: document.getElementById("gen-ambiguous").checked,
      });
      secretEl.textContent = data.password;
      metaEl.textContent = `Score: ${data.analysis.score}/100 (${data.analysis.strength}) · Crack time: ${data.analysis.crack_time_estimate}`;
      output.hidden = false;
      announce(`Generated password with strength ${data.analysis.strength}.`);
    } catch (err) {
      setError(errorEl, err.message);
    } finally {
      submitBtn.disabled = false;
      form.removeAttribute("aria-busy");
    }
  });

  copyBtn.addEventListener("click", () => {
    copyText(secretEl.textContent || "", copyBtn, "Password");
  });
}

function initPassphrasePanel() {
  const form = document.getElementById("passphrase-form");
  const submitBtn = form.querySelector('button[type="submit"]');
  const wordsInput = document.getElementById("phrase-words");
  const sepInput = document.getElementById("phrase-separator");
  const uniqueInput = document.getElementById("phrase-unique");
  const errorEl = document.getElementById("passphrase-error");
  const output = document.getElementById("passphrase-output");
  const secretEl = document.getElementById("generated-passphrase");
  const metaEl = document.getElementById("passphrase-meta");
  const copyBtn = document.getElementById("copy-passphrase-btn");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(errorEl, "");
    submitBtn.disabled = true;
    form.setAttribute("aria-busy", "true");
    try {
      const data = await postJson("/api/passphrase", {
        num_words: Number.parseInt(wordsInput.value, 10),
        separator: sepInput.value,
        unique_words: uniqueInput.checked,
      });
      secretEl.textContent = data.passphrase;
      metaEl.textContent = `Score: ${data.analysis.score}/100 (${data.analysis.strength}) · Crack time: ${data.analysis.crack_time_estimate}`;
      output.hidden = false;
      announce(`Generated passphrase with strength ${data.analysis.strength}.`);
    } catch (err) {
      setError(errorEl, err.message);
    } finally {
      submitBtn.disabled = false;
      form.removeAttribute("aria-busy");
    }
  });

  copyBtn.addEventListener("click", () => {
    copyText(secretEl.textContent || "", copyBtn, "Passphrase");
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  initCheckPanel();
  initGeneratePanel();
  initPassphrasePanel();
});
