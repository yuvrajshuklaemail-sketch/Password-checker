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
  if (statusEl) {
    statusEl.textContent = "";
    window.setTimeout(() => {
      statusEl.textContent = message;
    }, 20);
  }
}

async function postJson(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    cache: "no-store",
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
  container.replaceChildren();
  if (!items || items.length === 0) {
    const li = document.createElement("li");
    li.textContent = emptyText;
    container.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    li.textContent = item;
    container.appendChild(li);
  }
}

function renderAnalysis(data) {
  const output = document.getElementById("analysis-output");
  const tier = TIER_CLASS[data.strength] || "moderate";

  const badge = document.getElementById("strength-badge");
  badge.textContent = data.strength;
  badge.className = `strength-badge tier-${tier}`;

  document.getElementById("score-value").textContent = `${data.score} / 100`;

  const bar = document.getElementById("score-bar");
  bar.setAttribute("aria-valuenow", String(data.score));
  bar.setAttribute("aria-valuetext", `${data.score} out of 100, ${data.strength}`);

  const fill = document.getElementById("score-bar-fill");
  fill.style.width = `${data.score}%`;
  fill.className = `progress-fill fill-${tier}`;

  document.getElementById("metric-length").textContent = `${data.length} chars`;
  document.getElementById("metric-entropy").textContent = `${data.entropy} bits`;
  document.getElementById("metric-shannon").textContent = `${data.shannon_entropy} bits`;
  document.getElementById("metric-crack-time").textContent = data.crack_time_estimate;

  const charList = document.getElementById("char-type-list");
  charList.replaceChildren();
  for (const [key, label] of CHAR_TYPE_LABELS) {
    const present = Boolean(data.char_types && data.char_types[key]);
    const li = document.createElement("li");
    const pill = document.createElement("span");
    pill.className = `pill ${present ? "pill-pass" : "pill-miss"}`;
    pill.textContent = present ? "PASS" : "MISS";
    const text = document.createElement("span");
    text.textContent = label;
    li.append(pill, text);
    charList.appendChild(li);
  }

  renderList(document.getElementById("issues-list"), data.issues, "No issues detected.");
  renderList(document.getElementById("suggestions-list"), data.suggestions, "None.");

  output.hidden = false;
  announce(`Password strength: ${data.strength}, score ${data.score} out of 100.`);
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
      }
    });
  }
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

function initApp() {
  initTabs();

  // Password visibility toggle
  const pwInput = document.getElementById("password-input");
  const toggleBtn = document.getElementById("toggle-visibility");
  toggleBtn.addEventListener("click", () => {
    const isHidden = pwInput.type === "password";
    pwInput.type = isHidden ? "text" : "password";
    toggleBtn.textContent = isHidden ? "Hide" : "Show";
    toggleBtn.setAttribute("aria-pressed", String(isHidden));
  });

  // Check form
  const checkForm = document.getElementById("check-form");
  const checkError = document.getElementById("check-error");
  checkForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(checkError, "");
    try {
      const data = await postJson("/api/analyze", { password: pwInput.value });
      renderAnalysis(data);
    } catch (err) {
      setError(checkError, err.message);
    }
  });

  // Sync range & number inputs
  const rangeInput = document.getElementById("gen-length");
  const numInput = document.getElementById("gen-length-number");
  const readout = document.getElementById("gen-length-readout");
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

  // Generate password form
  const genForm = document.getElementById("generate-form");
  const genError = document.getElementById("generate-error");
  const genOutput = document.getElementById("generated-output");
  const genSecret = document.getElementById("generated-password");
  const genMeta = document.getElementById("generated-meta");
  const copyPwBtn = document.getElementById("copy-password-btn");

  genForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(genError, "");
    try {
      const length = Number.parseInt(numInput.value, 10);
      const data = await postJson("/api/generate", {
        length,
        use_uppercase: document.getElementById("gen-upper").checked,
        use_lowercase: document.getElementById("gen-lower").checked,
        use_digits: document.getElementById("gen-digits").checked,
        use_symbols: document.getElementById("gen-symbols").checked,
        exclude_ambiguous: document.getElementById("gen-ambiguous").checked,
      });
      genSecret.textContent = data.password;
      genMeta.textContent = `Score: ${data.analysis.score}/100 (${data.analysis.strength}) · Crack time: ${data.analysis.crack_time_estimate}`;
      genOutput.hidden = false;
      announce(`Generated password with strength ${data.analysis.strength}.`);
    } catch (err) {
      setError(genError, err.message);
    }
  });

  copyPwBtn.addEventListener("click", () => {
    copyText(genSecret.textContent || "", copyPwBtn, "Password");
  });

  // Generate passphrase form
  const phraseForm = document.getElementById("passphrase-form");
  const phraseError = document.getElementById("passphrase-error");
  const phraseOutput = document.getElementById("passphrase-output");
  const phraseSecret = document.getElementById("generated-passphrase");
  const phraseMeta = document.getElementById("passphrase-meta");
  const copyPhraseBtn = document.getElementById("copy-passphrase-btn");

  phraseForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(phraseError, "");
    try {
      const numWords = Number.parseInt(document.getElementById("phrase-words").value, 10);
      const separator = document.getElementById("phrase-separator").value;
      const uniqueWords = document.getElementById("phrase-unique").checked;
      const data = await postJson("/api/passphrase", {
        num_words: numWords,
        separator,
        unique_words: uniqueWords,
      });
      phraseSecret.textContent = data.passphrase;
      phraseMeta.textContent = `Score: ${data.analysis.score}/100 (${data.analysis.strength}) · Crack time: ${data.analysis.crack_time_estimate}`;
      phraseOutput.hidden = false;
      announce(`Generated passphrase with strength ${data.analysis.strength}.`);
    } catch (err) {
      setError(phraseError, err.message);
    }
  });

  copyPhraseBtn.addEventListener("click", () => {
    copyText(phraseSecret.textContent || "", copyPhraseBtn, "Passphrase");
  });
}

document.addEventListener("DOMContentLoaded", initApp);
