"use strict";

const MAX_ANALYZE_LENGTH = 4096;
const MIN_PASSWORD_LENGTH = 4;
const MAX_PASSWORD_LENGTH = 1024;
const MIN_PASSPHRASE_WORDS = 3;
const MAX_PASSPHRASE_WORDS = 32;
const MAX_SEPARATOR_LENGTH = 8;

const LOWERCASE_POOL_SIZE = 26;
const UPPERCASE_POOL_SIZE = 26;
const DIGITS_POOL_SIZE = 10;
const SYMBOLS_POOL_SIZE = 32;

const MIN_RECOMMENDED_LENGTH = 8;
const STRONG_LENGTH_THRESHOLD = 12;
const MAX_LENGTH_SCORE = 30;
const MEDIUM_LENGTH_SCORE = 20;
const VARIETY_POINTS_PER_CLASS = 10;
const MAX_ENTROPY_SCORE = 30;
const ENTROPY_SCORE_DIVISOR = 4.0;

const COMMON_PASSWORD_SCORE_CAP = 10;
const COMMON_BASE_SCORE_CAP = 20;
const SEQUENTIAL_PENALTY = 15;
const REPEATED_PENALTY = 10;
const REPEATED_PATTERN_PENALTY = 10;
const OFFLINE_GUESSES_PER_SECOND = 1e10;

const LOWER_ALL = "abcdefghijklmnopqrstuvwxyz";
const UPPER_ALL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS_ALL = "0123456789";
const SAFE_SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?";
const AMBIGUOUS_SET = new Set(["0", "O", "1", "l", "I"]);

const LOWER_CLEAR = [...LOWER_ALL].filter((c) => !AMBIGUOUS_SET.has(c)).join("");
const UPPER_CLEAR = [...UPPER_ALL].filter((c) => !AMBIGUOUS_SET.has(c)).join("");
const DIGITS_CLEAR = [...DIGITS_ALL].filter((c) => !AMBIGUOUS_SET.has(c)).join("");

const COMMON_PASSWORDS = new Set(["000000", "111111", "123123", "123321", "1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890", "654321", "666666", "888888", "987654321", "abc123", "abcdef", "admin", "admin123", "administrator", "ashley", "baseball", "basketball", "batman", "charlie", "cheese", "chocolate", "coffee", "computer", "daniel", "default", "dragon", "flower", "football", "freedom", "friends", "fuckyou", "george", "ginger", "google", "guest", "hello", "hello123", "hockey", "hunter", "iloveyou", "internet", "jennifer", "jessica", "jordan", "joshua", "killer", "letmein", "liverpool", "login", "lovely", "loveme", "master", "matrix", "michael", "monkey", "mustang", "nintendo", "orange", "pass", "pass123", "pass1234", "passw0rd", "password", "password!", "password1", "password12", "password123", "password1234", "pepper", "pokemon", "princess", "purple", "qazwsx", "qwerty", "qwerty123", "qwertyuiop", "robert", "root", "secret", "shadow", "soccer", "solo", "starwars", "summer", "sunshine", "superman", "taylor", "test", "test123", "testing", "thomas", "tiger", "trustno1", "welcome", "welcome1", "welcome123", "whatever", "william", "winter", "zaq12wsx", "zxcvbnm"]);
const PASSPHRASE_WORDS = ["Acorn", "Almond", "Alpine", "Amber", "Anchor", "Anvil", "Apple", "Apricot", "Arctic", "Arrow", "Aspen", "Atlas", "Aurora", "Autumn", "Badger", "Bamboo", "Banner", "Banyan", "Basalt", "Beacon", "Beaver", "Belfry", "Berry", "Birch", "Bison", "Blaze", "Blossom", "Boulder", "Bramble", "Breeze", "Bridge", "Bronze", "Brook", "Cactus", "Cairn", "Canopy", "Canyon", "Caravan", "Caribou", "Cascade", "Castle", "Cavern", "Cedar", "Chalet", "Cinder", "Citadel", "Citron", "Clover", "Cobalt", "Cobra", "Comet", "Compass", "Condor", "Copper", "Coral", "Cougar", "Crater", "Creek", "Crest", "Cricket", "Crimson", "Crown", "Crystal", "Cypress", "Dagger", "Dahlia", "Dawn", "Delta", "Desert", "Diamond", "Dolphin", "Dragon", "Drift", "Dune", "Eagle", "Eclipse", "Elm", "Ember", "Emerald", "Estuary", "Falcon", "Fern", "Festival", "Fjord", "Flame", "Flint", "Forest", "Forge", "Fossil", "Fountain", "Foxglove", "Frost", "Galaxy", "Garden", "Garnet", "Geyser", "Glacier", "Glade", "Glimmer", "Gorge", "Granite", "Griffin", "Grove", "Harbor", "Harvest", "Hawk", "Hazel", "Heather", "Helix", "Heron", "Highland", "Hollow", "Horizon", "Husky", "Icicle", "Indigo", "Inlet", "Island", "Ivory", "Jackal", "Jade", "Jaguar", "Jasper", "Juniper", "Kestrel", "Keystone", "Kingdom", "Lagoon", "Lantern", "Larch", "Laurel", "Lava", "Leopard", "Lichen", "Lighthouse", "Lightning", "Lilac", "Linden", "Lotus", "Lumber", "Lunar", "Lynx", "Magnet", "Magnolia", "Mammoth", "Mango", "Mantis", "Maple", "Marble", "Marigold", "Marina", "Meadow", "Mercury", "Mesa", "Meteor", "Mirage", "Monarch", "Monsoon", "Moss", "Mountain", "Mulberry", "Mustang", "Nebula", "Nectar", "Nettle", "Nomad", "North", "Nutmeg", "Oasis", "Obelisk", "Obsidian", "Ocean", "Ocelot", "Olive", "Onyx", "Opal", "Orchard", "Orchid", "Oriole", "Osprey", "Otter", "Outpost", "Palace", "Panther", "Papaya", "Parrot", "Pasture", "Pebble", "Pelican", "Penguin", "Peony", "Pepper", "Peridot", "Petal", "Phoenix", "Pillar", "Pine", "Pinnacle", "Pioneer", "Planet", "Plateau", "Plover", "Plum", "Polaris", "Ponder", "Poplar", "Portal", "Prairie", "Prism", "Puffin", "Puma", "Pyramid", "Quarry", "Quartz", "Quasar", "Quiver", "Raccoon", "Radiant", "Raindrop", "Ranger", "Rapids", "Raven", "Redwood", "Reef", "Ridge", "Ripple", "River", "Robin", "Rocket", "Rowan", "Ruby", "Saffron", "Salmon", "Sanctuary", "Sapphire", "Savanna", "Scarlet", "Sequoia", "Shadow", "Shelby", "Sierra", "Silver", "Skylark", "Slate", "Snowfall", "Solstice", "Sparrow", "Spectra", "Spruce", "Starling", "Storm", "Summit", "Sunbeam", "Thunder", "Tiger", "Velvet"];

const LEETSPEAK_MAP = {
  "@": "a",
  "4": "a",
  "8": "b",
  "3": "e",
  "1": "i",
  "!": "i",
  "0": "o",
  "$": "s",
  "5": "s",
  "7": "t",
};

const BASE_SEQUENCES = [
  "0123456789",
  "abcdefghijklmnopqrstuvwxyz",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
];
const SEQUENTIAL_WINDOW_SIZE = 4;

const SEQUENTIAL_CHUNKS = (() => {
  const chunks = new Set();
  for (const seq of BASE_SEQUENCES) {
    const rev = [...seq].reverse().join("");
    for (const dir of [seq, rev]) {
      for (let i = 0; i <= dir.length - SEQUENTIAL_WINDOW_SIZE; i += 1) {
        chunks.add(dir.slice(i, i + SEQUENTIAL_WINDOW_SIZE));
      }
    }
  }
  return chunks;
})();

const REPEATED_CHAR_RE = /(.)\1{2}/;
const REPEATED_PATTERN_RE = /(.{2,4})\1{2}/;
const STRIP_EDGE_CHARS = new Set([..."0123456789!@#$%^&*()_+-=[]{}|;:,.<>?/~` "]);

const TIME_UNITS = [
  [60.0, "seconds"],
  [3600.0, "minutes"],
  [86400.0, "hours"],
  [86400.0 * 30.0, "days"],
  [86400.0 * 365.25, "months"],
  [86400.0 * 365.25 * 100.0, "years"],
];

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

function round2(num) {
  return Math.round((num + Number.EPSILON) * 100) / 100;
}

function translateLeet(str) {
  let out = "";
  for (const ch of str) {
    out += LEETSPEAK_MAP[ch] || ch;
  }
  return out;
}

function stripEdges(str) {
  let start = 0;
  let end = str.length;
  while (start < end && STRIP_EDGE_CHARS.has(str[start])) {
    start += 1;
  }
  while (end > start && STRIP_EDGE_CHARS.has(str[end - 1])) {
    end -= 1;
  }
  return str.slice(start, end);
}

function hasSequentialLower(lower) {
  if (lower.length < SEQUENTIAL_WINDOW_SIZE) {
    return false;
  }
  for (let i = 0; i <= lower.length - SEQUENTIAL_WINDOW_SIZE; i += 1) {
    if (SEQUENTIAL_CHUNKS.has(lower.slice(i, i + SEQUENTIAL_WINDOW_SIZE))) {
      return true;
    }
  }
  return false;
}

function isCommonLower(lower) {
  if (!lower) {
    return [false, false];
  }
  if (COMMON_PASSWORDS.has(lower)) {
    return [true, false];
  }
  if (COMMON_PASSWORDS.has(translateLeet(lower))) {
    return [true, false];
  }
  const stripped = stripEdges(lower);
  if (stripped.length >= 4) {
    if (COMMON_PASSWORDS.has(stripped) || COMMON_PASSWORDS.has(translateLeet(stripped))) {
      return [false, true];
    }
  }
  return [false, false];
}

function estimateCrackTime(entropyBits, shannonEntropy, isCommon) {
  if (isCommon) {
    return "Instantly (common password)";
  }
  if (entropyBits <= 0 || shannonEntropy <= 0) {
    return "Instantly";
  }
  if (entropyBits >= 100) {
    return "Centuries+";
  }
  const seconds = Math.pow(2, entropyBits) / OFFLINE_GUESSES_PER_SECOND;
  if (seconds < 1) {
    return "Instantly";
  }
  let prevDivisor = 1;
  for (const [threshold, unit] of TIME_UNITS) {
    if (seconds < threshold) {
      const value = Math.max(1, Math.round(seconds / prevDivisor));
      const label = value === 1 && unit.endsWith("s") ? unit.slice(0, -1) : unit;
      return `~${value} ${label}`;
    }
    prevDivisor = threshold;
  }
  return "Centuries+";
}

function analyzePasswordLocal(password) {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Password cannot be empty.");
  }
  if (password.length > MAX_ANALYZE_LENGTH) {
    throw new Error(`Password length exceeds maximum supported limit of ${MAX_ANALYZE_LENGTH} characters.`);
  }

  const chars = [...password];
  const length = chars.length;
  const counts = new Map();
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;

  for (const ch of chars) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
    if (ch >= "a" && ch <= "z") {
      hasLower = true;
    } else if (ch >= "A" && ch <= "Z") {
      hasUpper = true;
    } else if (ch >= "0" && ch <= "9") {
      hasDigit = true;
    } else {
      hasSymbol = true;
    }
  }

  const charTypes = {
    lowercase: hasLower,
    uppercase: hasUpper,
    digits: hasDigit,
    symbols: hasSymbol,
  };

  let poolSize = 0;
  if (hasLower) poolSize += LOWERCASE_POOL_SIZE;
  if (hasUpper) poolSize += UPPERCASE_POOL_SIZE;
  if (hasDigit) poolSize += DIGITS_POOL_SIZE;
  if (hasSymbol) poolSize += SYMBOLS_POOL_SIZE;

  const entropy = poolSize > 0 ? round2(length * Math.log2(poolSize)) : 0.0;

  let shannonEntropy = 0.0;
  if (length > 0 && counts.size > 1) {
    let bitsPerChar = 0;
    for (const count of counts.values()) {
      const p = count / length;
      bitsPerChar -= p * Math.log2(p);
    }
    shannonEntropy = round2(length * bitsPerChar);
  }

  const lower = password.toLowerCase();
  const [exactCommon, baseCommon] = isCommonLower(lower);
  const issues = [];
  const suggestions = [];

  let score = 0;
  if (length < MIN_RECOMMENDED_LENGTH) {
    issues.push("Password is too short (less than 8 characters).");
    suggestions.push("Use at least 12 characters for better security.");
    score += length * 2;
  } else if (length < STRONG_LENGTH_THRESHOLD) {
    suggestions.push("Consider using 12+ characters for extra strength.");
    score += MEDIUM_LENGTH_SCORE;
  } else {
    score += MAX_LENGTH_SCORE;
  }

  const varietyChecks = [
    [hasUpper, "No uppercase letters found.", "Add at least one uppercase letter (A-Z)."],
    [hasLower, "No lowercase letters found.", "Add at least one lowercase letter (a-z)."],
    [hasDigit, "No numbers found.", "Add at least one number (0-9)."],
    [hasSymbol, "No special symbols found.", "Add symbols like !@#$%^&* for extra strength."],
  ];
  for (const [present, issueMsg, suggestionMsg] of varietyChecks) {
    if (present) {
      score += VARIETY_POINTS_PER_CLASS;
    } else {
      issues.push(issueMsg);
      suggestions.push(suggestionMsg);
    }
  }

  score += Math.min(MAX_ENTROPY_SCORE, Math.floor(entropy / ENTROPY_SCORE_DIVISOR));

  if (exactCommon) {
    issues.push("This is a commonly used password — extremely easy to guess.");
    suggestions.push("Avoid common passwords. Use a unique, random combination.");
    score = Math.min(score, COMMON_PASSWORD_SCORE_CAP);
  } else if (baseCommon) {
    issues.push("Password is based on a commonly used word with trivial changes.");
    suggestions.push("Avoid building passwords around common words or years.");
    score = Math.min(score, COMMON_BASE_SCORE_CAP);
  }

  if (hasSequentialLower(lower)) {
    issues.push("Contains a sequential pattern (e.g. 'abcd', '1234', '4321').");
    suggestions.push("Avoid sequential characters from keyboard or alphabet.");
    score -= SEQUENTIAL_PENALTY;
  }

  if (length >= 3 && REPEATED_CHAR_RE.test(password)) {
    issues.push("Contains repeated characters (e.g. 'aaa', '111').");
    suggestions.push("Avoid repeating the same character multiple times.");
    score -= REPEATED_PENALTY;
  } else if (length >= 6 && REPEATED_PATTERN_RE.test(password)) {
    issues.push("Contains a repeated character pattern (e.g. 'ababab').");
    suggestions.push("Avoid repeating short patterns across your password.");
    score -= REPEATED_PATTERN_PENALTY;
  }

  score = Math.max(0, Math.min(100, score));

  let strength = "Very Strong";
  if (score < 20) strength = "Very Weak";
  else if (score < 40) strength = "Weak";
  else if (score < 60) strength = "Moderate";
  else if (score < 80) strength = "Strong";

  const crackTimeEstimate = estimateCrackTime(entropy, shannonEntropy, exactCommon || baseCommon);

  if (issues.length === 0) {
    suggestions.push("Great password! No issues detected.");
  }

  return {
    score,
    strength,
    entropy,
    shannon_entropy: shannonEntropy,
    crack_time_estimate: crackTimeEstimate,
    length,
    char_types: charTypes,
    issues,
    suggestions,
  };
}

function secureRandBelow(max) {
  if (max <= 0) {
    throw new Error("Upper bound must be positive.");
  }
  const cryptoObj = window.crypto || window.msCrypto;
  if (!cryptoObj || !cryptoObj.getRandomValues) {
    return Math.floor(Math.random() * max);
  }
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % max);
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    cryptoObj.getRandomValues(buf);
    value = buf[0];
  } while (value > limit);
  return value % max;
}

function secureChoice(seq) {
  return seq[secureRandBelow(seq.length)];
}

function secureShuffle(items) {
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = secureRandBelow(i + 1);
    const tmp = items[i];
    items[i] = items[j];
    items[j] = tmp;
  }
}

function generatePasswordLocal({
  length,
  use_uppercase = true,
  use_lowercase = true,
  use_digits = true,
  use_symbols = true,
  exclude_ambiguous = false,
}) {
  if (!Number.isInteger(length)) {
    throw new Error("Password length must be an integer.");
  }
  if (length < MIN_PASSWORD_LENGTH) {
    throw new Error(`Password length must be at least ${MIN_PASSWORD_LENGTH} characters.`);
  }
  if (length > MAX_PASSWORD_LENGTH) {
    throw new Error(`Password length must not exceed ${MAX_PASSWORD_LENGTH} characters.`);
  }

  const selectedSets = [];
  if (use_lowercase) selectedSets.push(exclude_ambiguous ? LOWER_CLEAR : LOWER_ALL);
  if (use_uppercase) selectedSets.push(exclude_ambiguous ? UPPER_CLEAR : UPPER_ALL);
  if (use_digits) selectedSets.push(exclude_ambiguous ? DIGITS_CLEAR : DIGITS_ALL);
  if (use_symbols) selectedSets.push(SAFE_SYMBOLS);

  if (selectedSets.length === 0) {
    throw new Error("At least one character type must be selected.");
  }

  const pool = selectedSets.join("");
  const chars = selectedSets.map((setStr) => secureChoice(setStr));
  while (chars.length < length) {
    chars.push(secureChoice(pool));
  }
  secureShuffle(chars);
  const password = chars.join("");
  return {
    password,
    analysis: analyzePasswordLocal(password),
  };
}

function generatePassphraseLocal({ num_words = 4, separator = "-", unique_words = true }) {
  if (!Number.isInteger(num_words)) {
    throw new Error("Number of words must be an integer.");
  }
  if (num_words < MIN_PASSPHRASE_WORDS) {
    throw new Error(`Use at least ${MIN_PASSPHRASE_WORDS} words for a secure passphrase.`);
  }
  if (num_words > MAX_PASSPHRASE_WORDS) {
    throw new Error(`Number of words must not exceed ${MAX_PASSPHRASE_WORDS}.`);
  }
  if (typeof separator !== "string") {
    throw new Error("Separator must be a string.");
  }
  if (separator.length > MAX_SEPARATOR_LENGTH) {
    throw new Error(`Separator length must not exceed ${MAX_SEPARATOR_LENGTH} characters.`);
  }
  for (const ch of separator) {
    const code = ch.charCodeAt(0);
    if (code < 32 || code === 127) {
      throw new Error("Separator must not contain control characters.");
    }
  }

  const chosen = [];
  if (unique_words && num_words <= PASSPHRASE_WORDS.length) {
    const seen = new Set();
    while (chosen.length < num_words) {
      const word = secureChoice(PASSPHRASE_WORDS);
      if (!seen.has(word)) {
        seen.add(word);
        chosen.push(word);
      }
    }
  } else {
    for (let i = 0; i < num_words; i += 1) {
      chosen.push(secureChoice(PASSPHRASE_WORDS));
    }
  }

  const suffix = secureRandBelow(100);
  const passphrase = `${chosen.join(separator)}${suffix}`;
  return {
    passphrase,
    analysis: analyzePasswordLocal(passphrase),
  };
}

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

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    setError(errorEl, "");
    try {
      const data = analyzePasswordLocal(pwInput.value);
      renderAnalysis(data);
    } catch (err) {
      setError(errorEl, err.message);
    }
  });
}

function initGeneratePanel() {
  const form = document.getElementById("generate-form");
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

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    setError(errorEl, "");
    try {
      const data = generatePasswordLocal({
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
    }
  });

  copyBtn.addEventListener("click", () => {
    copyText(secretEl.textContent || "", copyBtn, "Password");
  });
}

function initPassphrasePanel() {
  const form = document.getElementById("passphrase-form");
  const wordsInput = document.getElementById("phrase-words");
  const sepInput = document.getElementById("phrase-separator");
  const uniqueInput = document.getElementById("phrase-unique");
  const errorEl = document.getElementById("passphrase-error");
  const output = document.getElementById("passphrase-output");
  const secretEl = document.getElementById("generated-passphrase");
  const metaEl = document.getElementById("passphrase-meta");
  const copyBtn = document.getElementById("copy-passphrase-btn");

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    setError(errorEl, "");
    try {
      const data = generatePassphraseLocal({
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
