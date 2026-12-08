import { groupTokenSpans } from "./token-groups.js";

const byId = (id) => document.getElementById(id);
const editors = byId("editors");
const modelSelect = byId("model");
const policySelect = byId("policy");
const messageSelect = byId("message-select");
const corpusSelect = byId("corpus");
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
const number = new Intl.NumberFormat();
const roles = ["User", "System", "Assistant", "Tool"];
const sample = "Summarize this support ticket in one sentence.\n\nMy order arrived yesterday, but the charger was missing. Could you send a replacement? 🔌";
const verdictLabels = { allow: "Allow", warn: "Warn", sanitize: "Sanitize", block: "Block" };
const verdictRank = { allow: 0, warn: 1, sanitize: 2, block: 3 };

let config;
let mode = "text";
let view = "highlights";
let messages = [{ role: "User", text: sample }];
let currentResult;
let selected = 0;
let timer;
let request;
let sequence = 0;

function element(name, className, text) {
  const node = document.createElement(name);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function activeMessages() {
  return mode === "text" ? messages.slice(0, 1) : messages;
}

function status(label, state) {
  byId("status").dataset.state = state;
  byId("status-text").textContent = label;
}

function showError(message) {
  const node = byId("error");
  node.textContent = message;
  node.hidden = !message;
}

function updateByteCount() {
  const bytes = activeMessages().reduce((total, message) => total + encoder.encode(message.text).length, 0);
  byId("input-bytes").textContent = `${number.format(bytes)} ${bytes === 1 ? "byte" : "bytes"}`;
  return bytes;
}

function renderEditors(focusIndex = -1) {
  const isChat = mode === "chat";
  editors.replaceChildren();
  activeMessages().forEach((message, index) => {
    const wrapper = element("div", "editor");
    const textarea = element("textarea", isChat ? "" : "plain");
    textarea.id = `prompt-${index}`;
    textarea.spellcheck = false;
    textarea.rows = isChat ? 3 : 8;
    textarea.value = message.text;
    textarea.placeholder = isChat ? "Enter a message…" : "Type or paste text…";
    textarea.setAttribute("aria-label", isChat ? `Message ${index + 1} text` : "Input text");
    textarea.addEventListener("input", () => {
      message.text = textarea.value;
      corpusSelect.value = "";
      schedule();
    });
    if (isChat) {
      wrapper.classList.add("chat-editor");
      const header = element("div", "message-header");
      const role = element("select");
      role.id = `role-${index}`;
      const label = element("label", "", `Message ${index + 1}`);
      label.htmlFor = role.id;
      for (const name of roles) role.add(new Option(name, name));
      role.value = message.role;
      role.addEventListener("change", () => {
        message.role = role.value;
        renderResult();
      });
      header.append(label, role);
      if (messages.length > 1) {
        const remove = element("button", "text-button", "Remove");
        remove.type = "button";
        remove.setAttribute("aria-label", `Remove message ${index + 1}`);
        remove.addEventListener("click", () => {
          messages.splice(index, 1);
          selected = Math.min(selected, messages.length - 1);
          renderEditors(Math.min(index, messages.length - 1));
          schedule();
        });
        header.append(remove);
      }
      wrapper.append(header);
    }
    wrapper.append(textarea);
    editors.append(wrapper);
    if (focusIndex === index) textarea.focus();
  });
  byId("editor-label").textContent = isChat ? "Messages" : "Input text";
  byId("add-message").hidden = !isChat;
  byId("add-message").disabled = !config || messages.length >= config.max_messages;
  byId("chat-hint").hidden = !isChat;
  updateByteCount();
}

function setMode(nextMode) {
  if (mode === nextMode) return;
  mode = nextMode;
  selected = 0;
  currentResult = undefined;
  byId("mode-text").setAttribute("aria-pressed", String(mode === "text"));
  byId("mode-chat").setAttribute("aria-pressed", String(mode === "chat"));
  renderEditors();
  renderResult();
  schedule();
}

function readPolicyDraft() {
  const name = byId("policy-name").value.trim();
  if (!name) throw new Error("Enter a name for the custom policy.");
  const limitInput = byId("policy-token-limit");
  if (!limitInput.validity.valid) throw new Error("Enter a token limit between 1 and 65,536.");

  const rules = Array.from(byId("policy-rules").querySelectorAll(".rule-editor"), (row, index) => {
    const pattern = row.querySelector(".rule-pattern").value;
    const action = row.querySelector(".rule-action").value;
    if (!pattern) throw new Error(`Enter a pattern for rule ${index + 1}.`);
    return {
      category: row.querySelector(".rule-category").value,
      pattern,
      is_regex: row.querySelector(".rule-match").value === "regex",
      action,
      replacement: action === "sanitize" ? row.querySelector(".rule-replacement").value : null,
    };
  });

  return {
    name,
    max_tokens: limitInput.value === "" ? null : limitInput.valueAsNumber,
    builtin_rules: byId("policy-builtins").checked,
    rules,
  };
}

function refreshRuleNumbers() {
  const rows = byId("policy-rules").querySelectorAll(".rule-editor");
  rows.forEach((row, index) => {
    row.querySelector("legend").textContent = `Rule ${index + 1}`;
    row.querySelector(".remove-rule").setAttribute("aria-label", `Remove rule ${index + 1}`);
  });
  byId("add-rule").disabled = rows.length >= config.max_policy_rules;
}

function addPolicyRule() {
  if (!config || byId("add-rule").disabled) return;
  const row = byId("policy-rule-template").content.firstElementChild.cloneNode(true);
  const categories = row.querySelector(".rule-category");
  for (const category of config.policy_categories) {
    categories.add(new Option(category.label, category.id));
  }
  categories.value = "override";

  const action = row.querySelector(".rule-action");
  action.addEventListener("change", () => {
    row.querySelector(".rule-replacement-field").hidden = action.value !== "sanitize";
  });
  row.querySelector(".remove-rule").addEventListener("click", () => {
    row.remove();
    refreshRuleNumbers();
    byId("add-rule").focus();
    schedule(true);
  });
  byId("policy-rules").append(row);
  refreshRuleNumbers();
  categories.focus();
  schedule();
}

function updatePolicyView() {
  byId("policy-builder").hidden = policySelect.value !== "custom";
  schedule(true);
}

async function downloadPolicy() {
  const button = byId("export-policy");
  const message = byId("policy-export-status");
  button.disabled = true;
  message.textContent = "";
  try {
    const response = await fetch("/api/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(readPolicyDraft()),
    });
    const config = await response.json();
    if (!response.ok) throw new Error(config.error || "Policy export failed.");
    const json = JSON.stringify(config, null, 2) + "\n";
    const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
    const link = element("a");
    link.href = url;
    link.download = "tokenpolicy-policy.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    message.textContent = "Policy JSON downloaded.";
  } catch (error) {
    message.textContent = error.message || "Policy export failed.";
  } finally {
    button.disabled = false;
  }
}

function schedule(immediate = false) {
  clearTimeout(timer);
  request?.abort();
  const id = ++sequence;
  const bytes = updateByteCount();
  showError("");
  if (!config) return;

  if (bytes > config.max_text_bytes) {
    currentResult = undefined;
    renderResult();
    showError(`Keep the total input under ${number.format(config.max_text_bytes)} UTF-8 bytes.`);
    status("Input too large", "error");
    return;
  }
  if (bytes === 0) {
    currentResult = undefined;
    renderResult();
    status("Ready", "ready");
    return;
  }

  let draft;
  if (policySelect.value === "custom") {
    try {
      draft = readPolicyDraft();
    } catch (error) {
      currentResult = undefined;
      renderResult();
      showError(error.message);
      status("Policy incomplete", "error");
      return;
    }
  }
  status("Analyzing", "loading");
  byId("copy").disabled = true;
  timer = setTimeout(() => analyze(id, draft), immediate ? 0 : 260);
}

async function analyze(id, draft) {
  const controller = new AbortController();
  request = controller;
  const texts = activeMessages().map((message) => message.text);
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: Number(modelSelect.value), policy: policySelect.value, custom_policy: draft, messages: texts }),
      signal: controller.signal,
    });
    if (!response.ok) {
      const failure = await response.json().catch(() => ({}));
      throw new Error(failure.error || "The playground could not analyze the prompt.");
    }
    const analyses = await response.json();
    if (id !== sequence) return;
    currentResult = { id, texts, analyses };
    renderResult();
    status("Up to date", "ready");
  } catch (error) {
    if (id !== sequence || controller.signal.aborted) return;
    currentResult = undefined;
    renderResult();
    showError(error.message || "The playground server could not be reached.");
    status("Analysis failed", "error");
  }
}

function renderResult() {
  const result = currentResult;
  const verdictNode = byId("verdict");
  const picker = byId("message-picker");
  picker.hidden = !result || result.analyses.length < 2;

  if (!result) {
    byId("total-tokens").textContent = "—";
    byId("total-bytes").textContent = "—";
    verdictNode.textContent = "—";
    delete verdictNode.dataset.verdict;
    byId("copy").disabled = true;
    renderMessage();
    return;
  }

  let tokens = 0;
  let bytes = 0;
  let verdict = "allow";
  for (const message of result.analyses) {
    tokens += message.token_count;
    bytes += message.byte_count;
    if (verdictRank[message.verdict] > verdictRank[verdict]) verdict = message.verdict;
  }
  byId("total-tokens").textContent = number.format(tokens);
  byId("total-bytes").textContent = number.format(bytes);
  verdictNode.textContent = verdictLabels[verdict];
  verdictNode.dataset.verdict = verdict;

  selected = Math.min(selected, result.analyses.length - 1);
  messageSelect.replaceChildren(...result.analyses.map((_, index) =>
    new Option(`${messages[index]?.role || "Message"} ${index + 1}`, String(index))
  ));
  messageSelect.value = String(selected);
  renderMessage();
}

function visibleWhitespace(text) {
  return byId("whitespace").checked
    ? text.replaceAll(" ", "·").replaceAll("\t", "⇥").replaceAll("\n", "↵\n")
    : text;
}

function renderHighlights(container, text, tokens) {
  const ids = byId("token-ids");
  const details = byId("token-selection");
  const bytes = encoder.encode(text);
  const groups = groupTokenSpans(text, tokens);
  const groupByToken = new Map();
  const groupNodes = [];
  const chips = [];
  let selectedGroup;
  let activeGroup;
  let end = 0;
  const idle = "Select an ID to highlight its text.";
  container.replaceChildren();
  ids.replaceChildren();
  details.textContent = idle;

  function activate(index) {
    if (activeGroup !== undefined) {
      delete groupNodes[activeGroup].dataset.active;
      for (const tokenIndex of groups[activeGroup].indices) {
        delete chips[tokenIndex].dataset.active;
      }
    }
    activeGroup = index;
    details.textContent = idle;
    if (index !== undefined) {
      const group = groups[index];
      groupNodes[index].dataset.active = "true";
      for (const tokenIndex of group.indices) chips[tokenIndex].dataset.active = "true";
      const count = group.indices.length;
      details.textContent = `${count} ${count === 1 ? "token" : "tokens"} · text bytes ${group.start}–${group.end}`;
    }
  }

  function select(index) {
    if (selectedGroup !== undefined) {
      for (const tokenIndex of groups[selectedGroup].indices) chips[tokenIndex].setAttribute("aria-pressed", "false");
    }
    selectedGroup = index === selectedGroup ? undefined : index;
    if (selectedGroup !== undefined) {
      for (const tokenIndex of groups[selectedGroup].indices) chips[tokenIndex].setAttribute("aria-pressed", "true");
    }
    activate(selectedGroup);
  }

  for (const [index, group] of groups.entries()) {
    if (group.start > end) {
      container.append(visibleWhitespace(decoder.decode(bytes.slice(end, group.start))));
    }
    const span = element("span", `token tone-${index % 6}`,
      visibleWhitespace(decoder.decode(bytes.slice(group.start, group.end))));
    span.title = `Token IDs ${group.indices.map((tokenIndex) => tokens[tokenIndex].id).join(", ")} · text bytes ${group.start}–${group.end}`;
    for (const tokenIndex of group.indices) groupByToken.set(tokenIndex, index);
    span.addEventListener("pointerenter", () => activate(index));
    span.addEventListener("pointerleave", () => activate(selectedGroup));
    span.addEventListener("click", () => select(index));
    groupNodes.push(span);
    container.append(span);
    end = group.end;
  }
  if (end < bytes.length) container.append(visibleWhitespace(decoder.decode(bytes.slice(end))));
  if (text.length === 0) container.append(element("span", "muted", "This message is empty."));

  for (const [index, token] of tokens.entries()) {
    const group = groupByToken.get(index);
    const chip = element("button", "token-id", token.id);
    chip.type = "button";
    chip.tabIndex = index === 0 ? 0 : -1;
    chip.setAttribute("aria-label", `Token ${index + 1}, ID ${token.id}, bytes ${token.start} through ${token.end}`);
    chip.setAttribute("aria-pressed", "false");
    chip.addEventListener("pointerenter", () => activate(group));
    chip.addEventListener("pointerleave", () => activate(selectedGroup));
    chip.addEventListener("focus", () => {
      const previous = chips.find((item) => item.tabIndex === 0);
      if (previous) previous.tabIndex = -1;
      chip.tabIndex = 0;
      activate(group);
    });
    chip.addEventListener("blur", () => activate(selectedGroup));
    chip.addEventListener("click", () => {
      select(group);
      if (group !== undefined) groupNodes[group].scrollIntoView({ block: "nearest" });
    });
    chip.addEventListener("keydown", (event) => {
      const next = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: tokens.length - 1 }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      chips[Math.max(0, Math.min(next, tokens.length - 1))].focus();
    });
    chips.push(chip);
    ids.append(chip);
  }
}

function renderTable(container, tokens) {
  const table = element("table");
  table.setAttribute("aria-label", "Token IDs, pieces, and byte spans");
  const header = table.createTHead().insertRow();
  for (const name of ["ID", "Token piece", "Byte span"]) {
    const item = element("th", "", name);
    item.scope = "col";
    header.append(item);
  }

  const body = table.createTBody();
  for (const token of tokens) {
    const row = body.insertRow();
    for (const value of [token.id, JSON.stringify(token.text), `${token.start}–${token.end}`]) {
      row.insertCell().textContent = value;
    }
  }
  if (tokens.length === 0) {
    const cell = body.insertRow().insertCell();
    cell.colSpan = 3;
    cell.textContent = "No tokens to display.";
  }
  container.replaceChildren(table);
}

function renderMessage() {
  const analysis = currentResult?.analyses[selected];
  const highlights = byId("highlights");
  const table = byId("token-table");
  const findings = byId("findings");
  const sanitization = byId("sanitized");
  const note = byId("token-note");
  const showHighlights = view === "highlights" || !analysis;

  highlights.hidden = !showHighlights;
  table.hidden = showHighlights;
  byId("linked-tokens").hidden = !showHighlights || !analysis?.tokens.length;
  byId("whitespace-control").hidden = !showHighlights;
  byId("copy").disabled = !analysis || currentResult.id !== sequence
    || analysis.tokens.length === 0 || analysis.token_count > analysis.tokens.length;
  sanitization.hidden = analysis?.sanitized_text == null;
  byId("sanitized-text").textContent = analysis?.sanitized_text || "";
  note.hidden = !analysis || analysis.token_count === analysis.tokens.length;
  note.textContent = note.hidden ? "" : `Showing the first ${number.format(analysis.tokens.length)} tokens. The total includes all tokens.`;

  if (!analysis) {
    highlights.replaceChildren(element("span", "muted", "Enter text to see its token boundaries."));
    table.replaceChildren();
    findings.textContent = "Run an analysis to see the policy decision.";
    return;
  }
  if (showHighlights) {
    renderHighlights(highlights, currentResult.texts[selected], analysis.tokens);
  } else {
    renderTable(table, analysis.tokens);
  }

  findings.replaceChildren();
  if (analysis.findings.length === 0) {
    findings.textContent = "No policy findings for this message.";
  }
  for (const finding of analysis.findings) {
    const item = element("p", "finding");
    const ruleName = element("strong", "", finding.rule_id);
    if (finding.rule_id.startsWith("category.")) {
      const id = finding.rule_id.split(".")[1];
      const category = config?.policy_categories.find((entry) => entry.id === id);
      if (category) ruleName.append(element("span", "finding-category", category.label));
    }
    item.append(ruleName, element("span", "", `${verdictLabels[finding.action] || finding.action} · ${finding.message}`));
    findings.append(item);
  }
}

function setView(nextView) {
  view = nextView;
  byId("view-highlights").setAttribute("aria-pressed", String(view === "highlights"));
  byId("view-table").setAttribute("aria-pressed", String(view === "table"));
  renderMessage();
}

async function start() {
  renderEditors();
  if (/Mac|iPhone|iPad/.test(navigator.platform)) byId("shortcut").textContent = "⌘ ↵";
  try {
    const response = await fetch("/api/config");
    if (!response.ok) throw new Error("Could not load the tokenizers.");
    config = await response.json();
    modelSelect.replaceChildren(...config.models.map((name, index) => new Option(name, String(index))));
    if (config.corpus?.length) {
      for (const [index, prompt] of config.corpus.entries()) {
        const snippet = Array.from(prompt.text.trim().replace(/\s+/g, " "));
        const description = snippet.length > 74 ? `${snippet.slice(0, 74).join("")}…` : snippet.join("");
        const option = new Option(`${prompt.label} · ${description}`, String(index));
        option.title = prompt.text;
        corpusSelect.add(option);
      }
      byId("corpus-picker").hidden = false;
    }
    for (const control of [modelSelect, policySelect, byId("analyze"), byId("open-policy")]) control.disabled = false;
    byId("add-message").disabled = false;
    schedule(true);
  } catch (error) {
    showError(error.message || "Could not connect to TokenPolicy.");
    status("Unavailable", "error");
  }
}

byId("mode-text").addEventListener("click", () => setMode("text"));
byId("mode-chat").addEventListener("click", () => setMode("chat"));
corpusSelect.addEventListener("change", () => {
  if (!corpusSelect.value) return;
  const prompt = config?.corpus?.[Number(corpusSelect.value)];
  if (!prompt) return;
  const index = mode === "chat" ? selected : 0;
  messages[index].text = prompt.text;
  renderEditors();
  schedule(true);
});
byId("sample").addEventListener("click", () => {
  corpusSelect.value = "";
  messages[0].text = sample;
  renderEditors();
  schedule(true);
});
byId("clear").addEventListener("click", () => {
  corpusSelect.value = "";
  for (const message of activeMessages()) message.text = "";
  renderEditors(0);
  schedule();
});
byId("add-message").addEventListener("click", () => {
  if (!config || messages.length >= config.max_messages) return;
  messages.push({ role: "User", text: "" });
  renderEditors(messages.length - 1);
  schedule();
});
byId("analyze").addEventListener("click", () => schedule(true));
modelSelect.addEventListener("change", () => schedule(true));
policySelect.addEventListener("change", updatePolicyView);
byId("open-policy").addEventListener("click", () => {
  policySelect.value = "custom";
  updatePolicyView();
  byId("policy-name").focus();
});
byId("add-rule").addEventListener("click", addPolicyRule);
byId("export-policy").addEventListener("click", downloadPolicy);
byId("policy-builder").addEventListener("input", () => schedule());
byId("policy-builder").addEventListener("change", () => schedule());
messageSelect.addEventListener("change", () => {
  selected = Number(messageSelect.value);
  renderMessage();
});
byId("view-highlights").addEventListener("click", () => setView("highlights"));
byId("view-table").addEventListener("click", () => setView("table"));
byId("whitespace").addEventListener("change", renderMessage);
byId("copy").addEventListener("click", async () => {
  const tokens = currentResult?.analyses[selected].tokens;
  if (!tokens?.length) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(tokens.map((token) => token.id)));
    byId("announcements").textContent = "Token IDs copied.";
  } catch {
    byId("announcements").textContent = "Clipboard unavailable. Select IDs in the token table.";
  }
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    schedule(true);
  }
});
start();
