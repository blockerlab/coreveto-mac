// SPDX-License-Identifier: Apache-2.0
// CoreVeto interactive uBlock-style visual element picker (Shadow DOM overlay).
// Zero DOM footprint until invoked via `{ type: "cg_start_picker" }`.

"use strict";

(function () {
  if (window.top !== window) return;

  const HOST_ID = "coreveto-element-picker-host";
  const PREVIEW_STYLE_ID = "coreveto-picker-preview";
  const FORBIDDEN_SELECTORS = new Set(["*", "html", "body", "head", ":root"]);

  let active = false;
  let frozen = false;
  let baseElement = null;
  let selectedElement = null;
  let ancestorChain = [];
  let currentDepth = 0;
  let currentSelector = "";
  let previewEnabled = false;
  let shadowHost = null;
  let shadowRoot = null;
  let highlightEl = null;
  let tooltipEl = null;
  let panelEl = null;

  function currentHost() {
    const raw = (location.hostname || "").toLowerCase();
    return raw.startsWith("www.") && raw.slice(4).includes(".") ? raw.slice(4) : raw;
  }

  function escapeCSS(ident) {
    if (typeof CSS !== "undefined" && CSS.escape) {
      return CSS.escape(ident);
    }
    return String(ident).replace(/([^a-zA-Z0-9_-])/g, "\\$1");
  }

  function isPickerNode(node) {
    if (!node) return false;
    if (node === shadowHost) return true;
    return Boolean(shadowHost && shadowHost.contains && shadowHost.contains(node));
  }

  function isForbiddenSelector(sel) {
    const clean = String(sel || "").trim().toLowerCase();
    if (!clean || clean.length > 500) return true;
    if (clean.includes("{") || clean.includes("}") || clean.includes(";")) return true;
    return FORBIDDEN_SELECTORS.has(clean);
  }

  function countMatches(selector) {
    if (isForbiddenSelector(selector)) return -1;
    try {
      return document.querySelectorAll(selector).length;
    } catch (_err) {
      return -1;
    }
  }

  function buildAncestorChain(el) {
    const chain = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement) {
      chain.push(cur);
      if (chain.length >= 16) break;
      cur = cur.parentElement;
    }
    return chain;
  }

  function isMeaningfulClass(cls) {
    if (!cls || cls.length < 2 || cls.length > 48) return false;
    // Skip ultra-noisy generated utility/hash classes
    if (/^[a-z]{1,2}\d{3,}$/i.test(cls)) return false;
    if (/^[0-9a-f]{7,}$/i.test(cls)) return false;
    if (/^css-[a-z0-9]{5,}$/i.test(cls)) return false;
    return true;
  }

  function buildStructuralPath(el) {
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement && depth < 4) {
      const tag = cur.tagName.toLowerCase();
      if (cur.id && cur.id.length <= 64 && !/^\d/.test(cur.id)) {
        parts.unshift(`#${escapeCSS(cur.id)}`);
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const sameTag = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (sameTag.length > 1) {
          const idx = sameTag.indexOf(cur) + 1;
          parts.unshift(`${tag}:nth-of-type(${idx})`);
        } else {
          parts.unshift(tag);
        }
      } else {
        parts.unshift(tag);
      }
      cur = parent;
      depth += 1;
    }
    return parts.join(" > ");
  }

  function generateSelectorCandidates(el) {
    if (!el || el.nodeType !== 1) return [];
    const seen = new Set();
    const out = [];
    const tag = el.tagName.toLowerCase();

    function add(sel, label) {
      const trimmed = String(sel || "").trim();
      if (!trimmed || seen.has(trimmed) || isForbiddenSelector(trimmed)) return;
      const count = countMatches(trimmed);
      if (count < 1) return;
      seen.add(trimmed);
      out.push({ selector: trimmed, label, count });
    }

    if (el.id && el.id.length <= 80) {
      add(`#${escapeCSS(el.id)}`, "ID");
    }

    const attrPriority = ["data-testid", "data-test", "data-e2e", "data-id", "aria-label", "role", "name"];
    for (const attr of attrPriority) {
      const val = el.getAttribute(attr);
      if (val && val.length > 0 && val.length <= 80 && !val.includes('"') && !val.includes("\n")) {
        add(`${tag}[${attr}="${val}"]`, attr);
      }
    }

    const classes = Array.from(el.classList || []).filter(isMeaningfulClass);
    if (classes.length >= 2) {
      add(`${tag}.${escapeCSS(classes[0])}.${escapeCSS(classes[1])}`, "Classes");
    }
    if (classes.length >= 1) {
      add(`${tag}.${escapeCSS(classes[0])}`, "Class");
    }

    add(buildStructuralPath(el), "Path");

    return out.slice(0, 6);
  }

  function updatePreviewStyle() {
    let styleEl = document.getElementById(PREVIEW_STYLE_ID);
    if (!previewEnabled || !currentSelector || countMatches(currentSelector) < 1) {
      if (styleEl && styleEl.parentNode) styleEl.parentNode.removeChild(styleEl);
      return;
    }
    if (!styleEl) {
      styleEl = document.createElement("style");
      styleEl.id = PREVIEW_STYLE_ID;
      (document.head || document.documentElement).appendChild(styleEl);
    }
    styleEl.textContent = `${currentSelector} { outline: 2px dashed #ef4444 !important; opacity: 0.14 !important; pointer-events: none !important; }`;
  }

  function positionHighlight(el) {
    if (!highlightEl || !el || !el.getBoundingClientRect) return;
    const rect = el.getBoundingClientRect();
    highlightEl.style.display = "block";
    highlightEl.style.top = `${Math.max(0, rect.top)}px`;
    highlightEl.style.left = `${Math.max(0, rect.left)}px`;
    highlightEl.style.width = `${Math.max(0, rect.width)}px`;
    highlightEl.style.height = `${Math.max(0, rect.height)}px`;

    if (tooltipEl) {
      const tag = el.tagName.toLowerCase();
      const id = el.id ? `#${el.id}` : "";
      const cls = el.classList && el.classList.length > 0 ? `.${Array.from(el.classList).slice(0, 2).join(".")}` : "";
      tooltipEl.textContent = `${tag}${id}${cls}`.slice(0, 72);
      const topPos = rect.top > 28 ? rect.top - 24 : rect.bottom + 6;
      tooltipEl.style.top = `${Math.max(4, Math.min(window.innerHeight - 24, topPos))}px`;
      tooltipEl.style.left = `${Math.max(4, Math.min(window.innerWidth - 280, rect.left))}px`;
      tooltipEl.style.display = "block";
    }
  }

  function copyText(text, btn) {
    const done = () => {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => {
        btn.textContent = orig;
      }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    } catch (_err) {
      // ignore
    }
    if (done) done();
  }

  function buildDeepLinkURL(host, selector) {
    const params = new URLSearchParams();
    params.set("kind", "cosmetic");
    params.set("host", host);
    params.set("selector", selector);
    return `coreveto://add-rule?${params.toString()}`;
  }

  function renderPanel() {
    if (!panelEl || !selectedElement) return;
    const host = currentHost();
    const candidates = generateSelectorCandidates(selectedElement);
    if (!currentSelector && candidates.length > 0) {
      currentSelector = candidates[0].selector;
    }

    const maxDepth = Math.max(0, ancestorChain.length - 1);
    const matchCount = countMatches(currentSelector);
    const ruleText = `${host}##${currentSelector}`;

    panelEl.textContent = "";

    const header = document.createElement("div");
    header.className = "cv-header";
    const title = document.createElement("span");
    title.className = "cv-title";
    title.textContent = `CoreVeto Element Picker · ${host}`;
    const closeBtn = document.createElement("button");
    closeBtn.className = "cv-icon-btn";
    closeBtn.textContent = "✕";
    closeBtn.title = "Cancel (Esc)";
    closeBtn.addEventListener("click", stopPicker);
    header.appendChild(title);
    header.appendChild(closeBtn);
    panelEl.appendChild(header);

    // Depth slider
    const depthWrap = document.createElement("div");
    depthWrap.className = "cv-row";
    const depthLabel = document.createElement("label");
    depthLabel.className = "cv-label";
    depthLabel.textContent = `Parent depth: ${currentDepth} / ${maxDepth}`;
    const slider = document.createElement("input");
    slider.type = "range";
    slider.min = "0";
    slider.max = String(maxDepth);
    slider.value = String(currentDepth);
    slider.disabled = maxDepth === 0;
    slider.className = "cv-slider";
    slider.addEventListener("input", () => {
      currentDepth = Number(slider.value) || 0;
      selectedElement = ancestorChain[currentDepth] || baseElement;
      const cands = generateSelectorCandidates(selectedElement);
      currentSelector = cands.length > 0 ? cands[0].selector : "";
      depthLabel.textContent = `Parent depth: ${currentDepth} / ${maxDepth}`;
      input.value = currentSelector;
      const cnt = countMatches(currentSelector);
      matchInfo.className = `cv-match${cnt < 1 ? " err" : ""}`;
      matchInfo.textContent =
        cnt >= 1 ? `Matches ${cnt} element${cnt === 1 ? "" : "s"}` : "Invalid or forbidden selector";
      hideBtn.disabled = cnt < 1;
      if (lockBtn) lockBtn.disabled = cnt < 1;
      copyBtn.disabled = !currentSelector;
      hint.textContent = `Rule: ${host}##${currentSelector}`.slice(0, 120);
      populateChips(cands);
      positionHighlight(selectedElement);
      updatePreviewStyle();
    });
    depthWrap.appendChild(depthLabel);
    depthWrap.appendChild(slider);
    panelEl.appendChild(depthWrap);

    // Candidate selector chips
    const chipsWrap = document.createElement("div");
    chipsWrap.className = "cv-chips";
    const populateChips = (cands) => {
      chipsWrap.textContent = "";
      chipsWrap.style.display = cands && cands.length > 0 ? "" : "none";
      for (const cand of cands || []) {
        const chip = document.createElement("button");
        chip.className = `cv-chip${cand.selector === currentSelector ? " active" : ""}`;
        chip.textContent = `${cand.label} (${cand.count})`;
        chip.title = cand.selector;
        chip.addEventListener("click", () => {
          currentSelector = cand.selector;
          input.value = currentSelector;
          const cnt = countMatches(currentSelector);
          matchInfo.className = `cv-match${cnt < 1 ? " err" : ""}`;
          matchInfo.textContent =
            cnt >= 1 ? `Matches ${cnt} element${cnt === 1 ? "" : "s"}` : "Invalid or forbidden selector";
          hideBtn.disabled = cnt < 1;
          if (lockBtn) lockBtn.disabled = cnt < 1;
          copyBtn.disabled = !currentSelector;
          hint.textContent = `Rule: ${host}##${currentSelector}`.slice(0, 120);
          for (const ch of chipsWrap.querySelectorAll(".cv-chip")) {
            ch.classList.toggle("active", ch.title === currentSelector);
          }
          updatePreviewStyle();
        });
        chipsWrap.appendChild(chip);
      }
    };
    populateChips(candidates);
    panelEl.appendChild(chipsWrap);

    // Rule editor
    const editorWrap = document.createElement("div");
    editorWrap.className = "cv-row";
    const matchInfo = document.createElement("div");
    matchInfo.className = `cv-match${matchCount < 1 ? " err" : ""}`;
    matchInfo.textContent =
      matchCount >= 1
        ? `Matches ${matchCount} element${matchCount === 1 ? "" : "s"}`
        : "Invalid or forbidden selector";
    const input = document.createElement("textarea");
    input.className = "cv-input";
    input.rows = 2;
    input.value = currentSelector;
    input.spellcheck = false;
    input.addEventListener("input", () => {
      currentSelector = input.value.trim();
      const cnt = countMatches(currentSelector);
      matchInfo.className = `cv-match${cnt < 1 ? " err" : ""}`;
      matchInfo.textContent =
        cnt >= 1 ? `Matches ${cnt} element${cnt === 1 ? "" : "s"}` : "Invalid or forbidden selector";
      hideBtn.disabled = cnt < 1;
      if (lockBtn) lockBtn.disabled = cnt < 1;
      copyBtn.disabled = !currentSelector;
      hint.textContent = `Rule: ${host}##${currentSelector}`.slice(0, 120);
      updatePreviewStyle();
    });
    editorWrap.appendChild(matchInfo);
    editorWrap.appendChild(input);
    panelEl.appendChild(editorWrap);

    // Preview toggle
    const previewRow = document.createElement("label");
    previewRow.className = "cv-preview-row";
    const previewCheck = document.createElement("input");
    previewCheck.type = "checkbox";
    previewCheck.checked = previewEnabled;
    previewCheck.addEventListener("change", () => {
      previewEnabled = previewCheck.checked;
      updatePreviewStyle();
    });
    const previewText = document.createElement("span");
    previewText.textContent = "Preview Hide on page";
    previewRow.appendChild(previewCheck);
    previewRow.appendChild(previewText);
    panelEl.appendChild(previewRow);

    // Actions
    const actions = document.createElement("div");
    actions.className = "cv-actions";

    const hideBtn = document.createElement("button");
    hideBtn.className = "cv-btn primary";
    hideBtn.textContent = "Hide Now";
    hideBtn.disabled = matchCount < 1;
    hideBtn.addEventListener("click", () => {
      const sel = currentSelector.trim();
      if (countMatches(sel) < 1) return;
      chrome.runtime.sendMessage(
        { type: "cg_add_local_rule", rule: { kind: "cosmetic", host, selector: sel } },
        () => stopPicker()
      );
    });

    const isMobileUa = /Android|Mobile/i.test(navigator.userAgent || "");
    const lockBtn = isMobileUa ? null : document.createElement("button");
    if (lockBtn) {
      lockBtn.className = "cv-btn lock";
      lockBtn.textContent = "Lock in CoreVeto";
      lockBtn.disabled = matchCount < 1;
      lockBtn.addEventListener("click", () => {
        const sel = currentSelector.trim();
        if (countMatches(sel) < 1) return;
        chrome.runtime.sendMessage(
          { type: "cg_add_local_rule", rule: { kind: "cosmetic", host, selector: sel } },
          () => {
            const deepLink = buildDeepLinkURL(host, sel);
            stopPicker();
            chrome.runtime.sendMessage({ type: "cg_open_deep_link", url: deepLink });
          }
        );
      });
    }

    const secondaryRow = document.createElement("div");
    secondaryRow.className = "cv-actions-sub";

    const copyBtn = document.createElement("button");
    copyBtn.className = "cv-btn secondary";
    copyBtn.textContent = "Copy Rule";
    copyBtn.disabled = !currentSelector;
    copyBtn.addEventListener("click", () => copyText(`${host}##${currentSelector}`, copyBtn));

    const repickBtn = document.createElement("button");
    repickBtn.className = "cv-btn secondary";
    repickBtn.textContent = "Pick Again";
    repickBtn.addEventListener("click", () => {
      frozen = false;
      previewEnabled = false;
      currentSelector = "";
      updatePreviewStyle();
      panelEl.style.display = "none";
    });

    actions.appendChild(hideBtn);
    if (lockBtn) actions.appendChild(lockBtn);
    secondaryRow.appendChild(copyBtn);
    secondaryRow.appendChild(repickBtn);
    panelEl.appendChild(actions);
    panelEl.appendChild(secondaryRow);

    const hint = document.createElement("div");
    hint.className = "cv-hint";
    hint.textContent = `Rule: ${ruleText}`.slice(0, 120);
    panelEl.appendChild(hint);

    panelEl.style.display = "block";
    updatePreviewStyle();
  }

  function onMouseMove(e) {
    if (!active || frozen) return;
    const target = e.target;
    if (!target || isPickerNode(target) || target === document.body || target === document.documentElement) {
      return;
    }
    selectedElement = target;
    positionHighlight(target);
  }

  function onClick(e) {
    if (!active) return;
    if (isPickerNode(e.target)) return;
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    if (frozen) return;
    const target = e.target;
    if (!target || target === document.body || target === document.documentElement) return;
    frozen = true;
    baseElement = target;
    ancestorChain = buildAncestorChain(target);
    currentDepth = 0;
    selectedElement = ancestorChain[0] || target;
    const candidates = generateSelectorCandidates(selectedElement);
    currentSelector = candidates.length > 0 ? candidates[0].selector : "";
    positionHighlight(selectedElement);
    renderPanel();
  }

  function onKeyDown(e) {
    if (!active) return;
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      stopPicker();
    }
  }

  function ensureOverlay() {
    if (shadowHost) return;
    shadowHost = document.createElement("div");
    shadowHost.id = HOST_ID;
    shadowHost.style.cssText = "all: initial; position: fixed; z-index: 2147483647; inset: 0; pointer-events: none;";
    shadowRoot = shadowHost.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      .cv-highlight {
        position: fixed;
        display: none;
        background: rgba(59, 130, 246, 0.22);
        border: 2px solid #3b82f6;
        border-radius: 3px;
        pointer-events: none;
        box-sizing: border-box;
      }
      .cv-tooltip {
        position: fixed;
        display: none;
        background: rgba(15, 23, 42, 0.94);
        color: #f8fafc;
        font: 600 11px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace;
        padding: 4px 7px;
        border-radius: 5px;
        pointer-events: none;
        white-space: nowrap;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
      }
      .cv-panel {
        position: fixed;
        right: 16px;
        bottom: 16px;
        width: 340px;
        display: none;
        pointer-events: auto;
        background: rgba(17, 24, 39, 0.96);
        backdrop-filter: blur(12px);
        color: #f9fafb;
        border: 1px solid rgba(255, 255, 255, 0.14);
        border-radius: 12px;
        padding: 12px;
        font: 12px/1.35 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
      }
      .cv-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
      .cv-title { font-weight: 600; font-size: 12px; color: #f8fafc; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .cv-icon-btn { border: none; background: transparent; color: #9ca3af; cursor: pointer; font-size: 13px; padding: 2px 5px; border-radius: 4px; }
      .cv-icon-btn:hover { background: rgba(255,255,255,0.1); color: #fff; }
      .cv-row { display: flex; flex-direction: column; gap: 4px; margin-bottom: 8px; }
      .cv-label { font-size: 11px; color: #cbd5e1; }
      .cv-slider { width: 100%; accent-color: #3b82f6; }
      .cv-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 8px; }
      .cv-chip {
        border: 1px solid rgba(255,255,255,0.16);
        background: rgba(255,255,255,0.06);
        color: #e2e8f0;
        font-size: 10px;
        padding: 3px 7px;
        border-radius: 999px;
        cursor: pointer;
      }
      .cv-chip.active { background: #2563eb; border-color: #3b82f6; color: #fff; font-weight: 600; }
      .cv-match { font-size: 11px; color: #34d399; font-weight: 600; }
      .cv-match.err { color: #f87171; }
      .cv-input {
        width: 100%;
        box-sizing: border-box;
        background: rgba(0, 0, 0, 0.35);
        color: #f8fafc;
        border: 1px solid rgba(255, 255, 255, 0.2);
        border-radius: 6px;
        padding: 6px 8px;
        font: 11px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
        resize: vertical;
      }
      .cv-preview-row { display: flex; align-items: center; gap: 6px; font-size: 11px; color: #e2e8f0; margin-bottom: 10px; cursor: pointer; }
      .cv-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 6px; }
      .cv-actions-sub { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 6px; }
      .cv-btn {
        border: 1px solid transparent;
        border-radius: 7px;
        padding: 7px 9px;
        font-size: 11px;
        font-weight: 600;
        cursor: pointer;
      }
      .cv-btn:disabled { opacity: 0.45; cursor: not-allowed; }
      .cv-btn.primary { background: #2563eb; color: #fff; }
      .cv-btn.primary:hover:not(:disabled) { background: #1d4ed8; }
      .cv-btn.lock { background: #059669; color: #fff; }
      .cv-btn.lock:hover:not(:disabled) { background: #047857; }
      .cv-btn.secondary { background: rgba(255,255,255,0.08); border-color: rgba(255,255,255,0.16); color: #e5e7eb; }
      .cv-btn.secondary:hover:not(:disabled) { background: rgba(255,255,255,0.14); }
      .cv-hint { font: 10px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace; color: #94a3b8; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    `;

    highlightEl = document.createElement("div");
    highlightEl.className = "cv-highlight";
    tooltipEl = document.createElement("div");
    tooltipEl.className = "cv-tooltip";
    panelEl = document.createElement("div");
    panelEl.className = "cv-panel";

    shadowRoot.appendChild(style);
    shadowRoot.appendChild(highlightEl);
    shadowRoot.appendChild(tooltipEl);
    shadowRoot.appendChild(panelEl);
    (document.documentElement || document.body).appendChild(shadowHost);
  }

  function startPicker() {
    if (active) stopPicker();
    active = true;
    frozen = false;
    previewEnabled = false;
    currentSelector = "";
    ensureOverlay();
    document.addEventListener("mousemove", onMouseMove, true);
    document.addEventListener("click", onClick, true);
    document.addEventListener("keydown", onKeyDown, true);
  }

  function stopPicker() {
    active = false;
    frozen = false;
    previewEnabled = false;
    currentSelector = "";
    baseElement = null;
    selectedElement = null;
    ancestorChain = [];
    updatePreviewStyle();
    document.removeEventListener("mousemove", onMouseMove, true);
    document.removeEventListener("click", onClick, true);
    document.removeEventListener("keydown", onKeyDown, true);
    if (shadowHost && shadowHost.parentNode) {
      shadowHost.parentNode.removeChild(shadowHost);
    }
    shadowHost = null;
    shadowRoot = null;
    highlightEl = null;
    tooltipEl = null;
    panelEl = null;
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!message || typeof message !== "object") return false;
      if (message.type === "cg_start_picker") {
        startPicker();
        sendResponse({ ok: true });
        return true;
      }
      if (message.type === "cg_stop_picker") {
        stopPicker();
        sendResponse({ ok: true });
        return true;
      }
      return false;
    });
  }
})();
