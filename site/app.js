import { LANGUAGES, TRANSLATIONS } from "./i18n.js";

const EXAMPLE_CONTRACT_ID = "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9";
const GH_SCHEME = "https:" + "//";
const GH_REPO_URL = GH_SCHEME + "github.com/HostFat/freenet-immutable";
const GH_RELEASES_URL = GH_REPO_URL + "/releases";

let currentLang = "en";
let wasmInstance = null;
let contractWasmBytes = null;
let lastStateBytes = null;
let lastParamsBytes = null;

function t(key) {
  const dict = TRANSLATIONS[currentLang] || TRANSLATIONS.en;
  return dict[key] || TRANSLATIONS.en[key] || key;
}

function safeGetStorage(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeSetStorage(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Sandboxed Freenet iframe without allow-same-origin: keep language in memory
  }
}

function detectInitialLang() {
  const saved = safeGetStorage("freenet-immutable-lang");
  if (saved && TRANSLATIONS[saved]) return saved;
  const nav = (navigator.language || "en").toLowerCase();
  if (nav.startsWith("zh-tw") || nav.startsWith("zh-hk") || nav.startsWith("zh-hant")) return "zh-TW";
  if (nav.startsWith("zh")) return "zh-CN";
  if (nav.startsWith("pt")) return "pt-BR";
  const short = nav.split("-")[0];
  if (TRANSLATIONS[short]) return short;
  return "en";
}

function applyLang(lang) {
  currentLang = TRANSLATIONS[lang] ? lang : "en";
  safeSetStorage("freenet-immutable-lang", currentLang);
  document.documentElement.lang = currentLang;
  document.documentElement.dir = (currentLang === "ar" || currentLang === "fa") ? "rtl" : "ltr";

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) el.textContent = t(key);
  });

  const statusEl = document.getElementById("wasm-status");
  if (statusEl && wasmInstance) {
    statusEl.textContent = t("wasmReady");
  }
}

function initLanguagePicker() {
  const select = document.getElementById("lang-select");
  for (const item of LANGUAGES) {
    const opt = document.createElement("option");
    opt.value = item.code;
    opt.textContent = item.label;
    select.appendChild(opt);
  }
  const initial = detectInitialLang();
  select.value = initial;
  applyLang(initial);
  select.addEventListener("change", () => applyLang(select.value));
}

function initDynamicLinks() {
  const ghText = document.getElementById("gh-repo-text");
  const ghLink = document.getElementById("gh-repo-link");
  const ghRel = document.getElementById("gh-releases-link");
  if (ghText) ghText.textContent = "git clone " + GH_REPO_URL + ".git";
  if (ghLink) ghLink.href = GH_REPO_URL;
  if (ghRel) ghRel.href = GH_RELEASES_URL;

  const openEx = document.getElementById("open-example-btn");
  if (openEx) {
    openEx.addEventListener("click", () => {
      const target = "/v1/contract/web/" + EXAMPLE_CONTRACT_ID + "/";
      let framed = false;
      try {
        framed = window.parent !== window;
      } catch {
        framed = true;
      }
      if (framed) {
        window.parent.postMessage({ __freenet_shell__: true, type: "navigate", href: target }, "*");
      } else {
        window.open(target, "_blank", "noopener,noreferrer");
      }
    });
  }
}

function initCopyButtons() {
  document.querySelectorAll(".btn-copy").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.textContent || "");
        const prev = btn.textContent;
        btn.textContent = t("copiedBtn");
        setTimeout(() => { btn.textContent = t("copyBtn") || prev; }, 1400);
      } catch {
        // Fallback selection
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
    });
  });
}

async function initWasm() {
  const statusEl = document.getElementById("wasm-status");
  try {
    const [packerResp, contractResp] = await Promise.all([
      fetch("./assets/browser_packer.wasm"),
      fetch("./assets/immutable_web_container.wasm"),
    ]);
    if (!packerResp.ok || !contractResp.ok) {
      throw new Error("Failed to load local WASM assets");
    }
    const [packerBuf, contractBuf] = await Promise.all([
      packerResp.arrayBuffer(),
      contractResp.arrayBuffer(),
    ]);
    const instantiated = await WebAssembly.instantiate(packerBuf, {});
    wasmInstance = instantiated.instance;
    contractWasmBytes = new Uint8Array(contractBuf);

    statusEl.textContent = t("wasmReady");
    statusEl.classList.add("ready");
  } catch (err) {
    statusEl.textContent = t("wasmError");
    statusEl.classList.add("error");
    console.error("WASM init failed:", err);
  }
}

// Deterministic GNU tar header matching Rust `tar::Header::new_gnu()`
function encodeAscii(str) {
  return new TextEncoder().encode(str);
}

function gnuHeaderShort(nameBytes, size, typeflag) {
  const hdr = new Uint8Array(512);
  hdr.set(nameBytes.subarray(0, 100), 0);
  hdr.set(encodeAscii("0000644\0"), 100);
  hdr.set(encodeAscii(size.toString(8).padStart(11, "0") + "\0"), 124);
  hdr.set(encodeAscii("00000000000\0"), 136);
  hdr.fill(0x20, 148, 156);
  hdr[156] = typeflag;
  hdr.set(encodeAscii("ustar  \0"), 257);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.set(encodeAscii(sum.toString(8).padStart(7, "0") + "\0"), 148);
  return hdr;
}

function buildDeterministicTar(entries) {
  const chunks = [];
  let total = 0;
  const enc = new TextEncoder();

  for (const { path, bytes } of entries) {
    const nameBytes = enc.encode(path);
    if (nameBytes.length > 100) {
      const longData = new Uint8Array(nameBytes.length + 1);
      longData.set(nameBytes, 0);
      const longHdr = gnuHeaderShort(enc.encode("././@LongLink"), longData.length, 0x4c); // 'L'
      chunks.push(longHdr, longData);
      total += 512 + longData.length;
      const lpad = (512 - (longData.length % 512)) % 512;
      if (lpad) {
        chunks.push(new Uint8Array(lpad));
        total += lpad;
      }
      chunks.push(gnuHeaderShort(nameBytes.subarray(0, 100), bytes.length, 0));
      total += 512;
    } else {
      chunks.push(gnuHeaderShort(nameBytes, bytes.length, 0));
      total += 512;
    }

    chunks.push(bytes);
    total += bytes.length;
    const pad = (512 - (bytes.length % 512)) % 512;
    if (pad) {
      chunks.push(new Uint8Array(pad));
      total += pad;
    }
  }

  chunks.push(new Uint8Array(1024));
  total += 1024;

  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function triggerDownload(bytes, filename) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function handleSelectedFiles(fileList) {
  const warnEl = document.getElementById("packager-warnings");
  const errEl = document.getElementById("packager-error");
  const resEl = document.getElementById("packager-result");
  warnEl.classList.add("hidden");
  errEl.classList.add("hidden");
  resEl.classList.add("hidden");

  if (!wasmInstance || !contractWasmBytes) {
    errEl.textContent = t("wasmError");
    errEl.classList.remove("hidden");
    return;
  }

  const rawFiles = Array.from(fileList || []);
  if (!rawFiles.length) return;

  // Strip shared top-level folder prefix from webkitRelativePath
  const entries = [];
  for (const file of rawFiles) {
    let rel = (file.webkitRelativePath || file.name).replace(/\\/g, "/");
    const slash = rel.indexOf("/");
    if (slash !== -1) rel = rel.slice(slash + 1);
    rel = rel.replace(/^\.\//, "");
    if (!rel) continue;
    const buf = await file.arrayBuffer();
    entries.push({ path: rel, bytes: new Uint8Array(buf) });
  }

  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const indexEntry = entries.find((e) => e.path === "index.html");
  if (!indexEntry) {
    errEl.textContent = t("errNoIndex");
    errEl.classList.remove("hidden");
    return;
  }

  const warnings = [];
  const indexText = new TextDecoder("utf-8", { fatal: false }).decode(indexEntry.bytes);
  if (indexText.includes("http://127.0.0.1") || indexText.includes("http://localhost")) {
    warnings.push(t("warnLocalhost"));
  }
  if (indexText.includes("/v1/contract/web/")) {
    warnings.push(t("warnHardcodedId"));
  }
  if (warnings.length) {
    warnEl.textContent = warnings.join(" ");
    warnEl.classList.remove("hidden");
  }

  const tarBytes = buildDeterministicTar(entries);

  const { alloc, dealloc, pack_tar_to_immutable_state, result_ptr, result_len, memory } = wasmInstance.exports;
  const tarPtr = alloc(tarBytes.length);
  const wasmPtr = alloc(contractWasmBytes.length);
  new Uint8Array(memory.buffer, tarPtr, tarBytes.length).set(tarBytes);
  new Uint8Array(memory.buffer, wasmPtr, contractWasmBytes.length).set(contractWasmBytes);

  const rc = pack_tar_to_immutable_state(tarPtr, tarBytes.length, wasmPtr, contractWasmBytes.length);
  dealloc(tarPtr, tarBytes.length);
  dealloc(wasmPtr, contractWasmBytes.length);

  if (rc !== 0) {
    errEl.textContent = t("errPackFailed") + " (code " + rc + ")";
    errEl.classList.remove("hidden");
    return;
  }

  const rPtr = result_ptr();
  const rLen = result_len();
  const out = new Uint8Array(memory.buffer.slice(rPtr, rPtr + rLen));
  const dv = new DataView(out.buffer);
  let pos = 0;

  const stateLen = dv.getUint32(pos, true); pos += 4;
  lastStateBytes = out.slice(pos, pos + stateLen); pos += stateLen;
  lastParamsBytes = out.slice(pos, pos + 32); pos += 32;
  const idLen = dv.getUint32(pos, true); pos += 4;
  const contractId = new TextDecoder().decode(out.slice(pos, pos + idLen)); pos += idLen;
  const codeLen = dv.getUint32(pos, true); pos += 4;
  const codeHash = new TextDecoder().decode(out.slice(pos, pos + codeLen));

  document.getElementById("res-contract-id").textContent = contractId;
  document.getElementById("res-code-hash").textContent = codeHash;
  document.getElementById("res-state-hash").textContent = "blake3:" + bytesToHex(lastParamsBytes);
  document.getElementById("res-stats").textContent =
    `${entries.length} files · ${lastStateBytes.length.toLocaleString()} bytes`;

  document.getElementById("cmd-publish").textContent =
    `fdev publish --code immutable_web_container.wasm --parameters site.params contract --state site.state`;
  document.getElementById("cmd-url").textContent =
    `http://127.0.0.1:7509/v1/contract/web/${contractId}/`;

  resEl.classList.remove("hidden");
}

function initPackagerUI() {
  const input = document.getElementById("folder-input");
  const dropZone = document.getElementById("drop-zone");

  input.addEventListener("change", () => handleSelectedFiles(input.files));
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    if (e.dataTransfer && e.dataTransfer.files) {
      handleSelectedFiles(e.dataTransfer.files);
    }
  });

  document.getElementById("dl-state").addEventListener("click", () => {
    if (lastStateBytes) triggerDownload(lastStateBytes, "site.state");
  });
  document.getElementById("dl-params").addEventListener("click", () => {
    if (lastParamsBytes) triggerDownload(lastParamsBytes, "site.params");
  });
  document.getElementById("dl-wasm").addEventListener("click", () => {
    if (contractWasmBytes) triggerDownload(contractWasmBytes, "immutable_web_container.wasm");
  });
}

initLanguagePicker();
initDynamicLinks();
initCopyButtons();
initPackagerUI();
initWasm();
