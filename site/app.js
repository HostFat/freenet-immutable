import { LANGUAGES, TRANSLATIONS } from "./i18n.js";

const GUIDE_CONTRACT_ID = "C4PHBdjd31UeNS6LCbBAC69wcCrJpxovNi3t4HihJ6p6";
const EXAMPLE_CONTRACT_ID = "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9";
const GH_SCHEME = "https:" + "//";
const GH_REPO_URL = GH_SCHEME + "github.com/HostFat/freenet-immutable";
const GH_RELEASES_URL = GH_REPO_URL + "/releases";

function syncFreenetShellChrome() {
  let framed = false;
  try {
    framed = window.parent !== window;
  } catch {
    framed = true;
  }
  if (!framed) return;

  window.parent.postMessage(
    { __freenet_shell__: true, type: "title", title: "Freenet Immutable" },
    "*"
  );

  fetch("./favicon.svg")
    .then((r) => (r.ok ? r.arrayBuffer() : null))
    .then((buf) => {
      if (!buf) return;
      const b64 = bytesToBase64(new Uint8Array(buf));
      window.parent.postMessage(
        { __freenet_shell__: true, type: "favicon", href: "data:image/svg+xml;base64," + b64 },
        "*"
      );
    })
    .catch(() => {});
}

let currentLang = "en";
let wasmInstance = null;
let packerWasmBytes = null;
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
  const footerGh = document.getElementById("footer-gh-link");
  if (ghText) ghText.textContent = "git clone " + GH_REPO_URL + ".git";
  if (ghLink) ghLink.href = GH_REPO_URL;
  if (ghRel) ghRel.href = GH_RELEASES_URL;
  if (footerGh) footerGh.href = GH_REPO_URL;

  const openEx = document.getElementById("open-example-btn");
  if (openEx) {
    openEx.href = "/v1/contract/web/" + EXAMPLE_CONTRACT_ID + "/";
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

  const aiBtn = document.getElementById("copy-ai-prompt");
  if (aiBtn) {
    aiBtn.addEventListener("click", async () => {
      const promptText =
        "Read the Freenet Immutable AI Agent Guide at http://127.0.0.1:7509/v1/contract/web/" +
        GUIDE_CONTRACT_ID +
        "/llms.txt and help me publish or freeze my Freenet website safely (start with --dry-run first and ask before any irreversible action).";
      try {
        await navigator.clipboard.writeText(promptText);
        aiBtn.textContent = t("copiedBtn");
        setTimeout(() => { aiBtn.textContent = t("copyAiPromptBtn"); }, 1400);
      } catch {
        window.prompt(t("copyAiPromptBtn"), promptText);
      }
    });
  }
}

function auditEntriesForWarnings(entries, str) {
  const warnings = [];
  const stale = [];
  const cdn = [];
  const local = [];
  const worker = [];
  const refs = new Set();
  const dec = new TextDecoder("utf-8", { fatal: false });
  const textExts = [".html", ".htm", ".js", ".mjs", ".cjs", ".css"];
  const cdnUrlRe = /url\(\s*['"]?https?:\/\//i;
  const cdnTagRe = /<(?:script|link)\b[^>]*(?:src|href)\s*=\s*['"]https?:\/\//i;
  const workerRe = /new\s+Worker\(\s*['"`]/;
  const refRe = /\/contract\/web\/([1-9A-HJ-NP-Za-km-z]{32,50})/g;

  for (const e of entries) {
    const low = e.path.toLowerCase();
    const fname = low.split("/").pop();
    if (fname === "webapp-id.txt" || fname === "version.txt" || fname === "version.json" || low.endsWith(".map")) {
      stale.push(e.path);
    }
    if (textExts.some((ext) => low.endsWith(ext)) && e.bytes.length <= 4 * 1024 * 1024) {
      const txt = dec.decode(e.bytes);
      const isHtml = low.endsWith(".html") || low.endsWith(".htm");
      const isCss = low.endsWith(".css");
      if (((isHtml || isCss) && cdnUrlRe.test(txt)) || (isHtml && cdnTagRe.test(txt))) {
        cdn.push(e.path);
      }
      if (txt.includes("http://127.0.0.1") || txt.includes("http://localhost")) {
        local.push(e.path);
      }
      if ((low.endsWith(".js") || low.endsWith(".mjs") || isHtml) && workerRe.test(txt)) {
        worker.push(e.path);
      }
      let m;
      refRe.lastIndex = 0;
      while ((m = refRe.exec(txt)) !== null) refs.add(m[1]);
    }
  }
  if (stale.length) warnings.push(str.warnStaleFiles + " (" + stale.join(", ") + ")");
  if (cdn.length) warnings.push(str.warnExternalCdn + " (" + cdn.join(", ") + ")");
  if (local.length) warnings.push(str.warnLocalhost + " (" + local.join(", ") + ")");
  if (worker.length) warnings.push(str.warnWorker + " (" + worker.join(", ") + ")");
  if (refs.size) warnings.push(str.warnHardcodedId + " (" + Array.from(refs).sort().join(", ") + ")");
  return warnings;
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
    packerWasmBytes = new Uint8Array(packerBuf);
    contractWasmBytes = new Uint8Array(contractBuf);

    statusEl.textContent = t("wasmReady");
    statusEl.classList.add("ready");
    const offlineBtn = document.getElementById("dl-offline-html");
    if (offlineBtn) offlineBtn.disabled = false;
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

function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildOfflinePackagerHtml() {
  const dir = (currentLang === "ar" || currentLang === "fa") ? "rtl" : "ltr";
  const packerB64 = bytesToBase64(packerWasmBytes);
  const contractB64 = bytesToBase64(contractWasmBytes);
  const strings = {
    title: t("packagerTitle"),
    subtitle: t("packagerSubtitle"),
    noKeysTitle: t("noKeysTitle"),
    noKeysBody: t("noKeysBody"),
    dropTitle: t("dropTitle"),
    dropHint: t("dropHint"),
    pickFolderBtn: t("pickFolderBtn"),
    resContractId: t("resContractId"),
    resCodeHash: t("resCodeHash"),
    resStateHash: t("resStateHash"),
    resStats: t("resStats"),
    dlStateBtn: t("dlStateBtn"),
    dlParamsBtn: t("dlParamsBtn"),
    dlWasmBtn: t("dlWasmBtn"),
    cmdHeading: t("cmdHeading"),
    cmdAfterHint: t("cmdAfterHint"),
    copyBtn: t("copyBtn"),
    copiedBtn: t("copiedBtn"),
    errNoIndex: t("errNoIndex"),
    errPackFailed: t("errPackFailed"),
    warnLocalhost: t("warnLocalhost"),
    warnHardcodedId: t("warnHardcodedId"),
    warnExternalCdn: t("warnExternalCdn"),
    warnStaleFiles: t("warnStaleFiles"),
    warnWorker: t("warnWorker"),
    wasmReady: t("wasmReady"),
  };

  const endScript = "</scr" + "ipt>";
  return `<!doctype html>
<html lang="${escapeHtml(currentLang)}" dir="${dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Freenet Immutable — Offline Packager</title>
<style>
  *,*::before,*::after{box-sizing:border-box}
  body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0a0f1e;color:#e8eef9;line-height:1.6;padding:24px}
  main{max-width:860px;margin:0 auto;background:#121a30;border:1px solid #243358;border-radius:14px;padding:24px}
  .badge{display:inline-block;padding:4px 10px;border-radius:999px;background:rgba(52,211,153,.15);color:#6ee7b7;border:1px solid rgba(52,211,153,.35);font-size:12px;font-weight:700}
  h1{margin:12px 0 8px;font-size:1.45rem}
  p{margin:0 0 10px;color:#9eb0d0}
  .note{padding:11px 14px;border-radius:10px;background:rgba(52,211,153,.1);border:1px solid rgba(52,211,153,.35);color:#d1fae5;font-size:.9rem;margin-bottom:14px}
  .drop{border:2px dashed #344b82;border-radius:12px;padding:24px;text-align:center;background:#0e1528}
  .drop.dragover{border-color:#38bdf8;background:rgba(56,189,248,.1)}
  .row{display:flex;flex-wrap:wrap;gap:10px;margin-top:12px}
  .drop .row{justify-content:center}
  .btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 15px;border-radius:10px;font-size:.9rem;font-weight:600;cursor:pointer;border:1px solid transparent}
  .btn-p{background:#0ea5e9;color:#041322}
  .btn-s{background:#1c2848;color:#e8eef9;border-color:#324678}
  .kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin-top:14px}
  .kv{background:#0b1224;border:1px solid #243358;border-radius:10px;padding:10px 12px}
  .k{display:block;font-size:.76rem;color:#9eb0d0;text-transform:uppercase}
  code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  code{color:#93c5fd;word-break:break-all;font-size:.86rem;direction:ltr;display:inline-block}
  pre{margin:8px 0 0;padding:12px 14px;background:#080d1a;border:1px solid #243358;border-radius:10px;overflow-x:auto;font-size:.84rem;color:#cbd5e1;direction:ltr;text-align:left}
  .alert{margin-top:12px;padding:10px 14px;border-radius:10px;font-size:.9rem}
  .warn{background:rgba(251,191,36,.12);border:1px solid rgba(251,191,36,.4);color:#fef3c7;white-space:pre-line}
  .err{background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.45);color:#fee2e2}
  .hidden{display:none!important}
</style>
</head>
<body>
<main>
  <span id="status" class="badge">Initializing offline WASM...</span>
  <h1>${escapeHtml(strings.title)}</h1>
  <p>${escapeHtml(strings.subtitle)}</p>
  <div class="note"><strong>${escapeHtml(strings.noKeysTitle)}</strong> ${escapeHtml(strings.noKeysBody)}</div>
  <div id="drop" class="drop">
    <p style="color:#e8eef9;font-weight:600">${escapeHtml(strings.dropTitle)}</p>
    <p style="font-size:.88rem">${escapeHtml(strings.dropHint)}</p>
    <div class="row">
      <label class="btn btn-p" for="picker">${escapeHtml(strings.pickFolderBtn)}</label>
      <input id="picker" type="file" webkitdirectory directory multiple hidden>
    </div>
  </div>
  <div id="warn" class="alert warn hidden"></div>
  <div id="err" class="alert err hidden"></div>
  <div id="res" class="hidden">
    <div class="kv-grid">
      <div class="kv"><span class="k">${escapeHtml(strings.resContractId)}</span><code id="cid"></code></div>
      <div class="kv"><span class="k">${escapeHtml(strings.resCodeHash)}</span><code id="chash"></code></div>
      <div class="kv"><span class="k">${escapeHtml(strings.resStateHash)}</span><code id="shash"></code></div>
      <div class="kv"><span class="k">${escapeHtml(strings.resStats)}</span><span id="stats"></span></div>
    </div>
    <div class="row">
      <button id="dl-state" class="btn btn-p" type="button">${escapeHtml(strings.dlStateBtn)}</button>
      <button id="dl-params" class="btn btn-p" type="button">${escapeHtml(strings.dlParamsBtn)}</button>
      <button id="dl-wasm" class="btn btn-s" type="button">${escapeHtml(strings.dlWasmBtn)}</button>
    </div>
    <h3 style="margin:16px 0 4px;font-size:1rem">${escapeHtml(strings.cmdHeading)}</h3>
    <pre id="cmd"></pre>
    <p style="margin-top:10px;font-size:.88rem">${escapeHtml(strings.cmdAfterHint)}</p>
    <pre id="url"></pre>
  </div>
</main>
<script>
const STR = ${JSON.stringify(strings)};
const PACKER_B64 = "${packerB64}";
const CONTRACT_B64 = "${contractB64}";
function b64ToBytes(b64){const bin=atob(b64);const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u;}
function encA(s){return new TextEncoder().encode(s);}
function hdrShort(nb,sz,tf){const h=new Uint8Array(512);h.set(nb.subarray(0,100),0);h.set(encA("0000644\\0"),100);h.set(encA(sz.toString(8).padStart(11,"0")+"\\0"),124);h.set(encA("00000000000\\0"),136);h.fill(0x20,148,156);h[156]=tf;h.set(encA("ustar  \\0"),257);let s=0;for(let i=0;i<512;i++)s+=h[i];h.set(encA(s.toString(8).padStart(7,"0")+"\\0"),148);return h;}
function buildTar(entries){const chunks=[];let total=0;const enc=new TextEncoder();for(const {path,bytes} of entries){const nb=enc.encode(path);if(nb.length>100){const ld=new Uint8Array(nb.length+1);ld.set(nb,0);chunks.push(hdrShort(enc.encode("././@LongLink"),ld.length,0x4c),ld);total+=512+ld.length;const lp=(512-(ld.length%512))%512;if(lp){chunks.push(new Uint8Array(lp));total+=lp;}chunks.push(hdrShort(nb.subarray(0,100),bytes.length,0));total+=512;}else{chunks.push(hdrShort(nb,bytes.length,0));total+=512;}chunks.push(bytes);total+=bytes.length;const p=(512-(bytes.length%512))%512;if(p){chunks.push(new Uint8Array(p));total+=p;}}chunks.push(new Uint8Array(1024));total+=1024;const out=new Uint8Array(total);let o=0;for(const c of chunks){out.set(c,o);o+=c.length;}return out;}
function dl(bytes,name){const b=new Blob([bytes],{type:"application/octet-stream"});const u=URL.createObjectURL(b);const a=document.createElement("a");a.href=u;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),5000);}
let inst=null,contractBytes=null,stBytes=null,prBytes=null;
(async()=>{
  try{
    const pBytes=b64ToBytes(PACKER_B64);
    contractBytes=b64ToBytes(CONTRACT_B64);
    inst=(await WebAssembly.instantiate(pBytes,{})).instance;
    document.getElementById("status").textContent=STR.wasmReady+" (file:///)";
  }catch(e){document.getElementById("status").textContent="WASM error: "+e;}
})();
async function run(files){
  const wEl=document.getElementById("warn"),eEl=document.getElementById("err"),rEl=document.getElementById("res");
  wEl.classList.add("hidden");eEl.classList.add("hidden");rEl.classList.add("hidden");
  const entries=[];
  for(const f of Array.from(files||[])){
    let rel=(f.webkitRelativePath||f.name).replace(/\\\\/g,"/");
    const s=rel.indexOf("/");if(s!==-1)rel=rel.slice(s+1);
    rel=rel.replace(/^\\.\\//,"");if(!rel)continue;
    entries.push({path:rel,bytes:new Uint8Array(await f.arrayBuffer())});
  }
  entries.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
  const idx=entries.find(e=>e.path==="index.html");
  if(!idx){eEl.textContent=STR.errNoIndex;eEl.classList.remove("hidden");return;}
  const ws=[];const st=[],cd=[],lo=[],wk=[],rf=new Set();const dec=new TextDecoder("utf-8",{fatal:false});
  const exts=[".html",".htm",".js",".mjs",".cjs",".css"];const cUrl=/url\(\s*['"]?https?:\/\//i;const cTag=/<(?:script|link)\b[^>]*(?:src|href)\s*=\s*['"]https?:\/\//i;const wRe=/new\s+Worker\(\s*['"`]/;const rRe=/\/contract\/web\/([1-9A-HJ-NP-Za-km-z]{32,50})/g;
  for(const e of entries){const l=e.path.toLowerCase(),fn=l.split("/").pop();if(fn==="webapp-id.txt"||fn==="version.txt"||fn==="version.json"||l.endsWith(".map"))st.push(e.path);if(exts.some(x=>l.endsWith(x))&&e.bytes.length<=4194304){const tx=dec.decode(e.bytes),ih=l.endsWith(".html")||l.endsWith(".htm"),ic=l.endsWith(".css");if(((ih||ic)&&cUrl.test(tx))||(ih&&cTag.test(tx)))cd.push(e.path);if(tx.includes("http://127.0.0.1")||tx.includes("http://localhost"))lo.push(e.path);if((l.endsWith(".js")||l.endsWith(".mjs")||ih)&&wRe.test(tx))wk.push(e.path);let m;rRe.lastIndex=0;while((m=rRe.exec(tx))!==null)rf.add(m[1]);}}
  if(st.length)ws.push(STR.warnStaleFiles+" ("+st.join(", ")+")");if(cd.length)ws.push(STR.warnExternalCdn+" ("+cd.join(", ")+")");if(lo.length)ws.push(STR.warnLocalhost+" ("+lo.join(", ")+")");if(wk.length)ws.push(STR.warnWorker+" ("+wk.join(", ")+")");if(rf.size)ws.push(STR.warnHardcodedId+" ("+Array.from(rf).sort().join(", ")+")");
  if(ws.length){wEl.textContent=ws.join("\\n");wEl.classList.remove("hidden");}
  const tar=buildTar(entries);
  const {alloc,dealloc,pack_tar_to_immutable_state,result_ptr,result_len,memory}=inst.exports;
  const tp=alloc(tar.length),wp=alloc(contractBytes.length);
  new Uint8Array(memory.buffer,tp,tar.length).set(tar);
  new Uint8Array(memory.buffer,wp,contractBytes.length).set(contractBytes);
  const rc=pack_tar_to_immutable_state(tp,tar.length,wp,contractBytes.length);
  dealloc(tp,tar.length);dealloc(wp,contractBytes.length);
  if(rc!==0){eEl.textContent=STR.errPackFailed+" ("+rc+")";eEl.classList.remove("hidden");return;}
  const out=new Uint8Array(memory.buffer.slice(result_ptr(),result_ptr()+result_len()));
  const dv=new DataView(out.buffer);let pos=0;
  const sl=dv.getUint32(pos,true);pos+=4;stBytes=out.slice(pos,pos+sl);pos+=sl;
  prBytes=out.slice(pos,pos+32);pos+=32;
  const il=dv.getUint32(pos,true);pos+=4;const cid=new TextDecoder().decode(out.slice(pos,pos+il));pos+=il;
  const cl=dv.getUint32(pos,true);pos+=4;const ch=new TextDecoder().decode(out.slice(pos,pos+cl));
  document.getElementById("cid").textContent=cid;
  document.getElementById("chash").textContent=ch;
  document.getElementById("shash").textContent="blake3:"+Array.from(prBytes,b=>b.toString(16).padStart(2,"0")).join("");
  document.getElementById("stats").textContent=entries.length+" files · "+stBytes.length.toLocaleString()+" bytes";
  document.getElementById("cmd").textContent="fdev publish --code immutable_web_container.wasm --parameters site.params contract --state site.state";
  document.getElementById("url").textContent="http://127.0.0.1:7509/v1/contract/web/"+cid+"/";
  rEl.classList.remove("hidden");
}
const drop=document.getElementById("drop");
document.getElementById("picker").addEventListener("change",e=>run(e.target.files));
drop.addEventListener("dragover",e=>{e.preventDefault();drop.classList.add("dragover");});
drop.addEventListener("dragleave",()=>drop.classList.remove("dragover"));
drop.addEventListener("drop",e=>{e.preventDefault();drop.classList.remove("dragover");run(e.dataTransfer.files);});
document.getElementById("dl-state").addEventListener("click",()=>stBytes&&dl(stBytes,"site.state"));
document.getElementById("dl-params").addEventListener("click",()=>prBytes&&dl(prBytes,"site.params"));
document.getElementById("dl-wasm").addEventListener("click",()=>contractBytes&&dl(contractBytes,"immutable_web_container.wasm"));
${endScript}
</body>
</html>`;
}

function triggerDownload(bytes, filename, mime = "application/octet-stream") {
  const blob = new Blob([bytes], { type: mime });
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

  const warnings = auditEntriesForWarnings(entries, {
    warnStaleFiles: t("warnStaleFiles"),
    warnExternalCdn: t("warnExternalCdn"),
    warnLocalhost: t("warnLocalhost"),
    warnWorker: t("warnWorker"),
    warnHardcodedId: t("warnHardcodedId"),
  });
  if (warnings.length) {
    warnEl.textContent = warnings.join("\n");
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
  document.getElementById("dl-offline-html").addEventListener("click", () => {
    if (!packerWasmBytes || !contractWasmBytes) return;
    const html = buildOfflinePackagerHtml();
    triggerDownload(new TextEncoder().encode(html), "freenet-immutable-packager.html", "text/html;charset=utf-8");
  });
}

initLanguagePicker();
initDynamicLinks();
initCopyButtons();
initPackagerUI();
syncFreenetShellChrome();
initWasm();
