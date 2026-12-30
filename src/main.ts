import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { PhysicalSize } from "@tauri-apps/api/dpi";
import { open, save } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import * as pdfjsLib from "pdfjs-dist";
import PdfWorker from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import "./styles.css";

// PDF 页面渲染交给 WebView2 内的 pdf.js（纯 JS，离线可用），避免引入原生渲染引擎。
pdfjsLib.GlobalWorkerOptions.workerSrc = PdfWorker;

/** 浏览器预览环境没有 Tauri 运行时：窗口控制/文件选择/拖拽等 Tauri API 仅真实 app 内启用 */
const hasTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

/* ===== Message（替换 alert） ===== */
const MSG_ICONS: Record<string, string> = {
  success: '<svg viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
  error: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
};

function showMsg(type: "success" | "info" | "error", text: string): void {
  const root = $("msgRoot");
  const el = document.createElement("div");
  el.className = `msg msg-${type}`;
  el.innerHTML = MSG_ICONS[type] || MSG_ICONS.info;
  const copy = document.createElement("span");
  copy.className = "msg-copy";
  copy.textContent = text;
  el.appendChild(copy);
  root.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));
  setTimeout(() => {
    el.classList.remove("show");
    setTimeout(() => el.remove(), 300);
  }, 3000);
}

/* ===== 主题 ===== */
function applyTheme(dark: boolean): void {
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  $("tbMoon").classList.toggle("hidden", !dark);
  $("tbSun").classList.toggle("hidden", dark);
  localStorage.setItem("theme", dark ? "dark" : "light");
  // 窗口背景色跟随主题（避免窗口露出区域与主题不一致而闪黑/白）。
  // 必须用 8 位不透明 hex（#RRGGBBAA），6 位 hex 在部分 Tauri 版本会被解析为透明，
  // 导致 resize 时露出透明底色（视觉上即黑色闪烁）。
  if (hasTauri) {
    getCurrentWindow()
      .setBackgroundColor(dark ? "#17171AFF" : "#FFFFFFFF")
      .catch(() => {});
  }
}

function initTheme(): void {
  const saved = localStorage.getItem("theme");
  const dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(dark);
  $("btn-theme").addEventListener("click", () => {
    applyTheme(document.documentElement.getAttribute("data-theme") !== "dark");
  });
}

/* ===== 窗口高度随内容自适应（防抖 120ms） =====
   宽度严格固定 960；高度取内容自然高度，下限 640、上限屏幕可用高。
   首页与功能面板高度差异大，切换时贴合窗口，避免大片空白或内容被裁。 */
let fitPending = false;
const WIN_MIN_HEIGHT = 640;

function requestFitWindow(): void {
  if (!hasTauri || fitPending) return;
  fitPending = true;
  setTimeout(() => {
    fitPending = false;
    void fitWindow();
  }, 120);
}

async function fitWindow(): Promise<void> {
  const winEl = document.querySelector<HTMLElement>(".win");
  if (!winEl) return;
  try {
    const win = getCurrentWindow();
    // 量自然高度：.win 平时 height:100%（跟随窗口），量前临时改 auto、量完立刻还原。
    // 只触发一次内部 reflow、不触发窗口 resize，不会闪黑。
    const prevH = winEl.style.height;
    winEl.style.height = "auto";
    const contentH = winEl.scrollHeight;
    winEl.style.height = prevH;
    const maxH = Math.max(WIN_MIN_HEIGHT, window.screen.availHeight);
    const targetH = Math.min(Math.max(contentH, WIN_MIN_HEIGHT), maxH);
    const scale = await win.scaleFactor();
    const fixedWidth = Math.round(960 * scale);
    const targetPhysical = Math.round(targetH * scale);
    const cur = await win.outerSize();
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    await win.setBackgroundColor(dark ? "#17171AFF" : "#FFFFFFFF").catch(() => {});
    if (cur.height !== targetPhysical) {
      await win.setSize(new PhysicalSize(fixedWidth, targetPhysical));
    }
  } catch {
    /* 非 Tauri 环境忽略 */
  }
}

/* ===== 自绘标题栏窗口控制（固定尺寸：无最大化，仅最小化/关闭） ===== */
function initWindowControls(): void {
  const win = getCurrentWindow();
  $("btn-min").addEventListener("click", () => void win.minimize());
  $("btn-close").addEventListener("click", async () => {
    // 与面板「返回」一致：操作进行中直接关窗会把它拦腰截断
    //（atomic_write 保证不会留下半截文件，但用户看不到任何结果说明）
    if (running) {
      showMsg("info", "操作进行中，请等待完成后再关闭");
      return;
    }
    await win.close();
  });
}

/* ===== 开源项目清单（致谢） ===== */
interface LicenseItem { n: string; a: string; l: string; u: string; }
interface LicenseText { id: string; title: string; text: string; }

// 与后端 get_licenses 同源，供浏览器演示模式展示
const DEMO_LICENSES: LicenseItem[] = [
  { n: "Tauri", a: "Tauri Contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/tauri-apps/tauri" },
  { n: "tauri-plugin-dialog", a: "Tauri Contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/tauri-apps/plugins-workspace" },
  { n: "tauri-plugin-opener", a: "Tauri Contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/tauri-apps/plugins-workspace" },
  { n: "serde", a: "David Tolnay", l: "MIT OR Apache-2.0", u: "https://github.com/serde-rs/serde" },
  { n: "serde_json", a: "David Tolnay", l: "MIT OR Apache-2.0", u: "https://github.com/serde-rs/json" },
  { n: "base64", a: "Marshall Pierce", l: "MIT OR Apache-2.0", u: "https://github.com/marshallpierce/rust-base64" },
  { n: "lopdf", a: "Junfeng Liu", l: "MIT", u: "https://github.com/J-F-Liu/lopdf" },
  { n: "image", a: "The image-rs Developers", l: "MIT OR Apache-2.0", u: "https://github.com/image-rs/image" },
  { n: "rcgen", a: "The rustls Team", l: "MIT OR Apache-2.0", u: "https://github.com/rustls/rcgen" },
  { n: "time", a: "Jacob Pratt, Time contributors", l: "MIT OR Apache-2.0", u: "https://github.com/time-rs/time" },
  { n: "flate2", a: "Alex Crichton, Josh Triplett", l: "MIT OR Apache-2.0", u: "https://github.com/rust-lang/flate2-rs" },
  { n: "rsa", a: "RustCrypto Developers", l: "MIT OR Apache-2.0", u: "https://github.com/RustCrypto/RSA" },
  { n: "sha2", a: "RustCrypto Developers", l: "MIT OR Apache-2.0", u: "https://github.com/RustCrypto/hashes" },
  { n: "x509-cert", a: "RustCrypto Developers", l: "Apache-2.0 OR MIT", u: "https://github.com/RustCrypto/formats" },
  { n: "hex", a: "KokaKiwi", l: "MIT OR Apache-2.0", u: "https://github.com/KokaKiwi/rust-hex" },
  { n: "indexmap", a: "indexmap contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/indexmap-rs/indexmap" },
  { n: "p12-keystore", a: "Dmitry Pankratov", l: "MIT OR Apache-2.0", u: "https://github.com/ancwrd1/p12-keystore" },
  { n: "rand", a: "The Rand Project Developers", l: "MIT OR Apache-2.0", u: "https://github.com/rust-random/rand" },
  { n: "@tauri-apps/api", a: "Tauri Contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/tauri-apps/tauri" },
  { n: "@tauri-apps/plugin-dialog", a: "Tauri Contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/tauri-apps/plugins-workspace" },
  { n: "@tauri-apps/plugin-opener", a: "Tauri Contributors", l: "Apache-2.0 OR MIT", u: "https://github.com/tauri-apps/plugins-workspace" },
  { n: "pdf.js", a: "Mozilla Foundation", l: "Apache-2.0", u: "https://github.com/mozilla/pdf.js" },
  { n: "Inter", a: "The Inter Project Authors", l: "OFL-1.1", u: "https://github.com/rsms/inter" },
  { n: "Source Han Sans", a: "Adobe", l: "OFL-1.1", u: "https://github.com/adobe-fonts/source-han-sans" },
];

/* ===== 版权弹窗 ===== */
async function initAbout(): Promise<void> {
  const titleLogo = document.querySelector<HTMLElement>(".titlebar .logo");
  if (titleLogo) $("about-logo").innerHTML = titleLogo.innerHTML;
  if (hasTauri) {
    try {
      const info = await invoke<Record<string, string>>("get_app_info");
      const shownKeys = new Set(["名称", "版本", "版权"]);
      $("about-body").innerHTML = Object.entries(info)
        .filter(([k]) => shownKeys.has(k))
        .map(([k, v]) => `<div class="about-row"><span class="k">${escapeHtml(k)}</span><span>${escapeHtml(v)}</span></div>`)
        .join("");
    } catch (e) {
      console.error(e);
    }
  } else {
    $("about-body").innerHTML =
      '<div class="about-row"><span class="k">名称</span><span>轻签 LiteSign</span></div>' +
      '<div class="about-row"><span class="k">版本</span><span>1.2.0</span></div>' +
      '<div class="about-row"><span class="k">版权</span><span>© 群像设计工作室</span></div>';
  }
  // 开源项目致谢：真机从后端 get_licenses 拉取并动态渲染；浏览器演示模式用 DEMO_LICENSES
  const licUl = $("licList");
  const fillLicenses = (items: LicenseItem[]): void => {
    if (!licUl) return;
    licUl.innerHTML = "";
    items.forEach((t) => {
      const li = document.createElement("li");
      li.innerHTML =
        `<span class="li-main"><a class="lic-link" href="${escapeHtml(t.u)}" target="_blank" rel="noopener" title="在 GitHub 打开">${escapeHtml(t.n)}</a>` +
        `<i>${escapeHtml(t.a)}</i></span><span class="lic">${escapeHtml(t.l)}</span>`;
      licUl.appendChild(li);
    });
  };
  if (hasTauri) {
    invoke<LicenseItem[]>("get_licenses").then(fillLicenses).catch((e) => console.error("读取开源清单失败:", e));
  } else {
    fillLicenses(DEMO_LICENSES);
  }

  // 许可证全文：编译期嵌入 exe，离线可读；浏览器演示模式无此数据，隐藏该区块
  const fillLicenseTexts = (items: LicenseText[]): void => {
    const box = $("licTexts");
    box.innerHTML = "";
    items.forEach((t) => {
      const d = document.createElement("details");
      const sum = document.createElement("summary");
      sum.textContent = `${t.id} · ${t.title}`;
      const pre = document.createElement("pre");
      pre.textContent = t.text;
      d.append(sum, pre);
      box.appendChild(d);
    });
  };
  if (hasTauri) {
    invoke<LicenseText[]>("get_license_texts").then(fillLicenseTexts).catch((e) => console.error("读取许可证全文失败:", e));
  } else {
    $("licTexts").closest(".about-license-texts")?.setAttribute("hidden", "");
  }

  const openAbout = () => {
    $("aboutModal").classList.add("show");
    $("btn-close-about-ok").focus();
  };
  const closeAbout = () => {
    $("aboutModal").classList.remove("show");
    $("btn-about").focus();
  };
  $("btn-about").addEventListener("click", openAbout);
  $("btn-close-about").addEventListener("click", closeAbout);
  $("btn-close-about-ok").addEventListener("click", closeAbout);
  $("about-mask").addEventListener("click", closeAbout);
  $("aboutModal").addEventListener("click", (e) => {
    // 所有外链（开源项目 + 官网）统一经 opener 插件在系统默认浏览器打开：
    // WebView 内 target=_blank 会被拦截，且官网按钮已改为 <a>，需阻止默认跳转
    const link = (e.target as HTMLElement).closest<HTMLAnchorElement>("a.lic-link, a.btn-about-site, #btn-about-site");
    if (!link) return;
    e.preventDefault();
    const url = link.getAttribute("href");
    if (url) openUrl(url).catch((err) => console.error("打开链接失败:", err));
  });
  // Esc 关闭弹窗（与 litepure 一致）
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && $("aboutModal").classList.contains("show")) closeAbout();
  });
}

function escapeHtml(s: string): string {
  const map: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return s.replace(/[&<>"']/g, (c) => map[c]);
}

/* ===== 功能面板定义 ===== */
interface PanelDef {
  icon: string;
  title: string;
  desc: string;
  body: string;
  foot: string;
}

const P: Record<string, PanelDef> = {
  cert: {
    icon: '<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>',
    title: "生成签名证书",
    desc: "生成自签名 X.509 证书（.pem / .pfx），用于 PDF 数字签名。",
    body: `
      <div class="form-grid">
        <div class="field"><label>证书名称（CN）</label><input class="input" id="cert-cn" placeholder="例如：张三"></div>
        <div class="field"><label>组织（O）</label><input class="input" id="cert-org" placeholder="例如：群像设计工作室"></div>
        <div class="field"><label>有效期</label>
          <select class="select" id="cert-years"><option value="1">1 年</option><option value="2" selected>2 年</option><option value="3">3 年</option><option value="5">5 年</option><option value="10">10 年</option></select>
        </div>
        <div class="field"><label>保存格式</label>
          <select class="select" id="cert-format"><option value="pem" selected>.pem（证书与私钥合并单文件）</option><option value="pfx">.pfx（含密码保护）</option></select>
        </div>
        <div class="field full"><label>证书密码（.pfx 必填）</label>
          <input class="input" id="cert-pwd" type="password" placeholder="导出 .pfx 时设置的保护密码">
        </div>
        <div class="field full"><label>保存位置（.pem / .pfx）</label>
          <div class="input-row">
            <input class="input" id="cert-save" placeholder="选择保存位置" readonly>
            <button class="btn btn-secondary" data-cmd="pick" data-pick="save" data-target="cert-save">选择…</button>
          </div>
        </div>
      </div>
      <div class="field full" style="margin-top:14px;">
        <label>生成结果（证书与私钥已合并保存）</label>
        <textarea id="cert-result" class="input" readonly style="height:240px; min-height:140px; max-height:280px; flex:1 1 auto; padding:8px 12px; resize:vertical; font-family:ui-monospace,monospace; font-size:11px; line-height:1.5;" placeholder="点击「开始生成」后在此显示证书内容"></textarea>
      </div>`,
    foot: "自签名证书适合个人与内部使用；商业场景建议由 CA 机构签发。.pfx 含私钥并加密，密码请妥善保管。",
  },
  compress: {
    icon: '<svg viewBox="0 0 24 24"><polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" y1="10" x2="21" y2="3"/><line x1="3" y1="21" x2="10" y2="14"/></svg>',
    title: "压缩 PDF",
    desc: "压缩 PDF 文件体积，更易分享与存储。",
    body: `
      <div class="dropzone" data-cmd="pick" data-pick="pdf"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入 PDF 文件</b><span>或点击选择 · 仅支持单个 PDF 文件</span></div>
      <div class="form-grid">
        <div class="field full"><label>压缩级别</label>
          <select class="select" id="compress-level">
            <option value="0">无压缩（展开所有流，兼容性最佳）</option>
            <option value="1">轻度压缩（速度最快）</option>
            <option value="6" selected>标准压缩（推荐）</option>
            <option value="9">强力压缩（体积最小）</option>
          </select>
        </div>
        <div class="field full"><label>输出</label>
          <div class="fx-row">
            <label class="radio-check"><input type="radio" name="out" id="compress-inplace" checked><span class="dot"></span>原地覆盖</label>
            <label class="radio-check"><input type="radio" name="out" id="compress-out"><span class="dot"></span>生成新文件</label>
          </div>
        </div>
      </div>`,
    foot: "基于文档结构重建压缩，去除冗余对象；不改变文档内容与排版。",
  },
  jpg2pdf: {
    icon: '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>',
    title: "图片转 PDF",
    desc: "将 JPG / PNG 等图片合成一个 PDF 文档。",
    body: `
      <div class="dropzone" data-cmd="pick" data-pick="imgs"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入图片文件</b><span>或点击选择 · 支持 JPG / PNG / WebP · 多张图片按顺序合成</span></div>
      <div class="form-grid">
        <div class="field"><label>页面大小</label>
          <select class="select" id="jpg-pagesize">
            <option value="auto" selected>自动（按图片）</option>
            <option value="a4">A4</option>
            <option value="a3">A3</option>
            <option value="letter">Letter</option>
          </select>
        </div>
        <div class="field"><label>方向</label>
          <select class="select" id="jpg-orient">
            <option value="auto" selected>保持</option>
            <option value="portrait">纵向</option>
            <option value="landscape">横向</option>
          </select>
        </div>
        <div class="field"><label>边距（pt）</label>
          <select class="select" id="jpg-margin">
            <option value="0">无</option>
            <option value="10" selected>小（10）</option>
            <option value="20">中（20）</option>
            <option value="40">大（40）</option>
          </select>
        </div>
        <div class="field"><label>画质</label>
          <select class="select" id="jpg-quality">
            <option value="95">高质量</option>
            <option value="85" selected>标准</option>
            <option value="60">压缩</option>
          </select>
        </div>
      </div>
      <div class="form-grid">
        <div class="field full"><label>输出文件</label>
          <div class="input-row">
            <input class="input" id="jpg-out" placeholder="选择保存位置" readonly>
            <button class="btn btn-secondary" data-cmd="pick" data-pick="save" data-target="jpg-out">选择…</button>
          </div>
        </div>
      </div>`,
    foot: "每张图片生成一页 PDF，支持批量图片一次合成。",
  },
  rotate: {
    icon: '<svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><polyline points="21 3 21 8 16 8"/></svg>',
    title: "旋转 PDF",
    desc: "按角度旋转 PDF 页面的方向。",
    body: `
      <div class="dropzone" data-cmd="pick" data-pick="pdf"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入 PDF 文件</b><span>或点击选择 · 仅支持单个 PDF 文件</span></div>
      <div class="form-grid">
        <div class="field"><label>旋转角度</label>
          <select class="select" id="rot-angle"><option value="90" selected>顺时针 90°</option><option value="270">逆时针 90°</option><option value="180">旋转 180°</option></select>
        </div>
        <div class="field"><label>应用范围</label>
          <select class="select" id="rot-range"><option value="all" selected>全部页面</option><option value="odd">仅奇数页</option><option value="even">仅偶数页</option><option value="list">指定页</option></select>
          <input class="input hidden" id="rot-pages" style="margin-top:8px; width:220px;" placeholder="输入页码，如 1-3, 5">
        </div>
        <div class="field full"><label>输出</label>
          <div class="fx-row">
            <label class="radio-check"><input type="radio" name="out" id="rot-inplace" checked><span class="dot"></span>原地覆盖</label>
            <label class="radio-check"><input type="radio" name="out" id="rot-out"><span class="dot"></span>生成新文件</label>
          </div>
        </div>
      </div>`,
    foot: "旋转不影响文档内容，仅调整页面显示方向。",
  },
  text: {
    icon: '<svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>',
    title: "提取 PDF 文本",
    desc: "提取 PDF 中的文字内容，保存为 TXT 文件。",
    body: `
      <div class="dropzone" data-cmd="pick" data-pick="pdf"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入 PDF 文件</b><span>或点击选择 · 仅支持单个 PDF 文件</span></div>
      <div class="form-grid">
        <div class="field full"><label>提取范围</label>
          <select class="select" id="txt-range-mode">
            <option value="all" selected>全部页面</option>
            <option value="custom">指定页（如 1-3, 5）</option>
          </select>
          <input class="input hidden" id="txt-range" style="margin-top:8px; width:220px;" placeholder="输入页码，如 1-3, 5">
        </div>
        <div class="field full"><label>输出目录</label>
          <div class="input-row">
            <input class="input" id="txt-dir" placeholder="选择输出目录" readonly>
            <button class="btn btn-secondary" data-cmd="pick" data-pick="dir" data-target="txt-dir">选择…</button>
          </div>
        </div>
      </div>`,
    foot: "扫描件（纯图片）无法提取文字，需 OCR（暂不支持）。",
  },
  extract: {
    icon: '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>',
    title: "PDF 转图片",
    desc: "逐页渲染导出为图片，一页一张。",
    body: `
      <div class="dropzone" data-cmd="pick" data-pick="pdf"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入 PDF 文件</b><span>或点击选择 · 仅支持单个 PDF 文件</span></div>
      <div class="form-grid">
        <div class="field"><label>图片格式</label>
          <select class="select" id="ext-format"><option value="png" selected>PNG（无损）</option><option value="jpeg">JPEG（更小体积）</option><option value="webp">WebP</option></select>
        </div>
        <div class="field"><label>分辨率</label>
          <select class="select" id="ext-res"><option value="1">1× 原始</option><option value="2" selected>2× 高清</option><option value="3">3× 超清</option></select>
        </div>
        <div class="field full"><label>输出目录</label>
          <div class="input-row">
            <input class="input" id="ext-dir" placeholder="选择输出目录" readonly>
            <button class="btn btn-secondary" data-cmd="pick" data-pick="dir" data-target="ext-dir">选择…</button>
          </div>
        </div>
      </div>
      <div class="info-box">每页导出为独立图片，命名「页码_原文件名」；扫描件按页面渲染为位图。</div>`,
    foot: "基于页面渲染，文字与图形转为位图，便于预览与分享。",
  },
  sign: {
    // 与首页「PDF 签名」卡片一致的笔形图标（原先误用了无线电/信号塔图形）
    icon: '<svg viewBox="0 0 24 24"><path d="M20.24 12.24a6 6 0 0 0-8.49-8.49L5 10.5V19h8.5z"/><line x1="16" y1="8" x2="2" y2="22"/><line x1="17.5" y1="15" x2="9" y2="15"/></svg>',
    title: "PDF 数字签名",
    desc: "对 PDF 文档添加数字签名（RSA PKCS#1 v1.5 + SHA-256 的 CMS/PKCS#7 detached 签名），可被 Adobe / OpenSSL 等标准工具校验。",
    body: `
      <div class="field full"><label>待签名 PDF</label>
        <div class="dropzone" data-cmd="pick" data-pick="pdf"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入 PDF 文件</b><span>或点击选择</span></div>
      </div>
      <div class="field full"><label>签名证书（.pem / .pfx）</label>
        <div class="input-row"><input class="input" id="sign-cert" placeholder="选择证书文件（.pem 或 .pfx）" readonly><button class="btn btn-secondary" data-cmd="pick" data-pick="cert" data-target="sign-cert">选择…</button></div>
      </div>
      <div class="field full"><label>证书密码（.pfx 必填）</label>
        <input class="input" id="sign-pwd" type="password" placeholder=".pfx 文件的密码；.pem 留空">
      </div>
      <div class="field full"><label>输出</label>
        <div class="fx-row">
          <label class="radio-check"><input type="radio" name="signout" id="sign-inplace"><span class="dot"></span>原地覆盖</label>
          <label class="radio-check"><input type="radio" name="signout" id="sign-out" checked><span class="dot"></span>生成新文件</label>
        </div>
      </div>`,
    foot: "基于自签名或 CA 证书对文档进行数字签名；签名后可通过「验证签名」校验完整性与来源。",
  },
  verify: {
    icon: '<svg viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
    title: "验证签名",
    desc: "校验文档签名后是否被篡改，并列出签名者证书的全部信息供你自行判断。",
    body: `
      <div class="field full"><label>待验证 PDF</label>
        <div class="dropzone" data-cmd="pick" data-pick="pdf"><svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><b>拖入 PDF 文件</b><span>或点击选择</span></div>
      </div>
      <div class="field full" style="margin-top:14px;">
        <label>验证结果</label>
        <textarea id="verify-result" class="input" readonly style="height:240px; min-height:140px; max-height:280px; flex:1 1 auto; padding:8px 12px; resize:vertical; font-family:ui-monospace,monospace; font-size:12px; line-height:1.65; white-space:pre-wrap;"></textarea>
      </div>`,
    foot: "先校验文档完整性（内容是否被篡改、签名是否与证书公钥匹配），再呈现证书的使用者、签发者、有效期、密钥用途与指纹。本软件不校验信任链与吊销状态，因此不给出「可信 / 不可信」的结论——请依据证书信息自行判断。",
  },
};

/* ===== 面板运行状态 ===== */
let currentKey = "";
let currentFiles: string[] = [];

function openPanel(key: string): void {
  const p = P[key];
  if (!p) return;
  currentKey = key;
  currentFiles = [];
  $("home").classList.add("hidden");
  const panel = $("panel");
  panel.className = "panel active";
  // 运行按钮文案：cert 面板标题含「生成」，按钮只说「开始生成」；
  // 标题以「PDF」开头的面板补一个空格，避免出现「开始PDF 转图片」
  const runLabel = p.title.includes("生成") ? "生成" : p.title;
  panel.innerHTML = `
    <div class="panel-head">
      <button class="back" data-cmd="back"><svg viewBox="0 0 24 24"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg></button>
      <div class="p-icon">${p.icon}</div>
      <div>
        <h3>${p.title}</h3>
        <div class="p-desc">${p.desc}</div>
      </div>
    </div>
    <div class="panel-body">${p.body}</div>
    <div class="panel-foot">
      <div class="left">${p.foot}</div>
      <div class="right">
        <button class="btn btn-secondary" data-cmd="cancel">取消</button>
        <button class="btn btn-primary" data-cmd="run">${runLabel.startsWith("PDF") ? "开始 " : "开始"}${runLabel}</button>
      </div>
    </div>`;
  initPanelToggles();
  requestFitWindow();
}

/* ===== 页码输入框随模式显隐 =====
   「应用范围/提取范围」选「指定页/自定义」才显示页码输入框：此前输入框
   恒显示、可输入，其他模式下的内容被静默忽略——用户以为只转/只提取
   1-3 页，实际作用了整个文档（inplace 破坏性操作静默放大）。 */
function initPanelToggles(): void {
  const rotRange = document.getElementById("rot-range") as HTMLSelectElement | null;
  const rotPages = document.getElementById("rot-pages");
  if (rotRange && rotPages) {
    const sync = () => rotPages.classList.toggle("hidden", rotRange.value !== "list");
    rotRange.addEventListener("change", sync);
    sync();
  }
  const txtMode = document.getElementById("txt-range-mode") as HTMLSelectElement | null;
  const txtRange = document.getElementById("txt-range");
  if (txtMode && txtRange) {
    const sync = () => txtRange.classList.toggle("hidden", txtMode.value !== "custom");
    txtMode.addEventListener("change", sync);
    sync();
  }
}

// 操作进行中标志。PDF 的压缩/旋转若勾了「原地覆盖」，后端会写同一个文件；
// 若操作未结束时关闭面板、立刻重开同一功能再点「开始」，两个写会并发交错，
// 可能损坏原 PDF。inplace 是默认值，因此这条路径必须硬拦。
let running = false;

function closePanel(): void {
  if (running) {
    showMsg("info", "操作进行中，请等待完成后再返回");
    return;
  }
  $("panel").className = "panel";
  $("home").classList.remove("hidden");
  currentKey = "";
  currentFiles = [];
  requestFitWindow();
}

/* ===== 文件选择（对话框 + 拖拽） ===== */
async function pickFor(detail: string, targetId?: string): Promise<void> {
  try {
    if (detail === "save") {
      const isCert = targetId === "cert-save";
      const ext = isCert ? (($("cert-format") as HTMLSelectElement | null)?.value || "pem") : "pdf";
      const dest = await save({ defaultPath: `output.${ext}`, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
      if (dest && targetId) ($(targetId) as HTMLInputElement).value = dest;
      // 取消（dest 为 null）也必须 return：否则会落到下面的「打开 PDF」分支，
      // 凭空弹出一个用户没要求的对话框，还会把已选文件悄悄替换掉
      return;
    }
    if (detail === "dir") {
      const dir = await open({ directory: true });
      if (dir && targetId) {
        ($(targetId) as HTMLInputElement).value = Array.isArray(dir) ? dir[0] : dir;
      }
      return;
    }
    if (detail === "cert") {
      const f = await open({ multiple: false, filters: [{ name: "证书", extensions: ["pem", "p12", "pfx"] }] });
      if (f && targetId) {
        ($(targetId) as HTMLInputElement).value = Array.isArray(f) ? f[0] : f;
      }
      return;
    }
    // pdf / imgs（"pdfs" 取值从未被任何面板使用，已移除）
    const multiple = detail === "imgs";
    const filters =
      detail === "imgs"
        ? [{ name: "图片", extensions: ["jpg", "jpeg", "png", "webp", "bmp"] }]
        : [{ name: "PDF", extensions: ["pdf"] }];
    const picked = await open({ multiple, filters });
    if (!picked) return;
    const list = Array.isArray(picked) ? picked : [picked];
    currentFiles = list;
    updateDropzone(list);
  } catch (e) {
    // 对话框/插件异常此前只进 console，用户看到的是「点了没反应」
    console.error(e);
    showMsg("error", "选择文件失败：" + String(e));
  }
}

function updateDropzone(list: string[]): void {
  const dz = document.querySelector<HTMLElement>("#panel .dropzone");
  if (!dz) return;
  if (list.length > 0) {
    dz.classList.add("has-file");
    const names = list.map((p) => p.split(/[\\/]/).pop() || p).slice(0, 3).join("、");
    dz.querySelector("b")!.textContent = `已选择 ${list.length} 个文件`;
    dz.querySelector("span")!.textContent = names + (list.length > 3 ? ` 等` : "");
  } else {
    dz.classList.remove("has-file");
  }
  requestFitWindow();
}

async function initDragDrop(): Promise<void> {
  await getCurrentWebview().onDragDropEvent((event) => {
    const t = event.payload.type;
    const dz = document.querySelector<HTMLElement>("#panel .dropzone");
    if (t === "over") dz?.classList.add("over");
    else if (t === "leave") dz?.classList.remove("over");
    else if (t === "drop") {
      dz?.classList.remove("over");
      if (!currentKey) return;
      // 拖放只支持 PDF 与图片：证书面板没有拖放区，证书文件请点「选择…」按钮
      const isImgs = currentKey === "jpg2pdf";
      const exts = isImgs ? ["jpg", "jpeg", "png", "webp", "bmp"] : ["pdf"];
      const list = event.payload.paths.filter((p: string) => {
        const e = p.split(".").pop()?.toLowerCase() || "";
        return exts.includes(e);
      });
      if (list.length === 0) {
        showMsg("error", "拖入的文件格式不支持（证书文件 .pem/.pfx 请点击「选择…」按钮选取）");
        return;
      }
      // 单文件面板（压缩 / 旋转 / 提取 / 签名 / 验签）只处理第一个：
      // 此前整份 list 被存进去，界面显示「已选择 3 个文件」而实际只用到第 1 个，
      // 用户会误以为三个都被处理了
      if (!isImgs && list.length > 1) {
        currentFiles = [list[0]];
        updateDropzone(currentFiles);
        showMsg("info", `本面板一次只处理一个 PDF，已选择：${list[0].split(/[\\/]/).pop() || list[0]}`);
        return;
      }
      currentFiles = list;
      updateDropzone(list);
    }
  });
}

/* ===== 运行当前面板功能 ===== */
async function runCurrent(): Promise<void> {
  // 证书生成无需选择输入文件（仅选保存位置），其余功能均需先选文件
  if (running) {
    showMsg("info", "上一个操作尚未完成，请稍候");
    return;
  }
  if (currentKey !== "cert" && currentFiles.length === 0) {
    showMsg("error", "请先选择文件");
    return;
  }
  const k = currentKey;
  // 快照：进行中若用户拖入新文件换了 currentFiles，本次操作仍须作用于原文件，
  // 否则会出现「以为在压 A、实际压了 B」。
  const filesSnapshot = currentFiles.slice();
  const targetFile = filesSnapshot[0];
  const btn = document.querySelector<HTMLButtonElement>('#panel [data-cmd="run"]');
  if (btn) btn.disabled = true;
  running = true;
  try {
    let msg = "";
    if (k === "compress") {
      const inplace = ($("compress-inplace") as HTMLInputElement).checked;
      const level = Number(($("compress-level") as HTMLSelectElement).value || "6");
      const out = await invoke<string>("pdf_compress", { path: targetFile, inplace, level });
      msg = `压缩完成：${out}`;
    } else if (k === "jpg2pdf") {
      const outPath = ($("jpg-out") as HTMLInputElement).value;
      const page_size = ($("jpg-pagesize") as HTMLSelectElement).value;
      const orientation = ($("jpg-orient") as HTMLSelectElement).value;
      const margin = Number(($("jpg-margin") as HTMLSelectElement).value || "0");
      const quality = Number(($("jpg-quality") as HTMLSelectElement).value || "85");
      const out = await invoke<string>("images_to_pdf", { paths: filesSnapshot, outPath, pageSize: page_size, orientation, margin, quality });
      msg = `已生成：${out}`;
    } else if (k === "rotate") {
      const angle = Number(($("rot-angle") as HTMLSelectElement).value);
      let pages = ($("rot-range") as HTMLSelectElement).value;
      if (pages === "list") {
        const v = ($("rot-pages") as HTMLInputElement).value.trim();
        // 留空不再静默回落为「全部页面」：用户以为只转指定页，实际会旋转整个文档
        if (!v) {
          showMsg("error", "请输入要旋转的页码（如 1-3, 5），或把「应用范围」改回「全部页面」");
          return;
        }
        pages = `list:${v}`;
      }
      const inplace = ($("rot-inplace") as HTMLInputElement).checked;
      const out = await invoke<string>("pdf_rotate", { path: targetFile, angle, pages, inplace });
      msg = `旋转完成：${out}`;
    } else if (k === "text") {
      const custom = ($("txt-range-mode") as HTMLSelectElement).value === "custom";
      const range = custom ? ($("txt-range") as HTMLInputElement).value.trim() : "";
      // 与 rotate 分支同理：留空不再静默回落为「全部页面」——后端把空 range
      // 解释为全部，用户以为只提取指定页，实际会导出整份文档。
      if (custom && !range) {
        showMsg("error", "请输入要提取的页码（如 1-3, 5），或把「提取范围」改回「全部页面」");
        return;
      }
      const out = await invoke<string>("pdf_extract_text", { path: targetFile, outDir: ($("txt-dir") as HTMLInputElement).value, range });
      msg = `已保存：${out}`;
    } else if (k === "extract") {
      await runPdfToImages();
      return;
    } else if (k === "cert") {
      const out = ($("cert-save") as HTMLInputElement).value;
      if (!out) {
        showMsg("error", "请先选择证书保存位置");
        return;
      }
      const format = ($("cert-format") as HTMLSelectElement).value || "pem";
      const pwdEl = $("cert-pwd") as HTMLInputElement;
      const password = pwdEl.value || "";
      if (format === "pfx" && !password) {
        showMsg("error", "导出 .pfx 需要设置证书密码");
        return;
      }
      // 口令读入局部变量并校验通过；后端成功后才清空输入框（与签名面板一致）——
      // 提前清空会让后端失败（磁盘满/目录不可写等）的用户被迫重输
      const pem = await invoke<string>("gen_cert", {
        cn: ($("cert-cn") as HTMLInputElement).value,
        org: ($("cert-org") as HTMLInputElement).value,
        years: Number(($("cert-years") as HTMLSelectElement).value || "2"),
        algo: "rsa2048",
        format,
        password,
        out,
      });
      pwdEl.value = "";
      const ta = document.getElementById("cert-result") as HTMLTextAreaElement | null;
      if (ta) ta.value = pem;
      showMsg("success", `证书已生成并保存（RSA 2048 ${format === "pfx" ? "PFX" : "PEM"}）`);
      if (format === "pem") {
        // .pem 导出时私钥以明文落盘（Rust 端不加密），必须明确告知风险
        showMsg("info", "⚠️ 私钥已以明文保存，请勿分享或上传该文件；需要密码保护请改用 .pfx");
      }
      return;
    } else if (k === "sign") {
      const cert = ($("sign-cert") as HTMLInputElement).value;
      if (!cert) {
        showMsg("error", "请选择签名证书（.pem 或 .pfx）");
        return;
      }
      const pwdEl = $("sign-pwd") as HTMLInputElement;
      const password = pwdEl.value || "";
      const inplace = ($("sign-inplace") as HTMLInputElement).checked;
      const out = await invoke<string>("sign_pdf", { path: targetFile, cert, password, inplace });
      // 口令在 invoke 成功返回后才清空：此前 invoke 前就清空，后端失败
      // （密码错误/证书问题）会让用户被迫重输，与 cert 分支的行为也不一致
      pwdEl.value = "";
      showMsg("success", `签名完成：${out}`);
      return;
    } else if (k === "verify") {
      const ta = document.getElementById("verify-result") as HTMLTextAreaElement | null;
      try {
        const out = await invoke<string>("verify_pdf", { path: targetFile });
        if (ta) ta.value = out;
        showMsg("success", "验证完成，结果见下方");
      } catch (err) {
        // 失败结论（签名被篡改/多签名/算法不支持）此前只进 3 秒 toast，
        // 结果框保持空白，用户回看或截图时什么都找不到
        if (ta) ta.value = "验证失败：\n" + String(err);
        showMsg("error", "验证失败：" + String(err));
      }
      return;
    } else {
      throw new Error(`未实现的功能分支: ${k}`);
    }
    showMsg("success", msg);
  } catch (e) {
    showMsg("error", String(e));
  } finally {
    running = false;
    if (btn) btn.disabled = false;
  }
}

/* ===== PDF 转图片（前端 pdf.js 渲染，逐页导出） ===== */
function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const len = bin.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onloadend = () => resolve(r.result as string);
    r.onerror = () => reject(r.error);
    r.readAsDataURL(blob);
  });
}

// 渲染上限：页数与单页画布像素。scale × devicePixelRatio 会把尺寸成倍放大，
// 大 PDF 若不设上限会瞬间吃满内存并崩溃（OOM）。
const MAX_EXPORT_PAGES = 200;
const MAX_CANVAS_PIXELS = 40_000_000; // 约 160MB RGBA 位图

async function runPdfToImages(): Promise<void> {
  const path = currentFiles[0];
  if (!path) {
    showMsg("error", "请先选择 PDF 文件");
    return;
  }
  const format = ($("ext-format") as HTMLSelectElement).value || "png";
  const scale = Number(($("ext-res") as HTMLSelectElement).value || "2");
  let outDir = ($("ext-dir") as HTMLInputElement).value.trim();
  if (!outDir) {
    // 按源路径中出现的分隔符拼接，否则 UNC 路径（\\server\share\a.pdf）会被拼成 /server/share
    const sep = path.includes("\\") ? "\\" : "/";
    outDir = path.split(/[\\/]/).slice(0, -1).join(sep) || ".";
  }
  const mime = format === "jpeg" ? "image/jpeg" : format === "webp" ? "image/webp" : "image/png";
  const ext = format === "jpeg" ? "jpg" : format;
  const stem = path.split(/[\\/]/).pop()?.replace(/\.pdf$/i, "") || "page";
  try {
    let b64 = await invoke<string>("read_file_base64", { path });
    const bytes = base64ToBytes(b64);
    b64 = ""; // 尽早丢弃 base64 字符串：它与 bytes 同时存活，峰值会多占 4/3 份原体积
    const doc = await pdfjsLib.getDocument({ data: bytes }).promise;
    let ok = 0;
    try {
      const total = doc.numPages;
      if (total > MAX_EXPORT_PAGES) {
        showMsg("error", `PDF 共 ${total} 页，单次最多导出 ${MAX_EXPORT_PAGES} 页`);
        return;
      }
      const dpr = window.devicePixelRatio || 1;
      for (let i = 1; i <= total; i++) {
        const page = await doc.getPage(i);
        const canvas = document.createElement("canvas");
        // try/finally：页数超限、画布上下文失败、toBlob 失败等早退路径同样必须
        // 归还资源 —— 此前这些 return 都落在 cleanup 之前，最后一页白占着内存
        try {
          const viewport = page.getViewport({ scale: scale * dpr });
          const w = Math.ceil(viewport.width);
          const h = Math.ceil(viewport.height);
          // 先算尺寸再建画布：超限直接中止，避免申请出 OOM 级的位图
          if (w * h > MAX_CANVAS_PIXELS) {
            showMsg("error", `第 ${i} 页渲染尺寸过大（${w}×${h}），请降低「分辨率」后重试。已导出 ${ok} 页`);
            return;
          }
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext("2d");
          if (!ctx) {
            showMsg("error", `无法创建画布上下文。已导出 ${ok} 页`);
            return;
          }
          if (mime === "image/jpeg") {
            ctx.fillStyle = "#ffffff";
            ctx.fillRect(0, 0, canvas.width, canvas.height);
          }
          await page.render({ canvasContext: ctx, viewport }).promise;
          const blob = await new Promise<Blob | null>((res) => canvas.toBlob((b) => res(b), mime, 0.92));
          if (!blob) {
            showMsg("error", `第 ${i} 页导出失败。已导出 ${ok} 页`);
            return;
          }
          const dataUrl = await blobToDataUrl(blob);
          const name = `${String(i).padStart(3, "0")}_${stem}.${ext}`;
          const sep = outDir.includes("\\") ? "\\" : "/";
          const outPath = outDir.replace(/[\\/]$/, "") + sep + name;
          await invoke("write_file_base64", { path: outPath, data: dataUrl });
          ok++;
        } finally {
          // 每页用完立刻归还位图与 pdf.js 内部资源：200 页 × 每页最高 160MB 会打满内存
          page.cleanup();
          canvas.width = 0;
          canvas.height = 0;
        }
      }
    } finally {
      // 无论成功、失败还是中途 return 都要销毁文档：doc 持有 worker 端的整份
      // 文档数据，此前从不销毁，反复导出会一直累积到数百 MB
      try { await doc.destroy(); } catch { /* 忽略销毁失败 */ }
    }
    showMsg("success", `已导出 ${ok} 页图片到：${outDir}`);
  } catch (e) {
    // 加密 / 损坏的 PDF 抛的是英文原始异常（PasswordException / InvalidPDFException），
    // 直接拼接出来用户看不懂，这里换成明确的中文提示
    const ename = (e as { name?: string })?.name;
    if (ename === "PasswordException") {
      showMsg("error", "该 PDF 已加密，暂不支持打开加密文件");
    } else if (ename === "InvalidPDFException") {
      showMsg("error", "文件已损坏或不是有效的 PDF");
    } else {
      showMsg("error", "PDF 转图片失败：" + String(e));
    }
  }
}

/* ===== 全局事件委托（无内联 JS，符合 CSP script-src 'self'） ===== */
function initDelegation(): void {
  document.addEventListener("click", (e) => {
    const target = e.target as HTMLElement;
    const open = target.closest<HTMLElement>("[data-open]");
    if (open && open.dataset.open) {
      openPanel(open.dataset.open);
      return;
    }
    const cmd = target.closest<HTMLElement>("[data-cmd]");
    if (!cmd || !cmd.dataset.cmd) return;
    switch (cmd.dataset.cmd) {
      case "back":
      case "cancel":
        closePanel();
        break;
      case "run":
        void runCurrent();
        break;
      case "pick":
        void pickFor(cmd.dataset.pick || "pdf", cmd.dataset.target);
        break;
    }
  });
  // 首页功能卡片键盘可达：Enter / 空格触发（卡片带 tabindex=0 role=button）
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const card = (e.target as HTMLElement).closest<HTMLElement>("[data-open]");
    if (card && card.dataset.open) {
      e.preventDefault();
      openPanel(card.dataset.open);
    }
  });
}

/* ===== 初始化 ===== */
initTheme();
initDelegation();
void initAbout();
if (hasTauri) {
  initWindowControls();
  void initDragDrop();
  requestFitWindow();
  void document.fonts.ready.then(() => requestFitWindow());
}

/* ===== 原生软件感：禁右键菜单（输入框保留，便于粘贴） ===== */
document.addEventListener("contextmenu", (e) => {
  const t = e.target;
  if (t instanceof HTMLElement && t.closest("input, textarea, [contenteditable]")) return;
  e.preventDefault();
});
