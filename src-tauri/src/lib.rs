mod engine;

use base64::Engine;
use serde_json::Value;
use tauri::Manager;

/// 基础路径校验：绝对路径且存在（防御非法参数注入）。用于图片等非 PDF 输入。
fn validate_abs(p: &str) -> Result<(), String> {
    let path = std::path::Path::new(p);
    if !path.is_absolute() {
        return Err(format!("路径必须是绝对路径: {p}"));
    }
    if !path.exists() {
        return Err(format!("路径不存在: {p}"));
    }
    Ok(())
}

/// PDF 输入校验：在 validate_abs 基础上额外要求 .pdf 扩展名（不区分大小写）
fn validate_path(p: &str) -> Result<(), String> {
    validate_abs(p)?;
    let is_pdf = std::path::Path::new(p)
        .extension()
        .map(|e| e.to_ascii_lowercase().to_string_lossy() == "pdf")
        .unwrap_or(false);
    if !is_pdf {
        return Err(format!("仅支持 PDF 文件: {p}"));
    }
    Ok(())
}

/// 输出路径校验：为空则使用默认位置；非空必须为绝对路径（防止越权写向任意位置）。
/// 输出均由用户通过保存对话框选定，天然限定在用户授权范围内。
fn validate_out(p: &str) -> Result<(), String> {
    if p.trim().is_empty() {
        return Ok(());
    }
    let path = std::path::Path::new(p);
    if !path.is_absolute() {
        return Err(format!("输出路径必须是绝对路径: {p}"));
    }
    Ok(())
}

// 长路径前缀统一复用 engine::pdf::win_long_path（唯一实现，且能正确处理 UNC）。
// 保留 lwp 别名，使既有调用点无需改动。
use crate::engine::pdf::win_long_path as lwp;

/// 应用信息（供「版权信息」弹窗显示）—— 版本/作者/版权与 tauri.conf.json 单一数据源
#[tauri::command]
fn get_app_info(app: tauri::AppHandle) -> Value {
    let cfg = app.config();
    let version = app.package_info().version.to_string();
    // 只返回前端 shownKeys 实际展示的字段：此前多算的「作者」「语言」
    // 会被前端过滤掉，属于白算白传
    serde_json::json!({
        "名称": cfg.product_name.clone().unwrap_or_else(|| "轻签 LiteSign".into()),
        "版本": version,
        "版权": cfg.bundle.copyright.clone().unwrap_or_else(|| "© 群像设计工作室".into()),
    })
}

/// 开源项目清单条目（与关于弹窗「开源项目致谢」一致）
#[derive(serde::Serialize)]
struct LicenseItem {
    n: String,
    a: String,
    l: String,
    u: String,
}

/// 开源项目清单（实际打包并在运行时使用的直接依赖），供关于弹窗展示
#[tauri::command]
fn get_licenses() -> Vec<LicenseItem> {
    licenses()
}

/// 开源项目清单（与官网 / 关于弹窗一致）
fn licenses() -> Vec<LicenseItem> {
    vec![
        LicenseItem { n: "Tauri".into(), a: "Tauri Contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/tauri-apps/tauri".into() },
        LicenseItem { n: "tauri-plugin-dialog".into(), a: "Tauri Contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/tauri-apps/plugins-workspace".into() },
        LicenseItem { n: "tauri-plugin-opener".into(), a: "Tauri Contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/tauri-apps/plugins-workspace".into() },
        LicenseItem { n: "serde".into(), a: "David Tolnay".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/serde-rs/serde".into() },
        LicenseItem { n: "serde_json".into(), a: "David Tolnay".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/serde-rs/json".into() },
        LicenseItem { n: "base64".into(), a: "Marshall Pierce".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/marshallpierce/rust-base64".into() },
        LicenseItem { n: "lopdf".into(), a: "Junfeng Liu".into(), l: "MIT".into(), u: "https://github.com/J-F-Liu/lopdf".into() },
        LicenseItem { n: "image".into(), a: "The image-rs Developers".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/image-rs/image".into() },
        LicenseItem { n: "rcgen".into(), a: "The rustls Team".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/rustls/rcgen".into() },
        LicenseItem { n: "time".into(), a: "Jacob Pratt, Time contributors".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/time-rs/time".into() },
        LicenseItem { n: "flate2".into(), a: "Alex Crichton, Josh Triplett".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/rust-lang/flate2-rs".into() },
        LicenseItem { n: "rsa".into(), a: "RustCrypto Developers".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/RustCrypto/RSA".into() },
        LicenseItem { n: "sha2".into(), a: "RustCrypto Developers".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/RustCrypto/hashes".into() },
        LicenseItem { n: "x509-cert".into(), a: "RustCrypto Developers".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/RustCrypto/formats".into() },
        LicenseItem { n: "hex".into(), a: "KokaKiwi".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/KokaKiwi/rust-hex".into() },
        LicenseItem { n: "indexmap".into(), a: "indexmap contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/indexmap-rs/indexmap".into() },
        LicenseItem { n: "p12-keystore".into(), a: "Dmitry Pankratov".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/ancwrd1/p12-keystore".into() },
        LicenseItem { n: "rand".into(), a: "The Rand Project Developers".into(), l: "MIT OR Apache-2.0".into(), u: "https://github.com/rust-random/rand".into() },
        LicenseItem { n: "@tauri-apps/api".into(), a: "Tauri Contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/tauri-apps/tauri".into() },
        LicenseItem { n: "@tauri-apps/plugin-dialog".into(), a: "Tauri Contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/tauri-apps/plugins-workspace".into() },
        LicenseItem { n: "@tauri-apps/plugin-opener".into(), a: "Tauri Contributors".into(), l: "Apache-2.0 OR MIT".into(), u: "https://github.com/tauri-apps/plugins-workspace".into() },
        LicenseItem { n: "pdf.js".into(), a: "Mozilla Foundation".into(), l: "Apache-2.0".into(), u: "https://github.com/mozilla/pdf.js".into() },
        LicenseItem { n: "Inter".into(), a: "The Inter Project Authors".into(), l: "OFL-1.1".into(), u: "https://github.com/rsms/inter".into() },
        LicenseItem { n: "Source Han Sans".into(), a: "Adobe".into(), l: "OFL-1.1".into(), u: "https://github.com/adobe-fonts/source-han-sans".into() },
    ]
}

/// 许可证全文条目（编译期嵌入，供关于弹窗离线查看）
#[derive(serde::Serialize)]
struct LicenseText {
    id: String,
    title: String,
    text: String,
}

/// 许可证全文（含各组件版权声明与许可条款）
#[tauri::command]
fn get_license_texts() -> Vec<LicenseText> {
    vec![
        LicenseText { id: "MIT".into(), title: "MIT License".into(), text: include_str!("../../licenses/MIT.txt").into() },
        LicenseText { id: "Apache-2.0".into(), title: "Apache License, Version 2.0".into(), text: include_str!("../../licenses/Apache-2.0.txt").into() },
        LicenseText { id: "BSD-2-Clause".into(), title: "BSD 2-Clause License".into(), text: include_str!("../../licenses/BSD-2-Clause.txt").into() },
        LicenseText { id: "BSD-3-Clause".into(), title: "BSD 3-Clause License".into(), text: include_str!("../../licenses/BSD-3-Clause.txt").into() },
        LicenseText { id: "ISC".into(), title: "ISC License".into(), text: include_str!("../../licenses/ISC.txt").into() },
        LicenseText { id: "Zlib".into(), title: "zlib License".into(), text: include_str!("../../licenses/Zlib.txt").into() },
        LicenseText { id: "MPL-2.0".into(), title: "Mozilla Public License Version 2.0".into(), text: include_str!("../../licenses/MPL-2.0.txt").into() },
        LicenseText { id: "Unicode-3.0".into(), title: "Unicode License v3".into(), text: include_str!("../../licenses/Unicode-3.0.txt").into() },
        LicenseText { id: "Unlicense".into(), title: "The Unlicense".into(), text: include_str!("../../licenses/Unlicense.txt").into() },
        LicenseText { id: "0BSD".into(), title: "BSD Zero Clause License".into(), text: include_str!("../../licenses/0BSD.txt").into() },
        LicenseText { id: "CC0-1.0".into(), title: "Creative Commons CC0 1.0 Universal".into(), text: include_str!("../../licenses/CC0-1.0.txt").into() },
        LicenseText { id: "MIT-0".into(), title: "MIT No Attribution".into(), text: include_str!("../../licenses/MIT-0.txt").into() },
        LicenseText { id: "OFL-1.1".into(), title: "SIL Open Font License 1.1".into(), text: include_str!("../../licenses/OFL-1.1.txt").into() },
    ]
}

// ---------- PDF 操作命令 ----------

#[tauri::command]
async fn pdf_compress(path: String, inplace: bool, level: u8) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_path(&path)?;
        engine::compress(&path, inplace, level)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pdf_rotate(path: String, angle: i64, pages: String, inplace: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_path(&path)?;
        engine::rotate(&path, angle, &pages, inplace)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pdf_extract_text(path: String, out_dir: String, range: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_path(&path)?;
        validate_out(&out_dir)?;
        engine::extract_text(&path, &out_dir, &range)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn images_to_pdf(
    paths: Vec<String>,
    out_path: String,
    page_size: String,
    orientation: String,
    margin: u32,
    quality: u8,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // 逐个校验并报告具体哪个文件无效：此前任一失效整批 Err，提示只有一条笼统错误
        let bad: Vec<String> = paths
            .iter()
            .filter(|p| validate_abs(p).is_err())
            .map(|p| {
                p.rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(p)
                    .to_string()
            })
            .collect();
        if !bad.is_empty() {
            return Err(format!("以下图片无效或不可读取：{}", bad.join("、")));
        }
        validate_out(&out_path)?;
        engine::images_to_pdf(&paths, &out_path, &page_size, &orientation, margin, quality)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------- 证书生成（已实现） ----------

#[tauri::command]
async fn gen_cert(cn: String, org: String, years: u32, algo: String, format: String, password: String, out: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_out(&out)?;
        engine::gen_cert(&cn, &org, years, &algo, &format, &password, &out)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------- 文件读写辅助（供前端 PDF 渲染 / 图片导出） ----------
// 与 liteview 一致：前端在 WebView2 内用纯 JS 库（pdf.js）真实渲染页面为位图，
// 再回传 base64 由本命令落盘，避免在 Rust 端引入不稳定的 C++ 渲染绑定。

#[tauri::command]
async fn read_file_base64(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_abs(&path)?;
        // base64 通道会层层放大体积：原文件 → base64(×4/3) → JSON 序列化拷贝 →
        // 前端 atob 的二进制串 + Uint8Array → pdf.js 内部副本，峰值可达原文件的 4~5 倍。
        // 原先 200MB 的上限会让进程峰值直接上 GB（实测 WebView 侧还要再加 470MB+），
        // 这里收紧到 50MB，把峰值压在 250MB 量级。
        const MAX_SIZE: u64 = 50 * 1024 * 1024;
        let p = std::path::Path::new(&path);
        let meta = std::fs::metadata(p).map_err(|e| e.to_string())?;
        if meta.len() > MAX_SIZE {
            return Err("文件过大（超过 50MB），已阻止读取：PDF 转图片需要整份文档进入内存，\
                        过大文件会导致界面无响应"
                .into());
        }
        let bytes = std::fs::read(p).map_err(|e| e.to_string())?;
        Ok(base64::engine::general_purpose::STANDARD.encode(&bytes))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 将 base64（或 data URL）字节写入文件；用于把前端渲染得到的图片落盘。
#[tauri::command]
async fn write_file_base64(path: String, data: String) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("输出路径不能为空".into());
    }
    validate_out(&path)?;
    // 本命令只用于把前端渲染出的页面位图落盘，收紧为图片扩展名，
    // 否则等同于开放了一个「向任意绝对路径写入任意字节」的入口
    let ext = std::path::Path::new(&path)
        .extension()
        .map(|e| e.to_ascii_lowercase().to_string_lossy().to_string())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "bmp") {
        return Err(format!(
            "只允许写出图片文件（png / jpg / webp / bmp），当前后缀为 .{ext}"
        ));
    }
    let path = lwp(&path);
    tauri::async_runtime::spawn_blocking(move || {
        // 兼容 "data:image/png;base64,...." 前缀
        let b64 = data.split(',').last().unwrap_or(&data);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("base64 解码失败: {e}"))?;
        // 与其余输出路径一致：目标已存在时自动加序号（001_x.png → 001_x_1.png），
        // 绝不静默覆盖 —— 此前重复导出同名页图会直接覆盖旧文件
        let mut target = std::path::PathBuf::from(&path);
        let mut n = 1u32;
        while target.exists() {
            let stem = target
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "output".into());
            let ext = target
                .extension()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            target = target.with_file_name(if ext.is_empty() {
                format!("{stem}_{n}")
            } else {
                format!("{stem}_{n}.{ext}")
            });
            n += 1;
        }
        // 原子写（临时文件 + rename，atomic_write 内部自建父目录），
        // 避免落盘中断留下半截图片；win_long_path 幂等，重复加前缀无副作用
        engine::pdf::atomic_write(&target, &bytes)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------- 数字签名 / 验签（真实实现） ----------
// RSA PKCS#1 v1.5 + SHA-256，生成标准 CMS/PKCS#7 detached 容器（adbe.pkcs7.detached），
// 可被 Adobe / OpenSSL 等标准工具校验。加密（pdf_encrypt）按产品决策暂不提供。

#[tauri::command]
async fn sign_pdf(
    path: String,
    cert: String,
    password: String,
    inplace: bool,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_path(&path)?;
        // password 按值传入：引擎内部用完即清零，避免口令长期驻留内存
        engine::sign_pdf(&path, &cert, password, inplace)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn verify_pdf(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_path(&path)?;
        engine::verify_pdf(&path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // 高 DPI（如系统 200% 缩放）下任务栏/开始菜单需要足够大的窗口图标位图，
            // 显式设置 256px 高清图标（任何 DPI 下都是缩小显示）
            if let Some(win) = app.get_webview_window("main") {
                win.set_icon(tauri::include_image!("./icons/128x128@2x.png"))?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            pdf_compress,
            pdf_rotate,
            pdf_extract_text,
            images_to_pdf,
            gen_cert,
            read_file_base64,
            write_file_base64,
            sign_pdf,
            verify_pdf,
            get_licenses,
            get_license_texts
        ])
        .run(tauri::generate_context!())
        .expect("error while running LiteSign");
}
