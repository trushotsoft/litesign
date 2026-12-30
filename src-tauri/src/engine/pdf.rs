// 轻签 LiteSign · PDF 引擎
// 基于 lopdf 0.34（MIT）实现 PDF 常见操作；
// 已内置：自签名证书生成（rcgen）、CMS/PKCS#7 detached 数字签名与验签（RSA PKCS#1 v1.5 + SHA-256）。
// 按产品决策不提供 PDF 加密（pdf_encrypt）。

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::write::ZlibEncoder;
use flate2::Compression as FlateLevel;
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256};
use time::OffsetDateTime;

use hex;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

use p12_keystore::{
    Certificate as P12Certificate, KeyStore, KeyStoreEntry, LocalKeyId, PrivateKey,
    PrivateKeyChain, Pkcs12ImportPolicy,
};

use crate::engine::cms;

use image::imageops;

// ---------- 工具 ----------

fn file_stem(path: &str) -> String {
    Path::new(path)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".into())
}

/// 规范化路径以突破 Windows 260 字符限制：补齐 `\\?\` 长路径前缀（UNC 走 `\\?\UNC\`）。
/// 非 Windows 平台原样返回。
///
/// 全项目统一使用本函数处理「可能超长或为 UNC」的路径，避免在 lib.rs 等处各写一份
/// 行为不一致的实现（此前 lib.rs 的 lwp 不识别 UNC，会把 `\\server\share\x` 错误地
/// 拼成 `\\?\\server\share\x`）。
#[cfg(windows)]
pub fn win_long_path(p: &str) -> String {
    let t = p.replace('/', "\\");
    if t.starts_with("\\\\?\\") {
        return t;
    }
    if t.starts_with("\\\\") {
        return format!("\\\\?\\UNC\\{}", &t[2..]);
    }
    format!("\\\\?\\{}", t)
}

#[cfg(not(windows))]
pub fn win_long_path(p: &str) -> String {
    p.to_string()
}

/// 解析页码规格："1-3,5,8-10" → 页码集合（1 起）。
/// total 为文档实际总页数：超出总页数直接报错，避免 `1-4000000000` 之类的输入
/// 把数十亿个页码插进 HashSet 而耗尽内存。
fn parse_page_list(spec: &str, total: u32) -> Result<HashSet<u32>, String> {
    let mut set = HashSet::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let a: u32 = a.trim().parse().map_err(|_| format!("页码格式错误: {part}"))?;
            let b: u32 = b.trim().parse().map_err(|_| format!("页码格式错误: {part}"))?;
            if a == 0 || b < a {
                return Err(format!("页码范围无效: {part}"));
            }
            if b > total {
                return Err(format!("页码超出文档范围（共 {total} 页）: {part}"));
            }
            for p in a..=b {
                set.insert(p);
            }
        } else {
            let p: u32 = part.parse().map_err(|_| format!("页码格式错误: {part}"))?;
            if p == 0 {
                return Err("页码从 1 开始".into());
            }
            if p > total {
                return Err(format!("页码超出文档范围（共 {total} 页）: {part}"));
            }
            set.insert(p);
        }
    }
    if set.is_empty() {
        return Err("未指定页面".into());
    }
    Ok(set)
}

/// 页面选择规格 → 选中页码集合（total 为总页数）
/// 支持 "all"（全部）/ "odd" / "even" / "list:1-3,5"
fn select_pages(spec: &str, total: u32) -> Result<HashSet<u32>, String> {
    let spec = spec.trim();
    if spec == "all" || spec.is_empty() {
        return Ok((1..=total).collect());
    }
    if spec == "odd" {
        return Ok((1..=total).filter(|p| p % 2 == 1).collect());
    }
    if spec == "even" {
        return Ok((1..=total).filter(|p| p % 2 == 0).collect());
    }
    if let Some(list) = spec.strip_prefix("list:") {
        return parse_page_list(list, total);
    }
    parse_page_list(spec, total)
}

/// 输出路径：inplace 覆盖原文件；否则同目录加后缀（自动避免覆盖已有文件）
fn resolve_output(path: &str, inplace: bool, suffix: &str) -> Result<PathBuf, String> {
    let orig = Path::new(path);
    if inplace {
        return Ok(orig.to_path_buf());
    }
    let stem = file_stem(path);
    let ext = orig
        .extension()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "pdf".into());
    let dir = orig.parent().unwrap_or_else(|| Path::new("."));
    let mut p = dir.join(format!("{stem}_{suffix}.{ext}"));
    let mut n = 1;
    while p.exists() {
        p = dir.join(format!("{stem}_{suffix}_{n}.{ext}"));
        n += 1;
    }
    Ok(p)
}

/// 输出目录模式：out_dir 非空则写入该目录（同名自动加序号）
fn resolve_out_dir(path: &str, out_dir: &str, name: &str) -> Result<PathBuf, String> {
    let dir = if out_dir.trim().is_empty() {
        Path::new(path).parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        let d = Path::new(out_dir);
        std::fs::create_dir_all(d).map_err(|e| format!("创建输出目录失败: {e}"))?;
        d.to_path_buf()
    };
    let mut p = dir.join(name);
    let mut n = 1;
    while p.exists() {
        let stem = file_stem(&name);
        let ext = Path::new(&name).extension().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        p = dir.join(if ext.is_empty() { format!("{stem}_{n}") } else { format!("{stem}_{n}.{ext}") });
        n += 1;
    }
    Ok(p)
}

// ---------- 压缩（重建保存） ----------

/// 检测文档是否已含数字签名（存在合法形态的 /ByteRange 数组即视为已签名）。
/// compress/rotate 都是整文件重序列化，对象偏移全部变化，已有签名必然失效 ——
/// 必须在动手前拦下，否则用户拿到「签名无效」的文件会以为是软件或对方的问题。
fn contains_signature(path: &str) -> bool {
    std::fs::read(win_long_path(path))
        .map(|raw| read_byterange(&raw).is_ok())
        .unwrap_or(false)
}

/// 压缩：level 控制压缩强度（0=不压缩/展开所有流；1-9=flate2 压缩级别，数字越大体积越小）。
/// 仅对 FlateDecode 流或未压缩流重新压缩，图片流（DCTDecode 等）保持原样以免损坏。
pub fn compress(path: &str, inplace: bool, level: u8) -> Result<String, String> {
    if contains_signature(path) {
        return Err("该文档已包含数字签名：压缩会整体重写文件使其失效，已中止".into());
    }
    let mut doc = Document::load(win_long_path(path)).map_err(|e| format!("加载失败: {e}"))?;
    if level == 0 {
        // 无压缩：展开所有流，兼容性最佳、体积最大
        doc.decompress();
    } else {
        let lvl = level.min(9);
        for (_, obj) in doc.objects.iter_mut() {
            if let Object::Stream(ref mut s) = obj {
                let filter = s.dict.get(b"Filter");
                let is_flate = matches!(filter, Ok(Object::Name(n)) if n.as_slice() == b"FlateDecode");
                let no_filter = filter.is_err();
                if is_flate || no_filter {
                    if let Ok(raw) = s.decompressed_content() {
                        let mut enc = ZlibEncoder::new(Vec::new(), FlateLevel::new(lvl as u32));
                        if enc.write_all(&raw).is_ok() {
                            if let Ok(comp) = enc.finish() {
                                s.set_content(comp);
                                s.dict.set(b"Filter", Object::Name(b"FlateDecode".to_vec()));
                            }
                        }
                    }
                }
            }
        }
    }
    let out = resolve_output(path, inplace, "compressed")?;
    // 先在内存里完成重建，再走 atomic_write 落盘。直接 doc.save 会在写入中途
    // 失败时留下损坏的目标文件（inplace 时代价是毁掉用户原 PDF），
    // 与 sign_pdf 的原子语义保持一致。
    let mut buf: Vec<u8> = Vec::new();
    doc.save_to(&mut buf)
        .map_err(|e| format!("序列化失败: {e}"))?;
    atomic_write(&out, &buf)?;
    Ok(out.to_string_lossy().to_string())
}

// ---------- 旋转 ----------

pub fn rotate(path: &str, angle: i64, pages: &str, inplace: bool) -> Result<String, String> {
    // PDF 规范中 /Rotate 只接受 90 的整数倍，非法值会让部分阅读器拒绝渲染
    if angle.rem_euclid(90) != 0 {
        return Err(format!("旋转角度必须是 90 的倍数，当前为 {angle}"));
    }
    if contains_signature(path) {
        return Err("该文档已包含数字签名：旋转会整体重写文件使其失效，已中止".into());
    }
    let angle = angle.rem_euclid(360);
    let mut doc = Document::load(win_long_path(path)).map_err(|e| format!("加载失败: {e}"))?;
    let pages_map = doc.get_pages();
    let total = pages_map.len() as u32;
    let want = select_pages(pages, total)?;
    let mut changed = 0;
    for (no, id) in pages_map {
        if !want.contains(&no) {
            continue;
        }
        if let Some(Object::Dictionary(d)) = doc.objects.get_mut(&id) {
            let cur = match d.get(b"Rotate") {
                Ok(Object::Integer(v)) => *v,
                _ => 0,
            };
            // 先把既有 /Rotate 归一到 0..360 再相加：/Rotate 的值来自文档内容，
            // 可能是 i64::MAX 这类畸形值，直接相加会溢出（release 未开
            // overflow-checks，静默回绕成怪异角度，页面可能渲染异常）。
            let base = cur.rem_euclid(360);
            d.set(b"Rotate".to_vec(), Object::Integer((base + angle).rem_euclid(360)));
            changed += 1;
        }
    }
    if changed == 0 {
        return Err("没有页面被旋转（请检查页码范围）".into());
    }
    let out = resolve_output(path, inplace, &format!("rot{}", angle))?;
    // 同 compress：先在内存里完成重建，再原子落盘，避免写一半损坏原 PDF
    let mut buf: Vec<u8> = Vec::new();
    doc.save_to(&mut buf)
        .map_err(|e| format!("序列化失败: {e}"))?;
    atomic_write(&out, &buf)?;
    Ok(out.to_string_lossy().to_string())
}

// ---------- 提取文本 ----------

/// 提取文本：range 为空表示全部页面；否则为页码范围（如 "1-3,5"），只提取范围内页面。
pub fn extract_text(path: &str, out_dir: &str, range: &str) -> Result<String, String> {
    let doc = Document::load(win_long_path(path)).map_err(|e| format!("加载失败: {e}"))?;
    let pages_map = doc.get_pages();
    let total = pages_map.len() as u32;
    let wanted: HashSet<u32> = if range.trim().is_empty() {
        (1..=total).collect()
    } else {
        parse_page_list(range, total).map_err(|e| format!("页码范围错误: {e}"))?
    };
    let mut ordered: Vec<(u32, ObjectId)> = pages_map.into_iter().collect();
    ordered.sort_by_key(|(no, _)| *no);
    let page_numbers: Vec<u32> = ordered
        .iter()
        .filter(|(no, _)| wanted.contains(no))
        .map(|(no, _)| *no)
        .collect();
    if page_numbers.is_empty() {
        return Err("指定范围内没有可提取的页面".into());
    }
    // 逐页提取并容错：lopdf 一次提取全部页面时，任一页的 ToUnicode CMap 损坏
    // 就会让整份文档失败（报 "ToUnicode CMap error"）。按页分别提取，坏页跳过、
    // 在输出末尾标注页码，其余页照常返回；全部失败才视为错误。
    let mut text = String::new();
    let mut failed: Vec<u32> = Vec::new();
    for &no in &page_numbers {
        match doc.extract_text(&[no]) {
            Ok(t) => {
                text.push_str(&t);
                // 页间分隔：lopdf 只在文本对象的 ET 处补换行，页面结尾若无 ET
                // （空页/异常编码）则不补，相邻两页的首尾行会粘连成一行
                if !t.is_empty() && !t.ends_with('\n') {
                    text.push('\n');
                }
            }
            Err(_) => failed.push(no),
        }
    }
    if text.trim().is_empty() && !failed.is_empty() {
        let pages = failed.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
        return Err(format!("提取文本失败: 所选页面（{pages}）的文字映射（ToUnicode）均无法解析，请检查该 PDF 的字体编码"));
    }
    if !failed.is_empty() {
        let pages = failed.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
        text.push_str(&format!("\n\n[提示] 第 {pages} 页的文字映射（ToUnicode）异常，未能提取该页文字。\n"));
    }
    if text.trim().is_empty() {
        return Err("提取文本失败: 未提取到任何文字（该 PDF 可能是纯扫描件/图片型 PDF，无文字层）".into());
    }
    let name = format!("{}.txt", file_stem(path));
    let out = resolve_out_dir(path, out_dir, &name)?;
    // 原子写（临时文件 + rename），与 compress/rotate/sign 的落盘一致
    atomic_write(&out, text.as_bytes()).map_err(|e| format!("写入失败: {e}"))?;
    Ok(out.to_string_lossy().to_string())
}

// ---------- 图片转 PDF ----------

/// 图片转 PDF：将多张图片各生成一页。
/// page_size：auto（按图尺寸）/ a4 / a3 / letter
/// orientation：auto（保持）/ portrait / landscape（横向，交换页面宽高）
/// margin：页面四周留白（pt）
/// quality：JPEG 编码质量 1-100
pub fn images_to_pdf(
    paths: &[String],
    out_path: &str,
    page_size: &str,
    orientation: &str,
    margin: u32,
    quality: u8,
) -> Result<String, String> {
    if paths.is_empty() {
        return Err("请至少选择一张图片".into());
    }
    let (base_w, base_h): (u32, u32) = match page_size {
        "a3" => (842, 1191),
        "a4" => (595, 842),
        "letter" => (612, 792),
        _ => (0, 0), // auto：页面 = 缩放后图片 + 边距
    };
    let landscape = orientation == "landscape";
    let q = quality.clamp(1, 100);
    let mut doc = Document::with_version("1.5");
    let mut page_ids: Vec<ObjectId> = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        // 限幅解码：`image::open` 走 Limits::default()，按声明尺寸一次性分配全部像素且
        // **不设上限** —— 超大图或畸形图（声称 40000×40000、实际几百字节）直接 OOM。
        // 与 litepure::open_limited 同思路：Limits 在解码前生效，超限立即报错，
        // 不会先把巨量内存申请出来。
        let lp = win_long_path(p.as_str());
        const MAX_INPUT_BYTES: u64 = 200 * 1024 * 1024;
        let meta = std::fs::metadata(&lp).map_err(|e| format!("读取图片失败: {e}"))?;
        if meta.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "图片过大（{}MB，上限 {}MB），为避免内存耗尽已跳过",
                meta.len() / 1024 / 1024,
                MAX_INPUT_BYTES / 1024 / 1024
            ));
        }
        let mut reader = image::ImageReader::open(&lp)
            .map_err(|e| format!("读取图片失败: {e}"))?
            .with_guessed_format()
            .map_err(|e| format!("读取图片失败: {e}"))?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(20_000);
        limits.max_image_height = Some(20_000);
        limits.max_alloc = Some(80_000_000);
        // image 0.25 的 limits 是「原地修改并返回 ()」，不能参与链式调用
        reader.limits(limits);
        let img = reader
            .decode()
            .map_err(|e| format!("读取图片失败（已限制 20000×20000 或 8000 万像素以内）: {e}"))?;
        let rgb = img.to_rgb8();
        let (iw, ih) = rgb.dimensions();
        // 限制最大边 1440pt（约 20 英寸），等比缩放，避免超大图内存/体积问题
        let max_side = 1440u32;
        let (sw, sh) = if iw.max(ih) > max_side {
            let k = max_side as f64 / iw.max(ih) as f64;
            (((iw as f64 * k).round() as u32).max(1), ((ih as f64 * k).round() as u32).max(1))
        } else {
            (iw, ih)
        };
        let src = if sw == iw && sh == ih {
            rgb
        } else {
            imageops::resize(&rgb, sw, sh, imageops::FilterType::Lanczos3)
        };
        // JPEG 编码（按画质）
        let mut buf = Vec::new();
        {
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, q);
            enc.encode_image(&src).map_err(|e| format!("JPEG 编码失败: {e}"))?;
        }
        // 页面尺寸
        let (page_w, page_h) = if base_w == 0 {
            (sw + margin * 2, sh + margin * 2)
        } else if landscape {
            (base_h, base_w)
        } else {
            (base_w, base_h)
        };
        // 内容区（去边距）内等比适配图片，居中放置
        let content_w = page_w.saturating_sub(margin * 2);
        let content_h = page_h.saturating_sub(margin * 2);
        let scale = if content_w == 0 || content_h == 0 {
            1.0
        } else {
            (content_w as f64 / sw as f64).min(content_h as f64 / sh as f64)
        };
        let dw = (sw as f64 * scale).round() as u32;
        let dh = (sh as f64 * scale).round() as u32;
        let ox = margin + ((content_w.saturating_sub(dw)) as f64 / 2.0).round() as u32;
        let oy = margin + ((content_h.saturating_sub(dh)) as f64 / 2.0).round() as u32;
        // XObject 图片
        let mut xdict = Dictionary::new();
        xdict.set(b"Type".to_vec(), Object::Name(b"XObject".to_vec()));
        xdict.set(b"Subtype".to_vec(), Object::Name(b"Image".to_vec()));
        xdict.set(b"Width".to_vec(), Object::Integer(sw as i64));
        xdict.set(b"Height".to_vec(), Object::Integer(sh as i64));
        xdict.set(b"ColorSpace".to_vec(), Object::Name(b"DeviceRGB".to_vec()));
        xdict.set(b"BitsPerComponent".to_vec(), Object::Integer(8));
        xdict.set(b"Filter".to_vec(), Object::Name(b"DCTDecode".to_vec()));
        let xobj_id = doc.add_object(Object::Stream(Stream::new(xdict, buf)));
        // Content 流
        let content = format!("q {dw} 0 0 {dh} {ox} {oy} cm /Im{i} Do Q");
        let content_id = doc.add_object(Object::Stream(Stream::new(Dictionary::new(), content.into_bytes())));
        // Page
        let mut resources = Dictionary::new();
        let mut xobjects = Dictionary::new();
        xobjects.set(format!("Im{i}").into_bytes(), Object::Reference(xobj_id));
        resources.set(b"XObject".to_vec(), Object::Dictionary(xobjects));
        let mut page = Dictionary::new();
        page.set(b"Type".to_vec(), Object::Name(b"Page".to_vec()));
        page.set(b"MediaBox".to_vec(), Object::Array(vec![
            Object::Integer(0), Object::Integer(0),
            Object::Integer(page_w as i64), Object::Integer(page_h as i64),
        ]));
        page.set(b"Resources".to_vec(), Object::Dictionary(resources));
        page.set(b"Contents".to_vec(), Object::Reference(content_id));
        page_ids.push(doc.add_object(Object::Dictionary(page)));
    }
    // Pages + Catalog
    let mut pages_dict = Dictionary::new();
    pages_dict.set(b"Type".to_vec(), Object::Name(b"Pages".to_vec()));
    pages_dict.set(b"Kids".to_vec(), Object::Array(page_ids.iter().map(|&id| Object::Reference(id)).collect()));
    pages_dict.set(b"Count".to_vec(), Object::Integer(page_ids.len() as i64));
    let pages_id = doc.add_object(Object::Dictionary(pages_dict));
    let mut catalog = Dictionary::new();
    catalog.set(b"Type".to_vec(), Object::Name(b"Catalog".to_vec()));
    catalog.set(b"Pages".to_vec(), Object::Reference(pages_id));
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    doc.trailer.set(b"Root".to_vec(), Object::Reference(catalog_id));

    let out = if out_path.trim().is_empty() {
        // 复用 resolve_out_dir 做序号回避，避免同名静默覆盖
        let stem = file_stem(&paths[0]);
        resolve_out_dir(&paths[0], "", &format!("{stem}.pdf"))?
    } else {
        let p = PathBuf::from(out_path);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        p
    };
    // 与 sign_pdf / compress / rotate 一致地原子落盘：裸 doc.save 在写到一半失败
    //（磁盘满、被中断）时会留下截断的 PDF，用户原有的同名文件也就被破坏了
    let mut buf: Vec<u8> = Vec::new();
    doc.save_to(&mut buf).map_err(|e| format!("序列化失败: {e}"))?;
    atomic_write(&out, &buf)?;
    Ok(out.to_string_lossy().to_string())
}

// ---------- 证书生成（已实现） ----------

/// 生成自签名 X.509 证书（rcgen）。
/// algo：目前仅支持 rsa2048（签名端只实现 RSA PKCS#1 v1.5，故不再提供 ecdsa256）。
/// years 为有效期年数；out 为保存路径。
/// format：pem（证书与私钥合并为单文件，私钥明文）/ pfx（PKCS#12，含密码保护）。
/// password 仅 pfx 使用；导出 pem 时私钥将以明文落盘。
pub fn gen_cert(
    cn: &str,
    org: &str,
    years: u32,
    algo: &str,
    format: &str,
    password: &str,
    out: &str,
) -> Result<String, String> {
    if out.trim().is_empty() {
        return Err("请选择证书保存位置".into());
    }
    let cn = if cn.trim().is_empty() { "LiteSign Cert" } else { cn.trim() };
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("初始化证书参数失败: {e}"))?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, cn.to_string());
    if !org.trim().is_empty() {
        params.distinguished_name.push(DnType::OrganizationName, org.trim().to_string());
    }
    let y = (years.max(1) as i64) * 365;
    let now = OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(y);
    // 签名端（cms.rs）只实现 RSA PKCS#1 v1.5，ECDSA 分支不可达且会产出无法用于签名的证书
    if algo != "rsa2048" {
        return Err(format!("暂不支持的密钥算法: {algo}（仅支持 rsa2048）"));
    }
    // RSA 2048 生成：rcgen 的 ring 后端不支持「生成」RSA 密钥（KeyGenerationUnavailable，
    // 生成能力仅在 aws_lc_rs 特性下提供），但可以载入现成 PKCS#8 私钥再自签名。
    // 这里用 rsa crate 生成 PKCS#8 私钥后交给 rcgen，与自检测试 make_cert_pem 同一条路径。
    let mut rng = rand::rngs::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).map_err(|e| format!("生成密钥失败: {e}"))?;
    let rsa_key_pem = priv_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| format!("私钥编码失败: {e}"))?;
    let key = KeyPair::from_pkcs8_pem_and_sign_algo(&rsa_key_pem, &PKCS_RSA_SHA256)
        .map_err(|e| format!("加载密钥失败: {e}"))?;
    let cert = params.self_signed(&key).map_err(|e| format!("生成证书失败: {e}"))?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    // 派生 DER：.pfx 需要 PKCS#8 私钥 DER 与 X.509 证书 DER
    let cert_der = cms::pem_to_der(&cert_pem)?;
    let key_der = key.serialize_der();

    let out_path = PathBuf::from(out);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
    }

    if format == "pfx" {
        if password.trim().is_empty() {
            return Err("导出 .pfx 需要设置证书密码".into());
        }
        let pkey = PrivateKey::from_der(&key_der)
            .map_err(|e| format!("私钥编码失败: {e}"))?;
        let pcert = P12Certificate::from_der(&cert_der)
            .map_err(|e| format!("证书编码失败: {e}"))?;
        let chain = PrivateKeyChain::new(
            LocalKeyId::from(b"litesign".to_vec()),
            pkey,
            vec![pcert],
        );
        let mut ks = KeyStore::new();
        ks.add_entry("litesign", KeyStoreEntry::PrivateKeyChain(chain));
        let pfx = ks
            .writer(password)
            .write()
            .map_err(|e| format!("生成 PFX 失败: {e}"))?;
        let pfx_path = out_path.with_extension("pfx");
        atomic_write(&pfx_path, &pfx).map_err(|e| format!("写入 PFX 失败: {e}"))?;
        return Ok(format!(
            "证书已保存（PFX）：{}\n别名：litesign\n算法：RSA 2048\n\n该文件包含证书与私钥，受密码保护，请妥善保管。",
            pfx_path.display()
        ));
    }

    // 默认 .pem：证书与私钥合并为单文件，便于签名时仅凭一个文件完成
    let combined = format!("{}\n{}\n", cert_pem, key_pem);
    let pem_path = out_path.with_extension("pem");
    atomic_write(&pem_path, combined.as_bytes()).map_err(|e| format!("写入证书失败: {e}"))?;
    Ok(format!(
        "证书已保存（PEM）：{}\n\n⚠️ 该文件包含证书与【明文私钥】（未加密，任何人拿到即可冒用你的签名），请勿分享、上传或提交到版本库；用后请妥善保管或及时删除。需要密码保护请改用 .pfx 格式。\n\n该文件可直接用于「PDF 数字签名」。\n\n----- 证书 PEM -----\n{}",
        pem_path.display(),
        cert_pem
    ))
}

// ---------- 数字签名 / 验签（真实实现） ----------

/// 在已保存的 PDF 字节中定位 `/Contents <00…0>` 占位符。
/// 返回 (b1, b2)：b1 = `<` 的索引；b2 = `>` 之后（不含 `>`）的索引。
/// 签名字节范围为 [0, b1) 与 [b2, len)。
fn find_contents(bytes: &[u8], cms_len: usize) -> Result<(usize, usize), String> {
    let n_hex = cms_len * 2;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut p = i + 1;
            let mut z = 0usize;
            while p < bytes.len() && bytes[p] == b'0' {
                z += 1;
                p += 1;
            }
            if z == n_hex && p < bytes.len() && bytes[p] == b'>' {
                return Ok((i, p + 1));
            }
        }
        i += 1;
    }
    Err("未找到签名占位符（Contents）".into())
}

/// 将 `/ByteRange [……]` 中的四个整数原位替换为 12 位零填充数字（总长度相等，偏移不变）。
fn patch_byterange(bytes: &mut [u8], nums: &[u64; 4]) -> Result<(), String> {
    let marker = b"/ByteRange";
    let mut i = 0;
    let mut bracket: Option<(usize, usize)> = None;
    while i + marker.len() <= bytes.len() {
        if &bytes[i..i + marker.len()] == marker {
            // 与 count_byterange_markers 一致：只跳过空白、要求紧跟 `[`。
            // 此前向前无限扫描到下一个 `[`，未签名 PDF 正文（内容流/XMP）里恰好出现
            // /ByteRange 字样时会把后文任意数组当成 ByteRange 处理
            let mut j = i + marker.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'[' {
                let mut k = j + 1;
                while k < bytes.len() && bytes[k] != b']' {
                    k += 1;
                }
                if k < bytes.len() {
                    bracket = Some((j, k));
                }
                break;
            }
            // 非法形态（正文字面量）：跳过，继续找下一个标记
            i += marker.len();
            continue;
        }
        i += 1;
    }
    let (bs, be) = bracket.ok_or("未找到 ByteRange")?;
    let mut pos = bs + 1;
    let mut idx = 0;
    while pos < be && idx < 4 {
        while pos < be && !bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos >= be {
            break;
        }
        let start = pos;
        while pos < be && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let end = pos;
        let rep = format!("{:012}", nums[idx]);
        if rep.len() != end - start {
            return Err(format!("ByteRange 第 {} 项长度不匹配", idx + 1));
        }
        bytes[start..end].copy_from_slice(rep.as_bytes());
        idx += 1;
    }
    if idx != 4 {
        return Err("ByteRange 项数异常".into());
    }
    Ok(())
}

/// 从已签名 PDF 字节中定位并解码 `/Contents <hex>` 得到 CMS DER，
/// 同时返回 hex 段（含 `<`、`>`）在文件中的字节区间 [start, end)，
/// 供验签时校验 ByteRange 的未覆盖区间（gap）恰好就是签名内容本身。
fn locate_contents_hex(bytes: &[u8]) -> Result<(Vec<u8>, usize, usize), String> {
    let marker = b"/Contents";
    let mut i = 0;
    while i + marker.len() <= bytes.len() {
        if &bytes[i..i + marker.len()] == marker {
            let mut j = i + marker.len();
            // 只跳过 /Contents 之后的空白，要求紧跟的必须是 '<'（签名字典写法 /Contents<hex>）。
            // 若紧跟的是数字（例如页面内容流引用 /Contents 2 0 R），说明这不是签名字典，
            // 跳到该 /Contents 之后继续找下一个，避免把页面对象字典 << /Type /Pages … >>
            // 误当成签名内容做 hex 解码（曾导致「签名内容解码失败: Odd number of digits」）。
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= bytes.len() {
                return Err("未找到签名内容".into());
            }
            if bytes[j] != b'<' {
                // 非签名字典（如 /Contents 2 0 R 间接引用），跳到此处继续向后查找
                i = j;
                continue;
            }
            let start = j + 1;
            let mut p = start;
            while p < bytes.len() && bytes[p] != b'>' {
                p += 1;
            }
            if p >= bytes.len() {
                return Err("签名内容未闭合".into());
            }
            // PDF 词法允许十六进制串内部出现空白（\n 等），先剥空白再解码，
            // 否则合法第三方签名会报「签名内容解码失败」
            let raw_s = std::str::from_utf8(&bytes[start..p])
                .map_err(|_| "签名内容非十六进制".to_string())?;
            let compact: String = raw_s.chars().filter(|c| !c.is_whitespace()).collect();
            // 解码前先校验字符集与长度，给出更精准的错误（而非裸 hex::decode 抛
            // 「Odd number of digits」之类晦涩信息），便于判断「是否没命中真正的签名字典」
            if compact.chars().any(|c| !c.is_ascii_hexdigit()) {
                return Err("签名内容包含非十六进制字符，可能未定位到真正的签名字典".into());
            }
            if compact.len() % 2 != 0 {
                return Err(format!(
                    "签名内容十六进制长度非法（奇数: {}），可能未定位到真正的签名字典",
                    compact.len()
                ));
            }
            let der = hex::decode(&compact).map_err(|e| format!("签名内容解码失败: {e}"))?;
            return Ok((der, j, p + 1));
        }
        i += 1;
    }
    Err("未找到签名内容（可能未签名）".into())
}

/// 统计符合 ByteRange 语法形态的出现次数：`/ByteRange` 之后（可跨越空白）紧跟 `[`。
///
/// 不能只数 `/ByteRange` **字面量**：PDF 正文里完全可能恰好出现这个字符串 ——
/// 例如这份文档本身就在讲解 PDF 签名结构（第一次验签我们自己的签名时就遇到过），
/// 那样会被误判成「多签名」而拒绝验签，用户会以为是软件坏了。
fn count_byterange_markers(bytes: &[u8]) -> usize {
    let marker = b"/ByteRange";
    let mut n = 0usize;
    for (i, w) in bytes.windows(marker.len()).enumerate() {
        if w != marker {
            continue;
        }
        let mut j = i + marker.len();
        // 必须允许换行：跨行书写的合法 ByteRange 很常见
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'[' {
            n += 1;
        }
    }
    n
}

/// 从已签名 PDF 字节中读取 `/ByteRange` 四个整数。
fn read_byterange(bytes: &[u8]) -> Result<[u64; 4], String> {
    let marker = b"/ByteRange";
    let mut i = 0;
    while i + marker.len() <= bytes.len() {
        if &bytes[i..i + marker.len()] == marker {
            // 与 count_byterange_markers 一致：只跳过空白、要求紧跟 `[`，
            // 否则未签名 PDF 正文里恰有的 /ByteRange 字样会被误判为已签名而拒签
            let mut j = i + marker.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= bytes.len() || bytes[j] != b'[' {
                i += 1;
                continue;
            }
            let mut k = j + 1;
            let mut nums = [0u64; 4];
            let mut idx = 0;
            while k < bytes.len() && bytes[k] != b']' {
                // PDF 词法允许数组元素间任意空白（含换行 \n / \r\n），
                // 只认空格/tab 会把跨行书写的合法 ByteRange 解析失败
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let start = k;
                while k < bytes.len()
                    && bytes[k] != b']'
                    && !bytes[k].is_ascii_whitespace()
                {
                    k += 1;
                }
                if k > start {
                    if idx >= 4 {
                        // ByteRange 数组超过 4 项即为畸形数据，直接拒绝，
                        // 否则 nums[idx] 越界会 panic（构造文件可让验签崩溃）
                        return Err("ByteRange 项数异常（超过 4 项）".into());
                    }
                    let s = std::str::from_utf8(&bytes[start..k])
                        .map_err(|_| "ByteRange 解析失败".to_string())?;
                    nums[idx] = s.parse::<u64>().map_err(|_| "ByteRange 数值异常".to_string())?;
                    idx += 1;
                }
            }
            if idx != 4 {
                return Err("ByteRange 数量异常".into());
            }
            return Ok(nums);
        }
        i += 1;
    }
    Err("未找到 ByteRange（可能未签名）".into())
}

/// 从合并 PEM 文本中提取指定标签的整块（含 BEGIN/END 行），用于「证书+私钥」单文件拆分。
fn extract_pem_block(pem: &str, label: &str) -> Result<String, String> {
    let begin = format!("-----BEGIN {}-----", label);
    let end = format!("-----END {}-----", label);
    let s = pem.find(&begin).ok_or_else(|| format!("PEM 中未找到 {} 块", label))?;
    let e = pem[s..]
        .find(&end)
        .ok_or_else(|| format!("{} 块未闭合", label))?
        + s
        + end.len();
    Ok(pem[s..e].to_string())
}

/// 拆分「证书+私钥」合并 PEM：分别提取证书块与私钥块。
fn split_combined_pem(pem: &str) -> Result<(String, String), String> {
    let cert = extract_pem_block(pem, "CERTIFICATE")?;
    // 私钥标签可能为 PRIVATE KEY / ENCRYPTED PRIVATE KEY，统一按 "PRIVATE KEY" 匹配
    let key = extract_pem_block(pem, "PRIVATE KEY")?;
    Ok((cert, key))
}

/// 对 PDF 添加数字签名（RSA + SHA-256，CMS/PKCS#7 detached）。
/// cert 为单一证书文件：.pem（证书与私钥合并单文件）或 .pfx（PKCS#12，需 password）；
/// password 仅 .pfx 使用；inplace 控制是否覆盖原文件。
pub fn sign_pdf(
    path: &str,
    cert_path: &str,
    password: String,
    inplace: bool,
) -> Result<String, String> {
    // 已含签名的文档拒绝叠加签名：本流程为整文件重写并原位改写
    // /ByteRange，叠签必然破坏旧签名的覆盖范围声明（旧签名随之失效）
    {
        let raw = std::fs::read(win_long_path(path)).map_err(|e| format!("读取失败: {e}"))?;
        if read_byterange(&raw).is_ok() {
            return Err(
                "该文档已包含数字签名，本软件暂不支持叠加签名（叠签会破坏已有签名）".into(),
            );
        }
    }

    // 解析证书文件：.pfx（PKCS#12）或 .pem（证书+私钥合并）
    let is_pfx = Path::new(cert_path)
        .extension()
        .map(|e| {
            let s = e.to_ascii_lowercase();
            s == "pfx" || s == "p12"
        })
        .unwrap_or(false);

    // password 按值传入（取得所有权）以便用完后就地清零
    let mut password = password;
    let (cert_der, mut key_der): (Vec<u8>, Vec<u8>) = if is_pfx {
        let data = std::fs::read(cert_path).map_err(|e| format!("读取 PFX 失败: {e}"))?;
        let ks = KeyStore::from_pkcs12(&data, &password, Pkcs12ImportPolicy::Relaxed)
            .map_err(|e| format!("读取 PFX 失败（密码可能不正确或格式不支持）: {e}"))?;
        let (_alias, chain) = ks.private_key_chain().ok_or("PFX 中未包含私钥")?;
        let kd = chain.key().as_der().to_vec();
        let cd = chain
            .certs()
            .first()
            .ok_or("PFX 中未包含证书")?
            .as_der()
            .to_vec();
        (cd, kd)
    } else {
        let pem = std::fs::read_to_string(cert_path).map_err(|e| format!("读取证书失败: {e}"))?;
        let (cert_pem, key_pem) = split_combined_pem(&pem)?;
        let cd = cms::pem_to_der(&cert_pem)?;
        let kd = cms::pem_to_der(&key_pem)?;
        (cd, kd)
    };

    // 敏感数据用后清零（不引入 zeroize 依赖，手动把缓冲区逐字节填 0）：
    // 1) PFX 密码；2) 私钥 DER。
    let mut pwd = std::mem::take(&mut password).into_bytes();
    for b in pwd.iter_mut() {
        *b = 0;
    }

    let key = RsaPrivateKey::from_pkcs8_der(&key_der).map_err(|e| {
        format!("私钥解析失败（仅支持 RSA 私钥；.pfx 请使用对应密码）: {e}")
    })?;
    for b in key_der.iter_mut() {
        *b = 0;
    }

    // 先用零摘要预构建一次，确定 CMS 容器字节长度（与真实摘要等长），作为占位容量
    let zero = [0u8; 32];
    let cms_dry = cms::build_cms(&cert_der, &key, &zero)?;
    let cms_len = cms_dry.len();

    let mut doc = Document::load(win_long_path(path)).map_err(|e| format!("加载失败: {e}"))?;

    let pages = doc.get_pages();
    let first_page_id = *pages.values().next().ok_or("PDF 没有页面")?;

    // 签名字典：Contents 占位（cms_len 字节全 0 → 保存为等长十六进制串）；
    // ByteRange 占位（四位 12 位整数，后续原位替换）
    let mut sig = Dictionary::new();
    sig.set(b"Type".to_vec(), Object::Name(b"Sig".to_vec()));
    sig.set(b"Filter".to_vec(), Object::Name(b"Adobe.PPKLite".to_vec()));
    sig.set(
        b"SubFilter".to_vec(),
        Object::Name(b"adbe.pkcs7.detached".to_vec()),
    );
    sig.set(
        b"Contents".to_vec(),
        Object::String(vec![0u8; cms_len], StringFormat::Hexadecimal),
    );
    sig.set(
        b"ByteRange".to_vec(),
        Object::Array(vec![
            Object::Integer(100000000000),
            Object::Integer(100000000000),
            Object::Integer(100000000000),
            Object::Integer(100000000000),
        ]),
    );
    let sig_id = doc.add_object(Object::Dictionary(sig));

    // 签名字段（Widget / 不可见）
    let mut field = Dictionary::new();
    field.set(b"Type".to_vec(), Object::Name(b"Annot".to_vec()));
    field.set(b"Subtype".to_vec(), Object::Name(b"Widget".to_vec()));
    field.set(b"FT".to_vec(), Object::Name(b"Sig".to_vec()));
    field.set(b"T".to_vec(), Object::string_literal("LiteSign"));
    field.set(b"V".to_vec(), Object::Reference(sig_id));
    field.set(b"F".to_vec(), Object::Integer(0));
    field.set(
        b"Rect".to_vec(),
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
        ]),
    );
    field.set(b"P".to_vec(), Object::Reference(first_page_id));
    let field_id = doc.add_object(Object::Dictionary(field));

    // 首页 Annots 加入该字段。
    // /Annots 常见为间接引用（/Annots 12 0 R，Adobe/Word/WPS 产出皆如此）：必须解引用
    // 后在其数组内追加并保持间接形态；此前直接用「只含签名字段的新数组」整体替换，
    // 会让首页既有的超链接/批注/表单 widget 全部从页面脱钩，且签名照常校验通过。
    let indirect_annots: Option<ObjectId> = match doc.objects.get(&first_page_id) {
        Some(Object::Dictionary(pd)) => match pd.get(b"Annots") {
            Ok(Object::Reference(id)) => Some(*id),
            _ => None,
        },
        _ => None,
    };
    match indirect_annots {
        Some(id) => match doc.objects.get_mut(&id) {
            Some(Object::Array(arr)) => arr.push(Object::Reference(field_id)),
            _ => return Err("首页 /Annots 指向的对象不是数组，无法挂入签名字段".into()),
        },
        None => {
            if let Some(Object::Dictionary(pd)) = doc.objects.get_mut(&first_page_id) {
                let mut arr = match pd.get(b"Annots") {
                    Ok(Object::Array(a)) => a.clone(),
                    _ => Vec::new(),
                };
                arr.push(Object::Reference(field_id));
                pd.set(b"Annots".to_vec(), Object::Array(arr));
            }
        }
    }

    // 目录 AcroForm：挂入字段。先以不可变 catalog 判断是否已有 AcroForm，
    // 避免 catalog_mut 的可变借用与 add_object 的可变借用冲突。
    let acro_id = {
        let existing: Option<ObjectId> = match doc
            .catalog()
            .ok()
            .and_then(|c| c.get(b"AcroForm").ok().cloned())
        {
            Some(Object::Reference(id)) => Some(id),
            // 直接字典形态的 AcroForm（规范允许）：先转为间接对象保留原 Fields。
            // 此前只识别间接引用形态，直接字典会被新建空字典整体顶掉、原表单字段脱钩
            Some(Object::Dictionary(d)) => Some(doc.add_object(Object::Dictionary(d))),
            _ => None,
        };
        match existing {
            Some(id) => id,
            None => {
                let id = doc.add_object(Object::Dictionary(Dictionary::new()));
                if let Ok(catalog) = doc.catalog_mut() {
                    catalog.set(b"AcroForm".to_vec(), Object::Reference(id));
                }
                id
            }
        }
    };
    if let Some(Object::Dictionary(acro)) = doc.objects.get_mut(&acro_id) {
        let mut arr = match acro.get(b"Fields") {
            Ok(Object::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        arr.push(Object::Reference(field_id));
        acro.set(b"Fields".to_vec(), Object::Array(arr));
        acro.set(b"SigFlags".to_vec(), Object::Integer(3));
    }

    // 保存到临时文件，读取字节后原位修补（避免 xref 偏移变动）。
    // 文件名带 pid + 纳秒时间戳：仅用 pid 可被预测，同目录的恶意文件可预先占位劫持写入。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "litesign_sign_{}_{:08x}.pdf",
        std::process::id(),
        nanos
    ));
    let tmp_s = tmp.to_string_lossy().into_owned();
    doc.save(Path::new(&win_long_path(&tmp_s)))
        .map_err(|e| format!("保存失败: {e}"))?;
    let mut bytes = std::fs::read(&tmp).map_err(|e| format!("读取临时文件失败: {e}"))?;
    // 删除失败必须上报：静默忽略会让含未签名中间态的临时文件残留在临时目录
    std::fs::remove_file(&tmp).map_err(|e| format!("删除临时文件失败（{}）: {e}", tmp.display()))?;

    // 定位占位并计算真实 ByteRange
    let (b1, b2) = find_contents(&bytes, cms_len)?;
    let total = bytes.len();
    let nums = [0u64, b1 as u64, b2 as u64, (total - b2) as u64];
    for &n in &nums {
        if n >= 1_000_000_000_000 {
            return Err("文件过大，签名偏移溢出".into());
        }
    }
    patch_byterange(&mut bytes, &nums)?;

    // 签名字节 = [0, b1) ++ [b2, total)
    let mut signed: Vec<u8> = Vec::with_capacity(b1 + (total - b2));
    signed.extend_from_slice(&bytes[0..b1]);
    signed.extend_from_slice(&bytes[b2..total]);
    let doc_digest = cms::sha256(&signed);

    let cms = cms::build_cms(&cert_der, &key, &doc_digest)?;
    // RSA 私钥内部大数无法在不引入 zeroize 的前提下可靠清零，尽早释放以缩短驻留时间
    drop(key);

    if cms.len() != cms_len {
        return Err(format!(
            "签名容器长度变化（{}≠{}），无法原位写入",
            cms.len(),
            cms_len
        ));
    }
    let real_hex = hex::encode(&cms);
    let new_block = format!("<{}>", real_hex);
    bytes.splice(b1..b2, new_block.into_bytes());

    // 写出（默认生成新文件 xxx_signed.pdf，inplace 则覆盖）。原子写：先写临时文件再 rename 替换，
    // 避免落盘失败（磁盘满/中断）损坏或丢失原文件。
    let out = if inplace {
        PathBuf::from(path)
    } else {
        resolve_output(path, false, "signed")?
    };
    atomic_write(&out, &bytes)?;
    Ok(out.to_string_lossy().to_string())
}

/// 原子写：先写同目录临时文件再 rename 替换，避免落盘中途失败损坏原文件。
/// rename 失败（如跨盘符、目标被占用）时直接报错，绝不回退为「直接覆盖写」——
/// 那样在写一半中断时会同时毁掉原文件，与原子语义相反。
pub(crate) fn atomic_write(out: &Path, bytes: &[u8]) -> Result<(), String> {
    let out = PathBuf::from(win_long_path(&out.to_string_lossy()));
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
    }
    // 临时名必须唯一且不替换扩展名：with_extension("tmp") 会让 a.pdf 与
    // a.docx 争用同一个 a.tmp，且名字可预测易被抢占。追加 pid+纳秒后缀。
    let fname = out
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = out.with_file_name(format!("{}.{}.{}.tmp", fname, std::process::id(), nanos));
    std::fs::write(&tmp, bytes).map_err(|e| format!("写入临时文件失败: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &out) {
        // 清理半成品临时文件，并保留原文件不被触碰
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("替换目标文件失败（原文件未被改动）: {e}"));
    }
    Ok(())
}

/// 读取 PDF 中的数字签名与证书信息，如实呈现。
/// **不做信任链 / 吊销状态校验**——本软件无法证明签名者身份可信，只证明
/// 「内容自签名后未被修改」「签名与该证书公钥匹配」，判断权交回使用者。
pub fn verify_pdf(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(win_long_path(path)).map_err(|e| format!("读取失败: {e}"))?;

    // 多签名文档：本验签实现固定取第一个 /Contents 与第一个 /ByteRange，
    // 两者可能属于不同签名，结果不可靠，明确拒绝而不是给出误导性结论。
    // 计数要按「语法形态」而非字面量，否则正文里出现这个字符串会被误判
    if count_byterange_markers(&bytes) > 1 {
        return Err("该文档包含多个签名，本软件暂不支持多签名验签".into());
    }

    let (cms, c_start, c_end) = locate_contents_hex(&bytes)?;
    let info = cms::parse_cms_for_verify(&cms)?;

    // 算法必须按 SignerInfo 实际声明的 OID 校验，不能默认当成 SHA-256 / sha256WithRSA。
    // 否则攻击者把摘要或签名算法换成更弱的实现（甚至同长度的自造算法）也不会被发现。
    if info.digest_alg_oid != cms::oid_body(cms::OID_SHA256) {
        return Err("❌ 不支持的摘要算法：仅支持 SHA-256（SignerInfo.digestAlgorithm 不匹配）".into());
    }
    if info.sig_alg_oid != cms::oid_body(cms::OID_SHA256_RSA) {
        return Err(
            "❌ 不支持的签名算法：仅支持 sha256WithRSAEncryption（SignerInfo.signatureAlgorithm 不匹配）"
                .into(),
        );
    }

    let nums = read_byterange(&bytes)?;
    if nums[0] != 0 {
        return Err("ByteRange 异常：首项必须为 0".into());
    }
    let b1 = nums[1] as usize;
    let b2 = nums[2] as usize;
    let total = bytes.len();
    if b2 > total || b1 > b2 {
        return Err("ByteRange 越界".into());
    }
    // 覆盖范围完整性三校验：ByteRange 声明必须与文件实际结构严格一致，
    // 否则「签名后内容未被修改」的结论可被构造性绕过——
    // 攻击者把 nums[2] 改大 / nums[1] 改小，落入未覆盖 gap 的字节可任意篡改
    // 而摘要不变。三条件任一不满足直接判失败，绝不回退用文件长度补算：
    // ① 声明的第二段长度必须恰好覆盖到文件末尾；
    // ② 未参与哈希的 gap 必须恰好从 /Contents 的 `<` 开始；
    // ③ gap 必须恰好结束于 /Contents 的 `>` 之后（即 gap == 签名内容本身）。
    if nums[3] != (total - b2) as u64 {
        return Err("ByteRange 异常：声明的第二段长度与文件实际长度不符".into());
    }
    if b1 != c_start || b2 != c_end {
        return Err("ByteRange 异常：未覆盖区间与签名内容（/Contents <hex>）不重合".into());
    }
    let mut signed: Vec<u8> = Vec::with_capacity(b1 + (total - b2));
    signed.extend_from_slice(&bytes[0..b1]);
    signed.extend_from_slice(&bytes[b2..total]);
    let doc_digest = cms::sha256(&signed);

    if doc_digest != info.embedded_digest {
        return Err("❌ 文档已被篡改：自签名后内容发生变化".into());
    }

    let sig_input = cms::sha256(&info.signed_attrs);
    let cert = Certificate::from_der(&info.cert_der).map_err(|e| e.to_string())?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| e.to_string())?;
    let pubkey = RsaPublicKey::from_public_key_der(&spki)
        .map_err(|e| format!("公钥解析失败: {e}"))?;
    pubkey
        .verify(Pkcs1v15Sign::new::<Sha256>(), &sig_input, &info.signature)
        .map_err(|_| "❌ 签名与该证书公钥不匹配：签名值无法通过该证书公钥的校验".to_string())?;

    // ---- 以下为事实呈现，不含任何「可信 / 不可信」的结论 ----
    let mut o: Vec<String> = Vec::new();
    o.push("文档完整性".to_string());
    o.push(cms::line("摘要算法", "SHA-256".to_string()));
    o.push(cms::line(
        "内容校验",
        "通过 · 签名后内容未被修改".to_string(),
    ));
    o.push(cms::line(
        "签名算法",
        "sha256WithRSAEncryption（RSA PKCS#1 v1.5 + SHA-256）".to_string(),
    ));
    o.push(cms::line(
        "签名时间",
        match cms::signing_time(&info.signed_attrs) {
            Some(t) => t,
            None => "未声明（签名内未包含签名时刻）".to_string(),
        },
    ));

    o.push(String::new());
    o.push("签名者证书".to_string());
    o.push(cms::describe_cert(&info.cert_der)?);

    o.push(String::new());
    o.push("证书链".to_string());
    o.push(cms::describe_chain(&info.all_certs));

    o.push(String::new());
    o.push("提示".to_string());
    o.push(format!(
        "  {}\n  {}\n  {}",
        "本软件只验证「内容未被修改」与「签名与该证书公钥匹配」，",
        "不校验信任链与吊销状态，因此无法证明签名者身份是否可信。",
        "请依据上方证书信息（尤其「证书性质」与「签发者」）自行判断。"
    ));

    Ok(o.join("\n"))
}

// ---------- 自检：签名→验签回环 + ByteRange 完整性防线 ----------
#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::dictionary;
    use rand::rngs::OsRng;
    use rsa::pkcs8::EncodePrivateKey;

    fn write_tiny_pdf(dir: &Path, name: &str) -> PathBuf {
        let mut doc = Document::with_version("1.4");
        let pages_id = doc.new_object_id();
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => Object::Reference(pages_id),
            "MediaBox" => vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(200),
                Object::Integer(200),
            ],
        });
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => Object::Reference(pages_id),
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Count" => Object::Integer(1),
                "Kids" => vec![Object::Reference(page_id)],
            }),
        );
        doc.trailer.set("Root", Object::Reference(catalog_id));
        let p = dir.join(name);
        doc.save(Path::new(&p)).unwrap();
        p
    }

    fn make_cert_pem(dir: &Path) -> PathBuf {
        let mut rng = OsRng;
        let rsa_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let key_pem = rsa_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "LiteSign pdf test".to_string());
        let kp = KeyPair::from_pkcs8_pem_and_sign_algo(&key_pem, &PKCS_RSA_SHA256).unwrap();
        let cert_pem = params.self_signed(&kp).unwrap().pem();
        let p = dir.join("cert.pem");
        std::fs::write(&p, format!("{cert_pem}\n{key_pem}\n")).unwrap();
        p
    }

    /// 把 /ByteRange 括号内第 idx 个数字的值加上 delta（位数不变，不移动偏移）。
    fn bump_byterange(bytes: &mut [u8], idx_to_bump: usize, delta: u64) {
        let marker = b"/ByteRange";
        let mut i = 0;
        while i + marker.len() <= bytes.len() {
            if &bytes[i..i + marker.len()] == marker {
                let mut j = i + marker.len();
                while bytes[j] != b'[' {
                    j += 1;
                }
                let bs = j;
                let mut k = j;
                while bytes[k] != b']' {
                    k += 1;
                }
                let be = k;
                // 收集 4 个数字的 [start,end) 区间
                let mut spans: Vec<(usize, usize)> = Vec::new();
                let mut pos = bs + 1;
                while pos < be {
                    while pos < be && !bytes[pos].is_ascii_digit() {
                        pos += 1;
                    }
                    if pos >= be {
                        break;
                    }
                    let s = pos;
                    while pos < be && bytes[pos].is_ascii_digit() {
                        pos += 1;
                    }
                    spans.push((s, pos));
                }
                assert_eq!(spans.len(), 4, "测试前提：ByteRange 应有 4 个数字");
                let (s, e) = spans[idx_to_bump];
                let v: u64 =
                    std::str::from_utf8(&bytes[s..e]).unwrap().parse().unwrap();
                let rep = format!("{:012}", v + delta);
                assert_eq!(rep.len(), e - s, "测试前提：数字位数不变");
                bytes[s..e].copy_from_slice(rep.as_bytes());
                return;
            }
            i += 1;
        }
        panic!("未找到 /ByteRange");
    }

    #[test]
    fn sign_verify_roundtrip_and_byterange_guards() {
        let dir = std::env::temp_dir().join(format!(
            "litesign_pdf_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1) 签名 → 生成 t_signed.pdf
        let pdf_path = write_tiny_pdf(&dir, "t.pdf");
        let cert_path = make_cert_pem(&dir);
        let out_path = dir.join("t_signed.pdf");
        sign_pdf(
            pdf_path.to_str().unwrap(),
            cert_path.to_str().unwrap(),
            String::new(),
            false,
        )
        .expect("签名应成功");
        assert!(out_path.exists(), "应生成 xxx_signed.pdf");

        // 2) 正常验签通过
        let report = verify_pdf(out_path.to_str().unwrap()).expect("合法签名应通过验签");
        assert!(
            report.contains("通过 · 签名后内容未被修改"),
            "完整性结论应出现：{report}"
        );

        // 3) 篡改 ByteRange 声明（第二段长度 +1）→ 必须在摘要比对前就被拒绝，
        //    且错误信息指向 ByteRange（证明覆盖范围校验生效而非摘要巧合失败）
        let mut bytes = std::fs::read(&out_path).unwrap();
        bump_byterange(&mut bytes, 3, 1);
        let tampered = dir.join("t_tampered_len.pdf");
        std::fs::write(&tampered, &bytes).unwrap();
        let err = verify_pdf(tampered.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains("ByteRange"),
            "第二段长度与文件不符应报 ByteRange 异常，实际：{err}"
        );

        // 4) 篡改 ByteRange 声明（b2 前移 1，扩大未覆盖 gap）→ 同样拒绝
        let mut bytes = std::fs::read(&out_path).unwrap();
        bump_byterange(&mut bytes, 2, 1);
        let tampered2 = dir.join("t_tampered_gap.pdf");
        std::fs::write(&tampered2, &bytes).unwrap();
        let err = verify_pdf(tampered2.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains("ByteRange"),
            "覆盖范围与 /Contents 不重合应报 ByteRange 异常，实际：{err}"
        );

        // 5) 已签名文档拒绝叠加签名
        let err = sign_pdf(
            out_path.to_str().unwrap(),
            cert_path.to_str().unwrap(),
            String::new(),
            false,
        )
        .unwrap_err();
        assert!(
            err.contains("已包含数字签名"),
            "叠签应被明确拒绝：{err}"
        );

        // 6) ByteRange 超过 4 项 → 报错而不是 panic
        let mut raw = std::fs::read(&out_path).unwrap();
        let marker = b"/ByteRange";
        let pos = raw
            .windows(marker.len())
            .position(|w| w == marker)
            .unwrap();
        let br = b"/ByteRange [0 1 2 3 4]";
        raw.splice(pos..pos + marker.len() + 11, br.iter().copied());
        let multi = dir.join("t_overrun.pdf");
        std::fs::write(&multi, &raw).unwrap();
        // 超项文件大概率先因 hex/结构问题失败，但绝不能 panic
        let _ = read_byterange(&raw);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ---------- 单元测试（路径解析 / 页码 / 签名定位 / PEM） ----------
// 与上面的「签名→验签回环」互补：这里锁住的是纯逻辑与已知回归点
// （尤其 locate_contents_hex 误命中页面 /Contents 引用那次线上 bug）。
#[cfg(test)]
mod tests_units {
    use super::*;
    use lopdf::dictionary;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "litesign_unit_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_tiny_pdf(dir: &Path, name: &str) -> PathBuf {
        let mut doc = Document::with_version("1.4");
        let pages_id = doc.new_object_id();
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => Object::Reference(pages_id),
            "MediaBox" => vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(200),
                Object::Integer(200),
            ],
        });
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => Object::Reference(pages_id),
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Count" => Object::Integer(1),
                "Kids" => vec![Object::Reference(page_id)],
            }),
        );
        doc.trailer.set("Root", Object::Reference(catalog_id));
        let p = dir.join(name);
        doc.save(Path::new(&p)).unwrap();
        p
    }

    /// 读回第一页的 /Rotate
    fn first_rotate(path: &str) -> i64 {
        let doc = Document::load(win_long_path(path)).unwrap();
        let pages = doc.get_pages();
        let id = *pages.values().next().unwrap();
        match doc.objects.get(&id).unwrap() {
            Object::Dictionary(d) => match d.get(b"Rotate") {
                Ok(Object::Integer(v)) => *v,
                _ => 0,
            },
            _ => 0,
        }
    }

    #[test]
    fn file_stem_falls_back_to_output() {
        assert_eq!(file_stem("C:\\dir\\a.pdf"), "a");
        assert_eq!(file_stem("a.pdf"), "a");
        assert_eq!(file_stem("noext"), "noext");
        assert_eq!(file_stem(""), "output", "完全无路径信息时才回退到 output");
    }

    #[cfg(windows)]
    #[test]
    fn win_long_path_handles_unc_and_existing_prefix() {
        assert_eq!(win_long_path("C:/a/b.pdf"), r"\\?\C:\a\b.pdf");
        assert_eq!(win_long_path(r"\\server\share\a.pdf"), r"\\?\UNC\server\share\a.pdf");
        assert_eq!(win_long_path(r"\\?\C:\a.pdf"), r"\\?\C:\a.pdf");
    }

    #[test]
    fn parse_page_list_parses_ranges_and_rejects_bad_input() {
        let set = parse_page_list("1-3,5,8-10", 20).unwrap();
        assert_eq!(set.len(), 3 + 1 + 3, "1-3,5,8-10 共 7 页");
        assert!(set.contains(&1) && set.contains(&3) && set.contains(&5));
        assert!(set.contains(&10));
        assert!(!set.contains(&4));

        // 空白与重复项不应报错
        assert_eq!(parse_page_list(" 2 , 2 ,3", 10).unwrap().len(), 2);

        // 越界 / 0 / 倒序 / 非法字符必须报错，且不能把超大范围展开进集合
        assert!(parse_page_list("1-4000000000", 10).is_err(), "超大范围必须拒绝（否则内存爆掉）");
        assert!(parse_page_list("0", 10).is_err());
        assert!(parse_page_list("5-2", 10).is_err());
        assert!(parse_page_list("abc", 10).is_err());
        assert!(parse_page_list("", 10).is_err(), "空规格必须报「未指定页面」");
    }

    #[test]
    fn select_pages_supports_all_odd_even_and_list() {
        assert_eq!(select_pages("all", 4).unwrap().len(), 4);
        assert_eq!(select_pages("", 4).unwrap().len(), 4);
        assert_eq!(select_pages("odd", 4).unwrap(), HashSet::from([1u32, 3]));
        assert_eq!(select_pages("even", 4).unwrap(), HashSet::from([2u32, 4]));
        assert_eq!(select_pages("list:2-3", 4).unwrap(), HashSet::from([2u32, 3]));
        assert_eq!(select_pages("2-3", 4).unwrap(), HashSet::from([2u32, 3]));
    }

    #[test]
    fn resolve_output_inplace_or_suffixed_without_overwrite() {
        let dir = tmp_dir("rout");
        let src = dir.join("a.pdf");
        std::fs::write(&src, b"%PDF-1.4").unwrap();

        // inplace 必须原地
        assert_eq!(resolve_output(src.to_str().unwrap(), true, "rot90").unwrap(), src);

        // 非 inplace：加后缀；目标已存在时自动加序号，绝不覆盖已有文件
        let out1 = resolve_output(src.to_str().unwrap(), false, "rot90").unwrap();
        assert_eq!(out1.file_name().unwrap().to_string_lossy(), "a_rot90.pdf");
        std::fs::write(&out1, b"x").unwrap();
        let out2 = resolve_output(src.to_str().unwrap(), false, "rot90").unwrap();
        assert_eq!(out2.file_name().unwrap().to_string_lossy(), "a_rot90_1.pdf");
        assert_ne!(out1, out2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_out_dir_creates_dir_and_avoids_collision() {
        let dir = tmp_dir("routdir");
        let sub = dir.join("out");
        let p1 = resolve_out_dir(dir.join("a.pdf").to_str().unwrap(), sub.to_str().unwrap(), "x.pdf").unwrap();
        assert!(sub.exists(), "输出目录应被创建");
        assert_eq!(p1.file_name().unwrap().to_string_lossy(), "x.pdf");
        std::fs::write(&p1, b"x").unwrap();
        let p2 = resolve_out_dir(dir.join("a.pdf").to_str().unwrap(), sub.to_str().unwrap(), "x.pdf").unwrap();
        assert_eq!(p2.file_name().unwrap().to_string_lossy(), "x_1.pdf");

        // out_dir 为空 → 与源文件同目录
        let p3 = resolve_out_dir(dir.join("a.pdf").to_str().unwrap(), "", "y.pdf").unwrap();
        assert_eq!(p3.parent().unwrap(), dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locate_contents_hex_skips_page_content_reference() {
        // 回归：页面字典里的 "/Contents 2 0 R" 曾被误当成签名字典，
        // 导致把 << /Type /Pages >> 当 hex 解码并报「Odd number of digits」
        let bytes = b"<< /Type /Page /Contents 2 0 R /Parent 1 0 R >>\n<< /Type /Sig /Contents<00FF> /ByteRange [0 1 2 3] >>";
        let (der, start, end) = locate_contents_hex(bytes).expect("应命中真正的签名字典");
        assert_eq!(der, vec![0x00u8, 0xFF]);
        // 返回区间必须正好覆盖 <hex>（含尖括号）
        assert_eq!(&bytes[start..end], b"<00FF>");
    }

    #[test]
    fn locate_contents_hex_error_paths_are_explicit() {
        // 无 /Contents
        let e = locate_contents_hex(b"<< /Type /Sig >>").unwrap_err();
        assert!(e.contains("未找到签名内容"), "实际：{e}");
        // 未闭合
        let e = locate_contents_hex(b"/Contents<0011").unwrap_err();
        assert!(e.contains("未闭合"), "实际：{e}");
        // 奇数长度 → 明确提示而不是裸 hex::decode 的晦涩信息
        let e = locate_contents_hex(b"/Contents<001>").unwrap_err();
        assert!(e.contains("奇数"), "实际：{e}");
        // 非十六进制字符
        let e = locate_contents_hex(b"/Contents<00ZZ>").unwrap_err();
        assert!(e.contains("非十六进制"), "实际：{e}");
    }

    #[test]
    fn locate_contents_hex_tolerates_whitespace_inside_hex() {
        // 第三方签名常在 hex 串里换行；必须剥掉空白再解码，否则合法签名被拒
        let bytes = b"/Contents<00\nFF 11>";
        let der = locate_contents_hex(bytes).unwrap().0;
        assert_eq!(der, vec![0x00u8, 0xFF, 0x11]);
    }

    #[test]
    fn count_byterange_markers_ignores_literal_in_body_text() {
        // 正文里出现 "/ByteRange" 这几个字（例如文档在讲 PDF 签名）不算一次出现
        let body = b"this document explains /ByteRange semantics";
        assert_eq!(count_byterange_markers(body), 0, "正文字面量不得计入");
        // 真正的 ByteRange 数组（含跨行写法）要计入
        assert_eq!(count_byterange_markers(b"/ByteRange [0 1 2 3]"), 1);
        assert_eq!(count_byterange_markers(b"/ByteRange\n[0 1 2 3]"), 1, "跨行写法也要计入");
        assert_eq!(
            count_byterange_markers(b"/ByteRange [0 1 2 3] /ByteRange [4 5 6 7]"),
            2
        );
    }

    #[test]
    fn read_byterange_handles_newlines_and_rejects_malformed() {
        assert_eq!(read_byterange(b"/ByteRange [0 100 200 300]").unwrap(), [0, 100, 200, 300]);
        // 跨行书写（第三方工具常见）
        assert_eq!(read_byterange(b"/ByteRange [\n0\n100\n200\n300\n]").unwrap(), [0, 100, 200, 300]);
        // 超过 4 项必须报错而不是越界 panic
        let e = read_byterange(b"/ByteRange [0 1 2 3 4]").unwrap_err();
        assert!(e.contains("项数异常"), "实际：{e}");
        // 非数字
        assert!(read_byterange(b"/ByteRange [0 x 2 3]").is_err());
        // 完全没有
        let e = read_byterange(b"nothing here").unwrap_err();
        assert!(e.contains("未找到 ByteRange"), "实际：{e}");
    }

    #[test]
    fn pem_blocks_are_split_and_validated() {
        let pem = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "AAA\n",
            "-----END CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "BBB\n",
            "-----END PRIVATE KEY-----\n"
        );
        let (cert, key) = split_combined_pem(pem).unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(cert.trim_end().ends_with("-----END CERTIFICATE-----"));
        assert!(key.contains("BBB"));

        // 缺少私钥块 / 未闭合都必须明确报错
        assert!(split_combined_pem("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n").is_err());
        assert!(split_combined_pem("-----BEGIN CERTIFICATE-----\nA\n").is_err());
        assert!(extract_pem_block(pem, "NOPE").is_err());
    }

    #[test]
    fn atomic_write_replaces_content_and_leaves_no_temp() {
        let dir = tmp_dir("atomic");
        let out = dir.join("a.pdf");
        atomic_write(&out, b"first").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"first");
        atomic_write(&out, b"second").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"second");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "不应残留临时文件：{leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_normalizes_angle_and_rejects_non_multiples() {
        let dir = tmp_dir("rotate");
        let p = write_tiny_pdf(&dir, "r.pdf");

        let out = rotate(p.to_str().unwrap(), 90, "all", true).unwrap();
        assert_eq!(first_rotate(&out), 90);
        // 累积旋转必须始终落在 0..360（此前会存成 450 之类非法值）
        rotate(p.to_str().unwrap(), 90, "all", true).unwrap();
        assert_eq!(first_rotate(p.to_str().unwrap()), 180);
        rotate(p.to_str().unwrap(), 270, "all", true).unwrap();
        assert_eq!(first_rotate(p.to_str().unwrap()), 90, "180+270 应归一为 90");

        let e = rotate(p.to_str().unwrap(), 45, "all", true).unwrap_err();
        assert!(e.contains("90 的倍数"), "非法角度应被拒绝，实际：{e}");
        // 页码超出范围应报错而不是静默什么都不做
        assert!(rotate(p.to_str().unwrap(), 90, "9", true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compress_produces_valid_loadable_pdf() {
        let dir = tmp_dir("compress");
        let p = write_tiny_pdf(&dir, "c.pdf");
        let out = compress(p.to_str().unwrap(), false, 6).expect("压缩应成功");
        assert!(Path::new(&out).exists());
        // 产物必须能被 lopdf 再次加载，否则就是写坏了
        let doc = Document::load(win_long_path(&out)).expect("压缩产物应可被再次加载");
        assert_eq!(doc.get_pages().len(), 1);
        assert!(std::fs::metadata(&out).unwrap().len() > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
