// 轻签 LiteSign · CMS/PKCS#7 分离签名（detached）构建与解析
//
// 设计要点：
// - 采用 RSA PKCS#1 v1.5 + SHA-256 对文档摘要签名，生成标准 `adbe.pkcs7.detached`
//   容器，可被 Adobe / OpenSSL 等标准工具校验，而非私有格式。
// - 不引入 `cryptographic-message-syntax` 等需要 `KeyInfoSigner` 抽象的外部依赖，
//   直接用 rsa / sha2 / x509-cert 手写 DER，保持依赖最小、行为可控。
// - 签名输入为「SignedAttributes 的 DER 编码（SET，tag 0x31）」，符合 RFC 5652：
//   签名值覆盖 signedAttrs，signedAttrs 内嵌 messageDigest 属性（文档摘要）。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use x509_cert::ext::Extensions;
use x509_cert::time::Time;
use x509_cert::Certificate;

// ---------- DER 基础编码 ----------

/// 定长/不定长长度编码（仅支持定长，CMS 用不到不定长）
fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let mut bytes: Vec<u8> = Vec::new();
        let mut v = n;
        while v > 0 {
            bytes.push((v & 0xFF) as u8);
            v >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend_from_slice(&bytes);
        out
    }
}

/// SEQUENCE (0x30)
fn der_seq(content: &[u8]) -> Vec<u8> {
    let mut v = vec![0x30u8];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// SET (0x31)
fn der_set(content: &[u8]) -> Vec<u8> {
    let mut v = vec![0x31u8];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// INTEGER（最小字节大端；最高位为 1 时前置 0x00）
fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    if b.first().map_or(false, |&x| x & 0x80 != 0) {
        b.insert(0, 0x00);
    }
    let mut v = vec![0x02u8];
    v.extend(der_len(b.len()));
    v.extend_from_slice(&b);
    v
}

/// OCTET STRING
fn der_octet(content: &[u8]) -> Vec<u8> {
    let mut v = vec![0x04u8];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// OBJECT IDENTIFIER 的编码体（不含 tag/len）。
/// 验签方用它把「预期算法 OID」与 SignerInfo 中读到的 OID 做逐字节比对。
pub fn oid_body(oid: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    if oid.len() < 2 {
        return body;
    }
    body.push((oid[0] * 40 + oid[1]) as u8);
    for &c in &oid[2..] {
        let mut enc: Vec<u8> = Vec::new();
        let mut v = c;
        enc.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            enc.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        enc.reverse();
        body.extend_from_slice(&enc);
    }
    body
}

/// 完整 OID（tag 0x06 + len + 体）
fn der_oid(oid: &[u64]) -> Vec<u8> {
    let b = oid_body(oid);
    let mut v = vec![0x06u8];
    v.extend(der_len(b.len()));
    v.extend_from_slice(&b);
    v
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

/// 将若干 DER 片段拼接为一段字节（der_seq/der_set 只接受单个 &[u8]，故需先拼接）
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

// ---------- OID 常量 ----------
const OID_SIGNED_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 2];
const OID_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 1];
pub const OID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
pub const OID_SHA256_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 11];
const OID_CTYPE: &[u64] = &[1, 2, 840, 113549, 1, 9, 3];
const OID_MDIGEST: &[u64] = &[1, 2, 840, 113549, 1, 9, 4];

/// AlgorithmIdentifier（含 NULL 参数）
fn alg_id(oid: &[u64]) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&der_oid(oid));
    c.extend_from_slice(&der_null());
    der_seq(&c)
}

// ---------- 工具 ----------

/// SHA-256，返回定长 32 字节
pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// 从 PEM 文本中提取 DER 字节（去掉头尾与空白后 base64 解码）
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    B64.decode(b64).map_err(|e| format!("PEM 解码失败: {e}"))
}

// ---------- DER 解析（用于验签阶段定位签名属性与证书） ----------

struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    total: usize,
}

fn read_tlv(b: &[u8], pos: usize) -> Result<Tlv<'_>, String> {
    let tag = *b.get(pos).ok_or_else(|| "DER 越界：缺少标签".to_string())?;
    let (len, llen) = read_len(b, pos + 1)?;
    let cs = pos + 1 + llen;
    let content = b
        .get(cs..cs + len)
        .ok_or_else(|| "DER 越界：缺少内容".to_string())?;
    Ok(Tlv {
        tag,
        content,
        total: 1 + llen + len,
    })
}

fn read_len(b: &[u8], pos: usize) -> Result<(usize, usize), String> {
    let f = *b.get(pos).ok_or_else(|| "DER 越界：缺少长度".to_string())?;
    if f < 0x80 {
        Ok((f as usize, 1))
    } else {
        let n = (f & 0x7F) as usize;
        // 长度字段的「长度」最多 8 字节（可表达 2^56），超出即为畸形数据，
        // 继续移位会在 usize 上回绕（release 静默错值 / debug panic）
        if n == 0 || n > 8 {
            return Err("DER 格式异常：长度字段非法".to_string());
        }
        let mut v: usize = 0;
        for i in 0..n {
            let byte = *b
                .get(pos + 1 + i)
                .ok_or_else(|| "DER 越界：长度字节".to_string())?;
            v = (v << 8) | (byte as usize);
        }
        Ok((v, 1 + n))
    }
}

fn children(b: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < b.len() {
        let t = read_tlv(b, pos)?;
        out.push(Tlv {
            tag: t.tag,
            content: t.content,
            total: t.total,
        });
        pos += t.total;
    }
    Ok(out)
}

// ---------- 构建签名 ----------

/// 构建 CMS/PKCS#7 分离签名容器。
/// - cert_der：签名者 X.509 证书 DER。
/// - key：RSA 私钥。
/// - doc_digest：待签名文档的 SHA-256 摘要（32 字节）。
///
/// 注意：容器长度仅取决于证书/密钥/算法（与文档内容无关），故可先用零摘要
/// 预构建一次以获知占位长度，再填充真实摘要——保证「原位写入」时字节偏移不变。
pub fn build_cms(
    cert_der: &[u8],
    key: &RsaPrivateKey,
    doc_digest: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let cert = Certificate::from_der(cert_der).map_err(|e| format!("证书解析失败: {e}"))?;
    let issuer = cert
        .tbs_certificate
        .issuer
        .to_der()
        .map_err(|e| e.to_string())?;
    let serial = cert
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| e.to_string())?;
    let ias = der_seq(&cat(&[issuer.as_slice(), serial.as_slice()])); // IssuerAndSerialNumber

    // signed attributes（SET 内按 OID 升序：content-type < message-digest）
    let ctype_inner = der_set(&cat(&[der_oid(OID_DATA).as_slice()]));
    let ctype_attr = der_seq(&cat(&[der_oid(OID_CTYPE).as_slice(), ctype_inner.as_slice()]));
    let md_inner = der_set(&cat(&[der_octet(doc_digest).as_slice()]));
    let md_attr = der_seq(&cat(&[der_oid(OID_MDIGEST).as_slice(), md_inner.as_slice()]));
    let sa_content = cat(&[ctype_attr.as_slice(), md_attr.as_slice()]);
    let sa = der_set(&sa_content); // 0x31 + len + content：即签名运算的输入

    let sig_input = sha256(&sa);
    let signature = key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &sig_input)
        .map_err(|e| format!("签名运算失败: {e}"))?;

    // SignerInfo（version 1：用 IssuerAndSerialNumber），整体须包为 SEQUENCE(0x30)
    let mut si_inner = Vec::new();
    si_inner.extend_from_slice(&der_int(&[1u8])); // version 1
    si_inner.extend_from_slice(&ias); // IssuerAndSerialNumber
    si_inner.extend_from_slice(&alg_id(OID_SHA256)); // digestAlgorithm
    si_inner.push(0xA0u8); // signedAttrs [0] IMPLICIT
    si_inner.extend(der_len(sa_content.len()));
    si_inner.extend_from_slice(&sa_content);
    si_inner.extend_from_slice(&alg_id(OID_SHA256_RSA)); // signatureAlgorithm
    si_inner.extend_from_slice(&der_octet(&signature)); // signature
    let signer_info = der_seq(&si_inner);

    // SignedData（version 3：含 certificates 与 signerInfos），整体须包为 SEQUENCE(0x30)
    let mut sd_inner = Vec::new();
    sd_inner.extend_from_slice(&der_int(&[3u8])); // version 3
    sd_inner.extend_from_slice(&der_set(&cat(&[alg_id(OID_SHA256).as_slice()]))); // digestAlgorithms
    sd_inner.extend_from_slice(&der_seq(&cat(&[der_oid(OID_DATA).as_slice()]))); // encapContentInfo
    sd_inner.push(0xA0u8); // certificates [0] IMPLICIT
    sd_inner.extend(der_len(cert_der.len()));
    sd_inner.extend_from_slice(cert_der);
    sd_inner.extend_from_slice(&der_set(&signer_info)); // signerInfos
    let signed_data = der_seq(&sd_inner);

    // ContentInfo（[0] EXPLICIT 包裹 SignedData）
    let mut ci_content = Vec::new();
    ci_content.extend_from_slice(&der_oid(OID_SIGNED_DATA));
    let mut explicit = vec![0xA0u8];
    explicit.extend(der_len(signed_data.len()));
    explicit.extend_from_slice(&signed_data);
    ci_content.extend_from_slice(&explicit);
    let content_info = der_seq(&ci_content);

    Ok(content_info)
}

// ---------- 解析签名（验签用） ----------

pub struct CmsInfo {
    pub cert_der: Vec<u8>,
    /// SignedData.certificates 中的全部证书 DER（首项为签名者证书）。
    /// 仅用于呈现「链里有几张证书」这一事实，本软件不做信任链校验。
    pub all_certs: Vec<Vec<u8>>,
    pub signed_attrs: Vec<u8>, // 0x31 + len + content：签名运算输入
    pub signature: Vec<u8>,
    pub embedded_digest: [u8; 32],
    /// SignerInfo.digestAlgorithm 的 OID 编码体（不含 tag/len）
    pub digest_alg_oid: Vec<u8>,
    /// SignerInfo.signatureAlgorithm 的 OID 编码体（不含 tag/len）
    pub sig_alg_oid: Vec<u8>,
}

/// 从 AlgorithmIdentifier（SEQUENCE）中取出 OID 编码体。
fn alg_oid(alg: &Tlv) -> Result<Vec<u8>, String> {
    let ch = children(alg.content)?;
    let o = ch.iter().find(|t| t.tag == 0x06).ok_or("算法标识缺少 OID")?;
    Ok(o.content.to_vec())
}

/// 解析 CMS 容器，提取验签所需字段。
pub fn parse_cms_for_verify(cms: &[u8]) -> Result<CmsInfo, String> {
    let top = read_tlv(cms, 0)?;
    if top.tag != 0x30 {
        return Err("CMS 顶层应为 SEQUENCE".into());
    }
    let top_ch = children(top.content)?;
    let a0 = top_ch
        .iter()
        .find(|t| t.tag == 0xA0)
        .ok_or("CMS 缺少 [0] 内容（SignedData）")?;
    let sd = read_tlv(a0.content, 0)?;
    if sd.tag != 0x30 {
        return Err("SignedData 应为 SEQUENCE".into());
    }
    let sd_ch = children(sd.content)?;
    let certs = sd_ch
        .iter()
        .find(|t| t.tag == 0xA0)
        .ok_or("CMS 缺少证书")?;
    // SignedData 中 digestAlgorithms 与 signerInfos 同为 SET(0x31)，取最后一个即 signerInfos
    let signers = sd_ch
        .iter()
        .rev()
        .find(|t| t.tag == 0x31)
        .ok_or("CMS 缺少签名者")?;

    // 逐个读取 certificates 字段中的全部证书（首项为签名者证书）。
    // 只取第一张的话，「链里共有几张证书」这个事实就无法呈现。
    let mut all_certs: Vec<Vec<u8>> = Vec::new();
    let mut off = 0usize;
    while off < certs.content.len() {
        let t = read_tlv(certs.content, off)?;
        if t.tag != 0x30 {
            return Err("证书应为 SEQUENCE".into());
        }
        if t.total == 0 {
            return Err("证书长度异常".into());
        }
        all_certs.push(certs.content[off..off + t.total].to_vec());
        off += t.total;
    }
    if all_certs.is_empty() {
        return Err("CMS 缺少证书".into());
    }

    // signerInfos 内可能有多条 SignerInfo（多签名者）。本验签实现只解析并校验
    // 第一条，其余会被静默忽略而界面仍显示「通过」——那是误导性结论，明确拒绝。
    let n_signers = children(signers.content)?.len();
    if n_signers != 1 {
        return Err(format!(
            "该 CMS 含 {n_signers} 个签名者，本软件仅支持单个签名者验签"
        ));
    }

    let si = read_tlv(signers.content, 0)?;
    if si.tag != 0x30 {
        return Err("SignerInfo 应为 SEQUENCE".into());
    }
    let si_ch = children(si.content)?;

    // SignerInfo 字段顺序：version(INTEGER) / IssuerAndSerialNumber(SEQ) /
    // digestAlgorithm(SEQ) / [0] signedAttrs / signatureAlgorithm(SEQ) / signature(OCTET)。
    // 三个 SEQUENCE 按序即 ias、digestAlgorithm、signatureAlgorithm。
    let mut seqs = si_ch.iter().filter(|t| t.tag == 0x30);
    let ias = seqs.next().ok_or("SignerInfo 缺少 IssuerAndSerialNumber")?;
    // 按 IssuerAndSerialNumber 匹配签名者证书：此前固定取 certificates[0]，
    // 构造的 CMS 可让「签名者声明的身份」与实际参与校验/展示的证书不一致。
    // 比较双方都用 x509 crate 重编码后的完整 TLV：build_cms 写入的就是
    // cert.issuer/serial_number 的 to_der()，若按 TBS 原始字节比较会因
    // 重编码差异（字符串类型归一等）而匹配失败
    let issuer_tlv = read_tlv(ias.content, 0)?;
    if issuer_tlv.tag != 0x30 {
        return Err("IssuerAndSerialNumber 结构异常".into());
    }
    let serial_tlv = read_tlv(ias.content, issuer_tlv.total)?;
    let ias_issuer = &ias.content[..issuer_tlv.total];
    let ias_serial = &ias.content[issuer_tlv.total..issuer_tlv.total + serial_tlv.total];
    let cert_der = all_certs
        .iter()
        .find(|c| {
            Certificate::from_der(c)
                .ok()
                .and_then(|cert| {
                    let iss = cert.tbs_certificate.issuer.to_der().ok()?;
                    let ser = cert.tbs_certificate.serial_number.to_der().ok()?;
                    Some(iss.as_slice() == ias_issuer && ser.as_slice() == ias_serial)
                })
                .unwrap_or(false)
        })
        .ok_or("证书列表中找不到签名者声明的证书（Issuer/Serial 不匹配）")?
        .clone();
    let digest_alg = seqs.next().ok_or("SignerInfo 缺少 digestAlgorithm")?;
    let sig_alg = seqs.next().ok_or("SignerInfo 缺少 signatureAlgorithm")?;
    let digest_alg_oid = alg_oid(digest_alg)?;
    let sig_alg_oid = alg_oid(sig_alg)?;

    let sa_field = si_ch
        .iter()
        .find(|t| t.tag == 0xA0)
        .ok_or("CMS 缺少签名属性 signedAttrs")?;

    // 还原 SignedAttributes 的 SET 编码（签名输入）
    let mut sa = Vec::new();
    sa.push(0x31u8);
    sa.extend(der_len(sa_field.content.len()));
    sa.extend_from_slice(sa_field.content);

    let sig_tlv = si_ch
        .iter()
        .find(|t| t.tag == 0x04)
        .ok_or("CMS 缺少签名值")?;
    let signature = sig_tlv.content.to_vec();

    // 提取 messageDigest 属性（文档摘要）
    let sa_ch = children(sa_field.content)?;
    let md_body = oid_body(OID_MDIGEST);
    let mut embedded_digest = [0u8; 32];
    let mut found = false;
    for attr in sa_ch {
        let a_ch = children(attr.content)?;
        if a_ch.len() < 2 {
            continue;
        }
        if a_ch[0].content == md_body.as_slice() {
            let vals = &a_ch[1];
            let val_tlv = read_tlv(vals.content, 0)?;
            if val_tlv.tag != 0x04 {
                return Err("消息摘要属性值应为 OCTET STRING".into());
            }
            if val_tlv.content.len() != 32 {
                return Err("消息摘要长度异常".into());
            }
            embedded_digest.copy_from_slice(val_tlv.content);
            found = true;
        }
    }
    if !found {
        return Err("CMS 缺少消息摘要属性".into());
    }

    Ok(CmsInfo {
        cert_der,
        all_certs,
        signed_attrs: sa,
        signature,
        embedded_digest,
        digest_alg_oid,
        sig_alg_oid,
    })
}

// ---------- 证书信息呈现（只陈述事实，不做信任判断） ----------
//
// 设计原则：本软件能证明「内容自签名后未被修改」「签名与该证书的公钥匹配」「证书内容如下」，
// 但**无法证明签名者身份可信**——那需要信任链、有效期语义与吊销状态校验，本软件不做。
// 因此这里只如实呈现证书携带的每一项事实，把「是否可信」的判断权交回使用者。

/// 常用扩展密钥用途（EKU）OID → 中文说明
fn eku_desc(oid: &ObjectIdentifier) -> Option<&'static str> {
    match oid.to_string().as_str() {
        "1.3.6.1.5.5.7.3.1" => Some("serverAuth（TLS 服务器身份验证）"),
        "1.3.6.1.5.5.7.3.2" => Some("clientAuth（TLS 客户端身份验证）"),
        "1.3.6.1.5.5.7.3.3" => Some("codeSigning（代码签名）"),
        "1.3.6.1.5.5.7.3.4" => Some("emailProtection（邮件与文档签名保护）"),
        "1.3.6.1.5.5.7.3.8" => Some("timeStamping（时间戳）"),
        "1.3.6.1.5.5.7.3.9" => Some("OCSPSigning（吊销状态签名）"),
        "1.2.840.113583.1.1.5" => Some("documentSigning（Adobe 文档签名）"),
        "1.3.6.1.4.1.311.10.3.12" => Some("documentSigning（Microsoft 文档签名）"),
        _ => None,
    }
}

/// 证书签名算法 OID → 中文说明（未知则原样输出 OID）
fn cert_sig_desc(oid: &ObjectIdentifier) -> String {
    let known = match oid.to_string().as_str() {
        "1.2.840.113549.1.1.11" => Some("sha256WithRSAEncryption"),
        "1.2.840.113549.1.1.12" => Some("sha384WithRSAEncryption"),
        "1.2.840.113549.1.1.13" => Some("sha512WithRSAEncryption"),
        "1.2.840.113549.1.1.5" => Some("sha1WithRSAEncryption（SHA-1 已不安全）"),
        "1.2.840.10045.4.3.2" => Some("ecdsa-with-SHA256"),
        _ => None,
    };
    match known {
        Some(n) => format!("{n}（{oid}）"),
        None => oid.to_string(),
    }
}

/// KeyUsage 的用途位 → 中文
fn key_usage_desc(k: &KeyUsage) -> String {
    use x509_cert::ext::pkix::KeyUsages as K;
    let mut v: Vec<&'static str> = Vec::new();
    if k.0.contains(K::DigitalSignature) {
        v.push("数字签名");
    }
    if k.0.contains(K::NonRepudiation) {
        v.push("不可否认");
    }
    if k.0.contains(K::KeyEncipherment) {
        v.push("密钥加密");
    }
    if k.0.contains(K::DataEncipherment) {
        v.push("数据加密");
    }
    if k.0.contains(K::KeyAgreement) {
        v.push("密钥协商");
    }
    if k.0.contains(K::KeyCertSign) {
        v.push("签发下级证书");
    }
    if k.0.contains(K::CRLSign) {
        v.push("签发吊销列表");
    }
    if k.0.contains(K::EncipherOnly) {
        v.push("仅加密");
    }
    if k.0.contains(K::DecipherOnly) {
        v.push("仅解密");
    }
    if v.is_empty() {
        "（未置任何用途位）".to_string()
    } else {
        v.join("、")
    }
}

/// 按显示宽度补齐：中日韩字符按 2、其余按 1，整体补齐到 n 个半角宽
fn pad_cn(s: &str, n: usize) -> String {
    let w: usize = s
        .chars()
        .map(|c| if (c as u32) > 0x2000 { 2 } else { 1 })
        .sum();
    let mut out = s.to_string();
    for _ in 0..n.saturating_sub(w) {
        out.push(' ');
    }
    out
}

/// 生成一行「  字段名    值」，供等宽文本区对齐显示。
/// 字段列统一补齐到 8 个半角宽，再固定跟 2 个空格作分隔，
/// 否则 4 字字段名（8 宽）补齐后就没有间隔了。
pub fn line(k: &str, v: String) -> String {
    format!("  {}  {}", pad_cn(k, 8), v)
}

/// 时间 → "YYYY-MM-DD HH:MM:SS UTC"
fn fmt_time(t: &Time) -> Result<String, String> {
    let secs = t.to_unix_duration().as_secs() as i64;
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|e| format!("证书时间解析失败: {e}"))?;
    Ok(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// 当前 Unix 秒（取不到返回 0，仅用于粗略的过期判断）
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 指纹 → 每行 8 组四位十六进制，便于人工逐段核对
fn fmt_fp(bytes: &[u8]) -> String {
    let hexs = hex::encode(bytes);
    let mut groups: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < hexs.len() {
        let end = (i + 4).min(hexs.len());
        groups.push(hexs[i..end].to_string());
        i = end;
    }
    groups
        .chunks(8)
        .map(|c| c.join(" "))
        .collect::<Vec<_>>()
        .join("\n          ")
}

/// 从证书 DER 中取出 tbsCertificate 的完整原始字节（含 tag 与长度）。
/// 不能用 `tbs.to_der()` 重新编码代替：x509-cert 的重新编码不保证与原始字节一致
/// （例如时间字段可能改换 UTCTime / GeneralizedTime），会导致签名校验必然失败。
/// 签名是对「原始 TBS 字节」计算的，必须原样取出。
fn tbs_raw(cert_der: &[u8]) -> Result<&[u8], String> {
    let top = read_tlv(cert_der, 0)?;
    if top.tag != 0x30 {
        return Err("证书应为 SEQUENCE".into());
    }
    let base = top.content.as_ptr() as usize - cert_der.as_ptr() as usize;
    let first = children(top.content)?
        .into_iter()
        .next()
        .ok_or("证书缺少主体（tbsCertificate）")?;
    if first.tag != 0x30 {
        return Err("tbsCertificate 应为 SEQUENCE".into());
    }
    Ok(&cert_der[base..base + first.total])
}

/// 取指定 OID 的扩展值字节
fn ext_bytes<'a>(exts: Option<&'a Extensions>, oid: &str) -> Option<&'a [u8]> {
    let exts = exts?;
    exts.iter()
        .find(|e| e.extn_id.to_string() == oid)
        .map(|e| e.extn_value.as_bytes())
}

/// 把一张证书的 DER 呈现为多行事实列表。**不做任何信任判断。**
pub fn describe_cert(der: &[u8]) -> Result<String, String> {
    let cert = Certificate::from_der(der).map_err(|e| format!("证书解析失败: {e}"))?;
    let tbs = &cert.tbs_certificate;
    let mut o: Vec<String> = Vec::new();

    o.push(line("使用者", tbs.subject.to_string()));
    o.push(line("签发者", tbs.issuer.to_string()));

    // 自签名判定：名称相同只是「看起来自签」，必须再用证书自身公钥验签通过才算真自签。
    let subj_der = tbs.subject.to_der().unwrap_or_default();
    let iss_der = tbs.issuer.to_der().unwrap_or_default();
    let tbs_der = tbs_raw(der)?;
    let spki_der = tbs
        .subject_public_key_info
        .to_der()
        .map_err(|e| format!("公钥编码失败: {e}"))?;
    // 注意 verify 的第二个参数是「已计算好的摘要」而非原始消息——
    // `Pkcs1v15Sign::new::<Sha256>()` 里的 Sha256 只用于声明 DigestInfo 中的算法标识。
    // 传入原始 TBS 会让校验必然失败（签名侧才是对原始消息做哈希）。
    // 摘要必须按证书实际声明的签名算法选择：此前硬编码 SHA-256，
    // SHA-384/512WithRSA 的合法自签会被误标「异常」。
    let self_result: Result<bool, String> = rsa::RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|_| "非 RSA 公钥，自签校验仅支持 RSA".to_string())
        .and_then(|pk| {
            let check = |digest: &[u8], pad: Pkcs1v15Sign| {
                pk.verify(pad, digest, cert.signature.raw_bytes())
                    .map(|_| true)
                    .map_err(|e| e.to_string())
            };
            match cert.signature_algorithm.oid.to_string().as_str() {
                "1.2.840.113549.1.1.11" => check(&Sha256::digest(tbs_der), Pkcs1v15Sign::new::<Sha256>()),
                "1.2.840.113549.1.1.12" => check(&Sha384::digest(tbs_der), Pkcs1v15Sign::new::<Sha384>()),
                "1.2.840.113549.1.1.13" => check(&Sha512::digest(tbs_der), Pkcs1v15Sign::new::<Sha512>()),
                other => Err(format!(
                    "签名算法 {other} 的自签校验未支持（仅支持 SHA-256/384/512 WithRSA）"
                )),
            }
        });
    let nature = if subj_der.is_empty() {
        "（无法读取证书名称）".to_string()
    } else if subj_der != iss_der {
        format!("由「{}」签发", tbs.issuer)
    } else {
        match self_result {
            Ok(true) => "自签名 —— 由签名者本人签发，未经第三方机构认证".to_string(),
            Ok(false) => "使用者与签发者名称相同，但自签名校验未通过（异常）".to_string(),
            Err(reason) => format!("使用者与签发者名称相同；自签校验未能执行（{reason}）"),
        }
    };
    o.push(line("证书性质", nature));

    o.push(line(
        "序列号",
        hex::encode(tbs.serial_number.as_bytes()).to_uppercase(),
    ));

    let nb_txt = fmt_time(&tbs.validity.not_before)?;
    let na_txt = fmt_time(&tbs.validity.not_after)?;
    let nb_s = tbs.validity.not_before.to_unix_duration().as_secs() as i64;
    let na_s = tbs.validity.not_after.to_unix_duration().as_secs() as i64;
    o.push(line("有效期", format!("{nb_txt}  ~  {na_txt}")));

    let now = now_secs();
    let state = if now < nb_s {
        "尚未生效".to_string()
    } else if now > na_s {
        "已过期".to_string()
    } else {
        format!("在有效期内 · 剩余 {} 天", (na_s - now) / 86400)
    };
    o.push(line("当前状态", state));

    let alg_oid = tbs.subject_public_key_info.algorithm.oid.to_string();
    let bits = rsa::RsaPublicKey::from_public_key_der(&spki_der)
        .map(|pk| format!("{} 位", pk.n().bits()))
        .unwrap_or_else(|_| "未知".to_string());
    let pk_desc = if alg_oid == "1.2.840.113549.1.1.1" {
        format!("RSA {bits}")
    } else {
        format!("{alg_oid} {bits}")
    };
    o.push(line("公钥", pk_desc));
    o.push(line("签名算法", cert_sig_desc(&cert.signature_algorithm.oid)));
    o.push(line("指纹", format!("SHA-256  {}", fmt_fp(&sha256(der)))));

    let exts = tbs.extensions.as_ref();
    o.push(line(
        "基本约束",
        match ext_bytes(exts, "2.5.29.19") {
            Some(b) => match BasicConstraints::from_der(b) {
                Ok(x) if x.ca => "CA 证书（可签发下级证书）".to_string(),
                Ok(_) => "非 CA 证书（终端实体）".to_string(),
                Err(_) => "（解析失败）".to_string(),
            },
            None => "未声明".to_string(),
        },
    ));
    o.push(line(
        "密钥用途",
        match ext_bytes(exts, "2.5.29.15") {
            Some(b) => match KeyUsage::from_der(b) {
                Ok(x) => key_usage_desc(&x),
                Err(_) => "（解析失败）".to_string(),
            },
            None => "未声明".to_string(),
        },
    ));
    o.push(line(
        "扩展用途",
        match ext_bytes(exts, "2.5.29.37") {
            Some(b) => match ExtendedKeyUsage::from_der(b) {
                Ok(x) => {
                    let names: Vec<String> = x
                        .0
                        .iter()
                        .map(|oid| {
                            eku_desc(oid)
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| oid.to_string())
                        })
                        .collect();
                    if names.is_empty() {
                        "（空列表）".to_string()
                    } else {
                        names.join("、")
                    }
                }
                Err(_) => "（解析失败）".to_string(),
            },
            None => "未声明（未限定具体用途）".to_string(),
        },
    ));

    Ok(o.join("\n"))
}

/// 呈现 CMS 内嵌的全部证书构成（第 1 张为签名者证书）
pub fn describe_chain(certs: &[Vec<u8>]) -> String {
    let n = certs.len();
    let mut o = vec![line(
        "内嵌证书",
        if n == 1 {
            "1 张 · 仅签名者证书，无中间证书".to_string()
        } else {
            format!("{n} 张 · 签名者 1 张 + 其余 {} 张", n - 1)
        },
    )];
    if n > 1 {
        for (i, d) in certs.iter().enumerate() {
            let tag = if i == 0 { "签名者" } else { "中间 " };
            let desc = match Certificate::from_der(d) {
                Ok(c) => {
                    let is_ca = ext_bytes(c.tbs_certificate.extensions.as_ref(), "2.5.29.19")
                        .and_then(|b| BasicConstraints::from_der(b).ok())
                        .map(|x| x.ca)
                        .unwrap_or(false);
                    format!(
                        "{}{}",
                        c.tbs_certificate.subject,
                        if is_ca { "（CA）" } else { "" }
                    )
                }
                Err(_) => "（解析失败）".to_string(),
            };
            o.push(format!("  [{i}] {tag} {desc}"));
        }
    }
    o.join("\n")
}

/// 从 signedAttrs（已还原为 SET 编码）中提取签名时间
pub fn signing_time(signed_attrs: &[u8]) -> Option<String> {
    let set = read_tlv(signed_attrs, 0).ok()?;
    if set.tag != 0x31 {
        return None;
    }
    let want = oid_body(&[1, 2, 840, 113549, 1, 9, 5]);
    for attr in children(set.content).ok()? {
        let a_ch = children(attr.content).ok()?;
        if a_ch.len() < 2 || a_ch[0].content != want.as_slice() {
            continue;
        }
        let t = read_tlv(a_ch[1].content, 0).ok()?;
        let s = std::str::from_utf8(t.content).ok()?;
        // UTCTime / GeneralizedTime 按 RFC 5280 必须是 ASCII 数字时间串。
        // 非 ASCII 属畸形数据，这里必须先拦下：后面的 &s[0..2]、&s[2..4] 是按字节
        // 切片的，遇到多字节字符会落在字符内部而 panic——str 边界检查是内建的，
        // release 模式同样崩，不受 overflow-checks 影响。
        if !s.is_ascii() {
            return None;
        }
        return match t.tag {
            // UTCTime: YYMMDDHHMMSSZ（RFC 5280 规定 50~99 为 19xx，00~49 为 20xx）
            0x17 if s.len() >= 12 => {
                let yy: i32 = s[0..2].parse().ok()?;
                let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
                Some(format!(
                    "{year:04}-{}-{} {}:{}:{} UTC",
                    &s[2..4],
                    &s[4..6],
                    &s[6..8],
                    &s[8..10],
                    &s[10..12]
                ))
            }
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            0x18 if s.len() >= 14 => Some(format!(
                "{}-{}-{} {}:{}:{} UTC",
                &s[0..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12],
                &s[12..14]
            )),
            _ => None,
        };
    }
    None
}

// ---------- 自检：CMS 构建→解析→验签 全链路（验证手写 DER 正确性） ----------
#[cfg(test)]
mod tests {
    use super::*;
    // 仅 RsaPublicKey / pkcs8 的编解码 trait 需要显式导入，
    // Pkcs1v15Sign / RsaPrivateKey / Sha256 / Decode / Certificate 已由 use super::* 带入。
    use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey};
    use rsa::RsaPublicKey;
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256};
    use rand::rngs::OsRng;

    #[test]
    fn cms_roundtrip_sign_verify() {
        // 用 rsa  crate 直接生成 RSA-2048 私钥（避免 rcgen 在此环境密钥生成后端不可用的问题）
        let mut rng = OsRng;
        let rsa_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let key_pem = rsa_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();

        // 用 rcgen 基于该私钥签发自签名证书（rcgen 仅做签名，不触发密钥生成）
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "LiteSign self-check".to_string());
        let kp = KeyPair::from_pkcs8_pem_and_sign_algo(&key_pem, &PKCS_RSA_SHA256).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = cert.der().as_ref().to_vec();

        // 模拟文档摘要并构建 CMS 容器
        let doc = b"LiteSign PDF digital signature self-check";
        let doc_digest = sha256(doc);
        let cms = build_cms(&cert_der, &rsa_key, &doc_digest).unwrap();

        // 解析并校验：内嵌摘要必须与文档摘要一致
        let info = parse_cms_for_verify(&cms).unwrap();
        assert_eq!(info.embedded_digest, doc_digest, "内嵌摘要应等于文档摘要");

        // 用证书公钥验签 signedAttrs
        let sig_input = sha256(&info.signed_attrs);
        let cert2 = Certificate::from_der(&info.cert_der).unwrap();
        let spki = cert2
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        let pubkey = RsaPublicKey::from_public_key_der(&spki).unwrap();
        pubkey
            .verify(Pkcs1v15Sign::new::<Sha256>(), &sig_input, &info.signature)
            .expect("签名必须可被证书公钥校验通过");

        // 用另一份不同摘要构建的 CMS，其 embedded_digest 应随之变化（证明 messageDigest 属性确实写入）
        let mut other = doc_digest;
        other[0] ^= 0xFF;
        let cms_other = build_cms(&cert_der, &rsa_key, &other).unwrap();
        let info_other = parse_cms_for_verify(&cms_other).unwrap();
        assert_eq!(info_other.embedded_digest, other);
    }

    #[test]
    fn describe_cert_presents_facts_without_trust_verdict() {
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
            .push(DnType::CommonName, "LiteSign self-check".to_string());
        let kp = KeyPair::from_pkcs8_pem_and_sign_algo(&key_pem, &PKCS_RSA_SHA256).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = cert.der().as_ref().to_vec();

        let cms = build_cms(&cert_der, &rsa_key, &sha256(b"describe check")).unwrap();
        let info = parse_cms_for_verify(&cms).unwrap();
        assert_eq!(info.all_certs.len(), 1, "本例应只内嵌一张证书");

        let txt = describe_cert(&info.cert_der).expect("证书应可解析");
        println!("---- describe_cert 输出 ----\n{txt}\n----------------------------");
        assert!(txt.contains("CN=LiteSign self-check"), "应呈现使用者名称");
        assert!(txt.contains("自签名"), "自签名证书应被识别出来");
        assert!(txt.contains("RSA 2048 位"), "应呈现公钥算法与位数");
        assert!(txt.contains("序列号"), "应呈现序列号");
        assert!(txt.contains("指纹"), "应呈现证书指纹");
        // 只陈述事实，不得出现任何可信性结论
        for bad in ["✅", "可信", "签名有效", "身份验证通过"] {
            assert!(!txt.contains(bad), "证书描述不应给出可信性结论：{bad}");
        }

        // 指纹必须是 32 字节摘要（16 组四位 → 2 行），
        // 若误把整张证书 DER 当指纹，续行会多达数十行。
        let cont = txt.lines().filter(|l| l.starts_with("          ")).count();
        assert_eq!(cont, 1, "32 字节指纹应只占 2 行（1 行续行），实际 {cont} 行");

        // 字段名与值之间必须有空格分隔（4 字字段名补齐后容易与值粘连）
        for l in txt.lines() {
            let t = l.trim_start();
            if t.is_empty() || t.starts_with(char::is_whitespace) {
                continue;
            }
            let after = t.trim_start_matches(|c: char| !c.is_whitespace());
            assert!(
                after.starts_with(' '),
                "字段与值之间应有空格分隔：{l:?}"
            );
        }

        let chain = describe_chain(&info.all_certs);
        assert!(chain.contains("1 张"), "应说明链中只有一张证书：{chain}");
    }
}

// ---------- 单元测试（DER 编解码 / 摘要 / PEM / 签名时间） ----------
// 手写 DER 是本项目最脆的一环（解析错一位就验签失败），这里把基础编码
// 与已知回归点（signing_time 遇多字节字符 panic）逐条钉死。
#[cfg(test)]
mod tests_units {
    use super::*;

    fn utctime(s: &[u8]) -> Vec<u8> {
        let mut v = vec![0x17u8, s.len() as u8];
        v.extend_from_slice(s);
        v
    }

    /// 构造 signedAttrs：SET { SEQUENCE { OID signingTime, SET { UTCTime } } }
    fn signed_attrs_with_time(s: &[u8]) -> Vec<u8> {
        let oid = der_oid(&[1, 2, 840, 113549, 1, 9, 5]);
        let t = utctime(s);
        let attr = der_seq(&cat(&[&oid[..], &der_set(&t)[..]]));
        der_set(&attr)
    }

    #[test]
    fn der_len_uses_short_and_long_form() {
        assert_eq!(der_len(0), vec![0x00]);
        assert_eq!(der_len(0x7F), vec![0x7F]);
        // 长形式：首字节 0x80|len_of_len
        assert_eq!(der_len(0x80), vec![0x81, 0x80]);
        assert_eq!(der_len(300), vec![0x82, 0x01, 0x2C]);
    }

    #[test]
    fn der_tags_are_written_as_expected() {
        assert_eq!(der_seq(&[0x01]), vec![0x30, 0x01, 0x01]);
        assert_eq!(der_set(&[0x01]), vec![0x31, 0x01, 0x01]);
        assert_eq!(der_octet(&[0xAA]), vec![0x04, 0x01, 0xAA]);
        assert_eq!(der_null(), vec![0x05, 0x00]);
        // INTEGER 最高位为 1 时必须补 0x00，否则被解释成负数
        assert_eq!(der_int(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_int(&[0x7F]), vec![0x02, 0x01, 0x7F]);
    }

    #[test]
    fn oid_body_encodes_first_two_arcs_and_multibyte_rest() {
        // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
        let oid = &[1u64, 2, 840, 113549, 1, 1, 11];
        let body = oid_body(oid);
        assert_eq!(body[0], 40 * 1 + 2, "前两段应合并为 40*a+b");
        assert_eq!(*body.last().unwrap(), 11, "最后一段应为 11");
        // 完整编码应为 tag 0x06 + len + body
        let full = der_oid(oid);
        assert_eq!(full[0], 0x06);
        assert_eq!(full[1] as usize, body.len());
        assert_eq!(&full[2..], body.as_slice());
        // 段数不足时返回空而不是越界 panic
        assert!(oid_body(&[1]).is_empty());
    }

    #[test]
    fn sha256_matches_known_vector() {
        // 已知向量：SHA-256("abc")
        let d = sha256(b"abc");
        assert_eq!(
            hex::encode(d),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(d.len(), 32);
    }

    #[test]
    fn pem_to_der_decodes_body_and_rejects_garbage() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIBAgIBAA==\n-----END CERTIFICATE-----\n";
        let der = pem_to_der(pem).expect("合法 PEM 应可解码");
        assert_eq!(der.len(), 7, "base64 主体长度应为 7 字节");

        // 本函数只做「剥掉 PEM 标记行后 base64 解码」，不校验标签是否存在；
        // 因此主体为空时返回空 DER（调用方负责检查块是否完整）
        assert_eq!(
            pem_to_der("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
                .unwrap()
                .len(),
            0
        );
        // 非法 base64 字符必须报错
        assert!(pem_to_der("-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n").is_err());
    }

    #[test]
    fn signing_time_parses_utc_and_handles_century_rule() {
        assert_eq!(
            signing_time(&signed_attrs_with_time(b"260101120000Z")),
            Some("2026-01-01 12:00:00 UTC".to_string())
        );
        // RFC 5280：YY 50~99 属 19xx
        assert_eq!(
            signing_time(&signed_attrs_with_time(b"990101120000Z")),
            Some("1999-01-01 12:00:00 UTC".to_string())
        );
        // 长度不足的 UTCTime 应返回 None 而不是切片越界 panic
        assert_eq!(signing_time(&signed_attrs_with_time(b"2601")), None);
    }

    #[test]
    fn signing_time_never_panics_on_non_ascii_or_garbage() {
        // 回归：UTCTime 里出现多字节字符时，s[0..2] 会切在字符中间 panic
        // （str 边界检查是内建的，release 同样崩）
        let multibyte = b"2601011200\xE4\xB8\xAD\xE5\x9B\xBD";
        assert_eq!(signing_time(&signed_attrs_with_time(multibyte)), None);
        // 空 / 非 SET / 截断数据一律 None，不得 panic
        assert_eq!(signing_time(b""), None);
        assert_eq!(signing_time(&[0x30, 0x00]), None, "非 SET(0x31) 应返回 None");
        assert_eq!(signing_time(&[0x31, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01]), None);
    }

    #[test]
    fn tlv_readers_fail_instead_of_panicking_on_truncated_input() {
        // 长度字段越界 / 声明长度超过实际数据，都必须返回 Err
        assert_eq!(read_len(&[0x05], 0).unwrap(), (5, 1));
        assert!(read_len(&[], 0).is_err());
        assert!(read_len(&[0x84, 0x01], 0).is_err(), "声明 4 字节长度但只有 1 字节");
        assert_eq!(read_len(&[0x03], 0).unwrap(), (3, 1));
        assert!(read_tlv(&[0x04, 0x05, 0x01], 0).is_err(), "声明长度大于实际内容");
        let tlv = read_tlv(&[0x04, 0x02, 0xAA, 0xBB], 0).unwrap();
        assert_eq!((tlv.tag, tlv.content), (0x04, &[0xAAu8, 0xBB][..]));
        assert!(children(&[0x30, 0x08, 0x02, 0x01]).is_err(), "截断的 SEQUENCE 应报错");
    }

    #[test]
    fn describe_cert_rejects_non_certificate_bytes() {
        let err = describe_cert(&[0x01, 0x02, 0x03]).unwrap_err();
        assert!(!err.is_empty(), "非证书数据应给出错误说明");
    }

    #[test]
    fn fmt_fp_and_pad_cn_keep_display_stable() {
        // 指纹格式：16 字节 → 8 组四位
        let fp = fmt_fp(&[0xABu8; 16]);
        assert_eq!(fp.matches(' ').count(), 7, "16 字节应为 8 组四位（7 个分隔空格）：{fp}");
        assert!(!fp.contains('\n'), "16 字节指纹应只占一行：{fp}");
        assert!(!fp.is_empty());
        // 中文 CN 按显示宽度补齐（中文占 2 列），不得 panic
        assert!(pad_cn("中文", 10).chars().count() >= 2);
        assert!(pad_cn("ab", 4).len() >= 2);
        let l = line("版本", "1.1.0".to_string());
        assert!(l.trim_start().starts_with("版本"), "实际：{l:?}");
        assert!(l.contains("1.1.0"));
    }
}
