<div align="center">

# 轻签 LiteSign

生成自签证书，为 PDF 添加数字签名并验证签名，另含压缩、旋转、文本提取与格式转换工具。

[下载最新版](https://github.com/trushotsoft/litesign/releases/latest) · [更新日志](./CHANGELOG.md) · [反馈问题](https://github.com/trushotsoft/litesign/issues) · [全部软件](https://www.qunxiang.com.cn/products/)

</div>

![轻签 LiteSign 主界面](./images/preview.png)

*轻签 v1.2.0 · 主界面*

## 快速开始

> `.pem` 的私钥为明文，需要密码保护时请保存为 `.pfx`；证书与私钥仅保存于所选导出位置，遗失无法找回。

1. 打开[最新版发布页](https://github.com/trushotsoft/litesign/releases/latest)，在 **Assets** 中下载以 `LiteSign-setup-` 开头的安装包，双击运行并按向导完成安装。
2. 启动轻签，点「生成签名证书」，填写证书名称（CN）与组织（O），选择有效期（1、2、3、5 或 10 年）、保存格式（`.pem` 或 `.pfx`）与保存位置；使用 `.pfx` 时设置证书密码，点「开始生成」。
3. 点「PDF 签名」，选择待签名 PDF 与签名证书（`.pfx` 需输入证书密码），确认输出方式后点「开始 PDF 数字签名」。
4. 点「验证签名」，选择待验证 PDF 后点「开始验证签名」，核对签名结果与证书信息。

## 功能

| 功能 | 说明 |
| --- | --- |
| **证书生成** | 生成自签 X.509 证书，可保存为 `.pem` 或 `.pfx` |
| **数字签名** | 为 PDF 添加数字签名，默认生成新文件 |
| **验证签名** | 校验文档完整性与签名证书信息，识别文档是否被改动 |
| **PDF 工具** | 压缩、旋转、提取文本、PDF 转图片与图片转 PDF |

## 使用边界

- 自签证书在接收方阅读器中可能提示签名者身份未知或签名不受信任。验证签名只校验文档完整性与签名值是否匹配，不校验证书信任链与吊销状态。
- 「PDF 签名」默认生成新文件，原文件保持不变；选择「原地覆盖」时会替换原文件。「压缩 PDF」与「旋转 PDF」默认「原地覆盖」，可改为「生成新文件」。
- 「压缩 PDF」按文档结构重建并去除冗余对象，不改变内容与排版；「提取 PDF 文本」不支持扫描件；「PDF 转图片」逐页渲染为位图，不保留可选中文字。
- 「图片转 PDF」支持 JPG、PNG 与 WebP，按选择顺序每张图片生成一页。

> 自签证书适用于内部流转与留档，不保证签名结果具有法律效力。用于对外签署前，请咨询法律专业人士。

## 运行要求

| 项目 | 要求 |
| --- | --- |
| 系统 | Windows 10 及以上，64 位 |
| 内存 | 512 MB 及以上 |
| 磁盘 | 可用空间 100 MB 以上 |
| WebView2 | 需具备 WebView2 运行时，Windows 11 已自带，Windows 10 通常已随 Microsoft Edge 安装 |

## 从源码构建

1. 准备 Windows 10/11、Node.js 22 及以上、Rust 稳定版工具链（MSVC）、Visual Studio 生成工具（勾选「使用 C++ 的桌面开发」与 Windows SDK）及 WebView2 运行时。
2. 在仓库根目录执行 `npm install`。
3. 运行 `build.bat`，产物位于 `build\litesign.exe`。

首次编译需下载并编译 Rust 依赖，耗时数分钟至数十分钟。`src-tauri/.cargo/config.toml` 已配置静态链接 MSVC 运行库，产物不依赖 `VCRUNTIME140.dll`。

## 反馈

请在 [Issues](https://github.com/trushotsoft/litesign/issues) 中注明软件版本、系统版本、操作步骤与报错原文。截图请遮盖客户资料、证书信息与私钥。

## 许可

本项目采用 [MIT](./LICENSE) 许可。第三方组件声明见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)，许可证全文见 [licenses/](./licenses/)。

---

群像设计工作室 · [hi@qunxiang.com.cn](mailto:hi@qunxiang.com.cn)
