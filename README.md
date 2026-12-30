<div align="center">

# 轻签 LiteSign

轻签 LiteSign 是 Windows 桌面端 PDF 数字签名与证书工具，可生成自签证书、为 PDF 添加数字签名并验证签名，并提供压缩、旋转与文本提取等常用 PDF 工具。

</div>

[下载 v1.2.0](https://github.com/TrushotSoft/litesign/releases/latest/download/litesign.exe) · [版本发布](https://github.com/TrushotSoft/litesign/releases) · [更新日志](./CHANGELOG.md) · [反馈问题](https://github.com/TrushotSoft/litesign/issues)

![轻签 LiteSign 主界面](./images/preview.png)

*界面截图基于 v1.2.0 界面。*

---

## 快速开始

1. 下载 `litesign.exe` 后双击运行。程序为单个可执行文件，无需安装。
2. 点「生成签名证书」，填写证书名称（CN）与组织（O），选择有效期与保存格式（`.pem` 或 `.pfx`）及保存位置，点「开始生成」。
3. 点「PDF 签名」，选择待签名 PDF 与签名证书（`.pfx` 需填密码），确认输出方式后点「开始 PDF 数字签名」。
4. 点「验证签名」，选择待验证 PDF 后点「开始验证签名」，核对签名与证书信息。

> `.pem` 的私钥为明文，需要密码保护时请保存为 `.pfx`；证书与私钥仅保存于导出位置，遗失无法找回。

---

## 功能

| 功能 | 说明 |
| --- | --- |
| **证书生成** | 生成自签 X.509 证书，可导出为 `.pem` 或 `.pfx` |
| **数字签名** | 为 PDF 添加数字签名 |
| **验证签名** | 校验签名与证书信息，识别文档是否被改动 |
| **PDF 工具** | 压缩、旋转、提取文本、PDF 转图片与图片转 PDF |

---

## 使用边界

- 自签证书在接收方阅读器中可能提示签名者身份未知或签名不受信任。这不影响文档完整性校验；如需消除提示，可将证书导入接收方的受信任存储，或改用公开信任的 CA 签发的证书。
- 「PDF 签名」默认生成新文件，原文件保持不变；输出方式选择「原地覆盖」时会替换原文件。

> 自签证书适用于内部流转与留档，不保证签名结果具有法律效力。用于对外签署前，请咨询法律专业人士。

---

## 运行要求

| 项目 | 要求 |
| --- | --- |
| 系统 | Windows 10 及以上，64 位 |
| 内存 | 512 MB 及以上 |
| 磁盘 | 可用空间 100 MB 以上 |
| WebView2 | 需具备 WebView2 运行时，Windows 11 已自带，Windows 10 通常已随 Microsoft Edge 安装 |

---

## 从源码构建

1. 准备 Windows 10/11、Node.js 22 及以上、Rust 稳定版工具链（MSVC）、Visual Studio 生成工具（勾选「使用 C++ 的桌面开发」与 Windows SDK）及 WebView2 运行时。
2. 在仓库根目录执行 `npm install`。
3. 运行 `build.bat`，产物位于 `build\litesign.exe`。

首次编译需下载并编译 Rust 依赖，耗时数分钟至数十分钟。`src-tauri/.cargo/config.toml` 已配置静态链接 MSVC 运行库，产物不依赖 `VCRUNTIME140.dll`。

---

## 反馈

请在 [Issues](https://github.com/TrushotSoft/litesign/issues) 中注明系统版本、操作步骤与报错原文。截图请遮盖客户资料、证书信息与私钥。

---

## 许可

本项目采用 [MIT](./LICENSE) 许可。第三方组件声明见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)，许可证全文见 [licenses/](./licenses/)。

群像设计工作室 · hi@qunxiang.com.cn
