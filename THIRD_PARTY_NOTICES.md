# 第三方组件与许可声明

本项目以 MIT 许可发布（见 `LICENSE`）。下列第三方组件随二进制一起分发，
其许可与版权归各自作者所有。

## 直接依赖（随二进制分发）

| 组件 | 许可 | 用途 |
| --- | --- | --- |
| Tauri / wry / tao | Apache-2.0 OR MIT | 桌面外壳与 WebView |
| rusqlite / libsqlite3-sys | MIT；SQLite 本身为 Public Domain | 密码库与任务库 |
| sevenz-rust2 | Apache-2.0 | 7z 结构解析与密码快筛 |
| unrar | 元数据声明 MIT OR Apache-2.0；内置的 UnRAR 源码遵循 UnRAR License | RAR 目录读取与密码快筛 |
| aes / cipher / hmac / sha1 / sha2 / pbkdf2 / scrypt | MIT OR Apache-2.0 | ZipCrypto / WinZip-AES / 密码库加密 |
| flate2 | MIT OR Apache-2.0 | Deflate 解压 |
| encoding_rs | (Apache-2.0 OR MIT) AND BSD-3-Clause | 文件名编码识别 |
| chrono | MIT OR Apache-2.0 | 时间戳 |
| serde / serde_json / thiserror / crc32fast / getrandom | MIT OR Apache-2.0 | 序列化、错误与校验 |

完整的依赖树与版本见 `Cargo.lock`；各组件许可全文见其 crate 包内 `LICENSE*` 文件。

## 特别说明：UnRAR

`unrar` crate 会静态编译 UnRAR 源码。UnRAR License 允许自由使用与再分发，
但**禁止使用该源码开发 RAR 压缩算法**，也禁止将其用于创建与 RAR 兼容的压缩器。
本项目只使用其解压/读取能力，不实现 RAR 压缩。

## 外部程序依赖（不随本项目分发）

- **7-Zip**（`7z.exe`）：本项目通过命令行调用用户自行安装的 7-Zip 完成正式解压。
  7-Zip 采用 GNU LGPL + unRAR 限制条款，需由用户单独安装并遵守其许可。
- **Microsoft Edge WebView2 Runtime**：Tauri 在 Windows 上依赖系统已安装的 WebView2。
