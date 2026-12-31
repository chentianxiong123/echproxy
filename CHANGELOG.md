# Changelog

本文件记录 echproxy 的重要变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

## [0.1.2] — 2026-12-31

### 修复（Fixed）
- **默认 CA 路径从 `/tmp` 改为持久化目录**：默认 `CAPath` 改为 `$XDG_DATA_HOME/echproxy/ca.pem`，未设置时为 `~/.local/share/echproxy/ca.pem`（无法取 home 时回落 `/var/lib/echproxy/ca.pem`）；避免重启/清 `/tmp` 后 CA 变化导致客户端信任失效。


## [0.1.1] — 2026-12-31

### 修复（Fixed）
- **Chrome/Firefox 指纹 + ECH 握手失败**：修复 `third_party/utls` 的 `certificateMsgTLS13` 丢失原始线上字节导致 TLS 1.3 `CertificateVerify` 验签失败的问题；同时给 Firefox ClientHello spec 补 ECH 占位扩展。`chrome` / `firefox` / `stdlib` 三种指纹均可正常 ECH。
### 固定（Fixed）
- **DNS 压缩指针循环 → 栈溢出崩溃节点**：`readDNSName` 的 `visited` map 原来在**每次递归调用内新建**，自检形同虚设；畸形 DNS 响应（指针自指/互指）会无限递归 → `fatal error: stack overflow` → 节点进程崩溃。修复：`visited` 跨递归共享
- **SVCB 压缩指针 → ECH 漏检**：解析 HTTPS(SVCB) 记录时只把 `rdata` 切片传给 name 解析器，而 SVCB 的 target name 若是压缩指针，其偏移**相对整个 DNS 消息** → 在切片内解析越界 → 整条记录被静默跳过 → 拿不到 ECH 配置（节点会降级成明文 SNI，随即被 SNI 阻断）。修复：以整个响应为缓冲区解析 name，再把位置换算回 rdata 内偏移

### 固定（Fixed）
- **ECH provider 证书验证失败导致整站不可用**：uTLS v1.8.2 + Go 1.26 下，Cloudflare 的 ECH provider（`cloudflare-ech.com`）证书验证报 `ECDSA verification failure`（uTLS 在 ECH 路径忽略 `InsecureSkipVerify`）。修复：`-ech-fallback` 改为**默认开启** —— ECH 全失败时降级明文 SNI TLS
- **DoH 返回污染 IP 导致 502**：部分 DoH 端点给 example.com 返回 `162.159.160.x` 等非真实边缘节点（系统 DNS 是 `104.20.23.154`），节点正确拒绝伪造证书但整站不可用。修复：新增 `-dns-fallback`（默认开启）—— DoH 的 IP 全握手失败时用系统 DNS 解析的 IP 再试一轮

### 新增（Added）
- **嗅探器探测改用搜索页**（`/search?q=probe` 而非首页）：挑战只在具体请求上触发（实测 Anubis 首页 200、搜索页 202），探首页会漏判挑战类型
- **嗅探器挑战检测不再只在 HTTP 200 时做**：Anubis 挑战页返回 202
- **嗅探器识别 Anubis v1.2x PoW**：按 `anubis_challenge` / `anubis_version` 特征识别（新版本已无 "working on the proof" 文案）
- **嗅探器把 blocked 的站也写进标注文件**：省略会让 mysearch 沿用旧的乐观标注
- **系统 DNS 兜底** `-dns-fallback`：应对 DoH 端点返回被审查/污染的假 IP
- **协议级 e2e 测试** `e2e/proxy-smoke.mjs`：`/healthz`、`/ca.pem`、绝对 URI 代理、CONNECT 隧道 + TLS 校验、SOCKS5 握手；CI 里会起临时节点跑
- **嗅探器输出 mysearch 标注文件** `sniff -annotations`：格式为 `{"url":{"mode","note"}}`，mysearch 直接消费（优先于内置标注，5 分钟生效）
- **站点访问方式嗅探器** `cmd/sniff`：输出每站的 ECH 支持、直连/代理可达性、挑战类型（metarefresh / pow / captcha / none）与推荐方式（`ech+moli` / `mihomo` / `direct` / `blocked`）；支持 `-json` 输出供 mysearch 导入
- **绝对 URI 正向代理**：客户端发 `GET https://host/path`，节点内部 DoH+ECH 抓取后返回（Node/Bun fetch 可直接用，无需信任本地 CA）
- **多 DoH 端点**：`-doh` 可逗号分隔多个，查询失败自动切换（附失败计数）
- **ECH 兜底** `-ech-fallback`：带 ECH 全 IP 失败时降级明文 SNI TLS
- **DoH 负缓存**：空结果缓存 60s，避免对不存在域名反复往返
- **并发限流** `-max-concurrent`：信号量控制并发上游请求
- **管理端点**：`GET /healthz`（含 DoH 端点/失败计数/指纹模式）、`GET /ca.pem`（CA 下载）
- **工程链**：Makefile、systemd user 单元、Dockerfile（含 HEALTHCHECK）、CI workflow、README 部署段
- **测试**：12 个用例（DNS 解析/指针循环/SVCB ECH/多端点轮换/失败计数/ALPN 强制/信号量/CA 路径）

### 变更（Changed）
- 三种代理模式并存：CONNECT 隧道（浏览器）、绝对 URI（Node/Bun fetch）、SOCKS5（curl `--socks5-hostname`）
- CA 持久化于 `run/ca.pem` + `run/ca-key.pem`，重启不换 CA（客户端无需重新信任）

### 安全（Security）
- **CA 私钥曾误提交进 Git 历史**：已停止跟踪 `run/` + `git filter-repo` 清历史 + 强推 + **轮换 CA**（旧私钥作废）

## [0.1.0] — 2026-12-13

### 新增（Added）
- DoH 解析真实 IP + ECH 加密 SNI + uTLS 浏览器指纹（chrome/firefox）+ h2 上游连接池
- 三种代理模式：CONNECT 隧道（浏览器）、绝对 URI（Node/Bun fetch）、SOCKS5

[Unreleased]: https://github.com/chentianxiong123/echproxy/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/chentianxiong123/echproxy/releases/tag/v0.1.0
