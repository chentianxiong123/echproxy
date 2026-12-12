# echproxy

ECH 出口节点：TLS 终结代理 + DoH 解析 + ECH 重发。

让**不支持 ECH 的浏览器/客户端**（moli、Node/Bun fetch）也能访问被 **DNS 污染 + SNI 阻断**的境外 HTTPS 站点。

## 原理

```
客户端 (moli / Node fetch)
  │  CONNECT 隧道 或 绝对 URI
  ▼
echproxy (Go 代理节点)
  ├─ (CONNECT 模式) 用本地 CA 终结客户端 TLS → 解出 HTTP 请求
  ├─ DoH (RFC 8484) → 真实 IP（绕 DNS 污染）
  ├─ DoH HTTPS 记录 (type 65, key=5) → ECHConfigList
  ├─ ECH 握手 (加密 SNI) + uTLS 浏览器指纹 → 目标站
  └─ HTTP/2 上游 (可复用连接池) → 响应回客户端
```

- **CONNECT 模式**：浏览器用 `--ca-cert` 信任节点 CA（节点按目标域名签发叶子证书）。moli 等真浏览器全程跑 JS/DOM/PoW，节点只换网络路径。
- **绝对 URI 模式**：Node/Bun fetch 等发 `GET https://host/path` 的客户端，节点内部抓取并返回。无需 CA 信任。

为什么需要 ECH：DNS 污染让客户端拿不到真实 IP（DoH 解）；即使拿到真实 IP，明文 SNI 在 TLS 握手时仍会被审查切断（ECH 解）。两者缺一不可。

为什么浏览器自己不能做：moli（Rust 自研内核）与 Bun/Node 均无 ECH 实现，且 ECH 发生在 ClientHello 里，L4 转发器（mihomo 式）插不进来 —— 必须在出口做 TLS 终结代理。

## 用法

```bash
go build -o echproxy ./cmd/echproxy

# 启动（Chrome 指纹为例）
./echproxy -listen 127.0.0.1:10090 -fingerprint chrome -ca /tmp/echproxy/ca.pem

# 浏览器 (moli)
moli fetch --http-proxy http://127.0.0.1:10090 --ca-cert /tmp/echproxy/ca.pem <url>

# 普通客户端（绝对 URI，无需 CA）
curl -x http://127.0.0.1:10090 https://example.com/
```

### 参数

| 参数 | 默认 | 说明 |
|------|------|------|
| `-listen` | `127.0.0.1:10090` | 监听地址 |
| `-doh` | `https://edge.1molchuan.top/linuxdo` | DoH 端点，可逗号分隔多个（故障切换） |
| `-ca` | `/tmp/echproxy/ca.pem` | 本地 CA 证书路径（持久化复用） |
| `-cakey` | 同目录 `ca-key.pem` | CA 私钥路径 |
| `-fingerprint` | `stdlib` | 上游 TLS 指纹：`stdlib` / `chrome` / `firefox` |

### 管理端点

| 端点 | 说明 |
|------|------|
| `GET /healthz` | `{"ok":true,"fingerprint":…,"doh":[…],"doh_ok":N,"doh_failures":{…}}` |
| `GET /ca.pem` | 本地 CA 证书下载（供浏览器 `--ca-cert`） |

## Go 库用法

```go
import "github.com/chentianxiong123/chrootctl-app-ci" // module 名为仓库全路径

cfg := echproxy.DefaultConfig()
cfg.Fingerprint = "chrome"
cfg.DoHURLs = []string{"https://edge.1molchuan.top/linuxdo"}
err := echproxy.Run(cfg) // 阻塞运行
```

## 已知局限

- **站点必须支持 ECH**（DoH HTTPS 记录含 `ech=` 参数）。无 ECH 的站只能连上但拿不到加密 SNI；纯 TLS 指纹风控的站可能仍拦。
- **h2 帧指纹**是 `x/net/http2` 的（SETTINGS 非 Chrome 原生）；TLS 层（ClientHello/JA3）是 uTLS Chrome parrot，与真 Chrome 一致。
- **MITM 代价**：节点的 CA 私钥可解密经 CONNECT 的流量。仅在本机/可信网络部署。
- **DoH 端点可信度**：部分公共 DoH 会返回审查后答案（假 IP / 无 ECH）。多端点时只作"端点不可达"兜底，答案以能握手成功的 IP 为准（已实现逐 IP 试拨）。

## 依赖

- Go 1.26+（标准库 `crypto/tls` 内置 ECH）
- `github.com/refraction-networking/utls` v1.8.2（浏览器 ClientHello 指纹 + ECH）
- `golang.org/x/net`（http2）
