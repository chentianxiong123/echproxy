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
import "github.com/chentianxiong123/echproxy" // module 名为仓库全路径

cfg := echproxy.DefaultConfig()
cfg.Fingerprint = "chrome"
cfg.DoHURLs = []string{"https://edge.1molchuan.top/linuxdo"}
err := echproxy.Run(cfg) // 阻塞运行
```

## Anubis 挑战分型（为什么 echproxy 之外还需要一层求解）

部分 SearXNG 公共实例挂了 **Anubis**（TecharoHQ 开源反爬）。它不是一种挑战，是一个框架，按 `algorithm` 分型：

| 类型 | 机制 | 谁能过 |
|------|------|--------|
| **metarefresh** | 挑战页 202 + `Refresh: 2; url=...pass-challenge?challenge=...&id=...&redir=...`。等 2 秒后访问该 URL 即发 `techaro.lol-anubis-auth` cookie（7 天，Ed25519 签名，绑定 IP） | 纯 HTTP 三步（GET → 等 → pass-challenge），**不需要浏览器、不需要算力** |
| **fast / slow (PoW)** | 浏览器 Web Worker 并行暴破 `SHA256(randomData+nonce)`，前导零达标（难度 4≈6.5万次，6≈1670万次） | 必须能跑 JS + Web Crypto 的真浏览器（moli） |

**关键分工**：挑战只是第一道门。SearXNG 内容层还查 TLS 指纹 —— curl/python 带上 cookie 仍会被 429（实测所有公共实例对裸 curl 均 429）。完整链路缺一不可：

```
第 1 步（过挑战）: 纯 HTTP 拿 cookie（metarefresh 三步 / PoW 由 moli 算）
第 2 步（过内容门）: moli 带 --cookie <auth> 用真浏览器指纹访问 → 拿到真实结果
```

- echproxy 负责网络层（DoH+ECH+指纹），不解应用层挑战；
- **metarefresh 的求解适合放在调用方**（search 层）：遇 202 先纯 HTTP 过挑战，再把 cookie 交给 moli。moli 自己等结果页永远等不到（页面停在挑战页）。
- PoW 型（priv.au Portico）则相反：moli 里直接算完，不需要分离。

实测（searx.oloke.xyz，metarefresh）：纯 HTTP 拿 cookie → `moli --cookie <auth>` 搜 → 10 条结果 ✅；
curl 带同一 cookie → 429 ❌ —— 证明第二道门是**指纹**，不是 cookie 本身。

## 部署

```bash
# 构建（产出 run/echproxy 与 run/sniff）
make build

# systemd（user 级）
cp deploy/systemd/echproxy.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now echproxy

# Docker
docker build -t echproxy:latest .
docker run -d -p 127.0.0.1:10090:10090 -v $(pwd)/run:/app/run echproxy:latest
```

客户端（moli 等）使用：

```bash
moli fetch --http-proxy http://127.0.0.1:10090 --ca-cert run/ca.pem <url>
```

CA 持久化在 `run/ca.pem`（重启不换 CA）；也可 `curl http://127.0.0.1:10090/ca.pem -o run/ca.pem` 下载分发。

### 已知兼容问题：uTLS v1.8.2 + Go 1.26 的 ECH provider 验证

**现象**：对部分 ECH provider（实测 Cloudflare 的 `cloudflare-ech.com`）握手失败：

```
tls: invalid signature by the server certificate: ECDSA verification failure
```

**原因**：uTLS 在 **ECH 被拒绝/重试路径**会强制验证 ECH provider 证书，且该路径**忽略 `InsecureSkipVerify`**（见 uTLS `common.go` 的 `EncryptedClientHelloRejectionVerify` 注释）。Go 1.26 的 x509 验证对这类 ECDSA 证书失败。

**处理**：节点默认开启两个兜底（`-ech-fallback`、`-dns-fallback`，均可用同名开关关闭）：

| 开关 | 作用 | 触发场景 |
|------|------|---------|
| `-ech-fallback` | ECH 全失败 → 清掉 ECH 再用明文 SNI TLS 重试 | ECH provider 验证失败 |
| `-dns-fallback` | DoH 的 IP 全失败 → 用系统 DNS 解析的 IP 再试一轮 | DoH 端点返回被污染的假 IP |

> ECH 仍是首选（对 SNI 阻断的站必需），兜底只在 ECH 确实失败时触发，不影响正常路径。

### 部署链路验收

```bash
make verify-deploy          # 用本地仓库副本
make verify-deploy-clone    # 从 GitHub 重新克隆（最接近新机器）
```

全程真跑：复制/克隆 → 构建（版本注入）→ systemd 单元路径注入 → `systemctl --user start` →
`/healthz` → **杀进程验证自动重启**。脚本自带清理（停服务、删单元、删临时目录），
检测到已有同名单元会拒绝执行（避免误伤正在用的服务）。

### 协议级 e2e 测试

```bash
make e2e        # 需先启动节点；测 /healthz、/ca.pem、绝对 URI 代理、CONNECT 隧道 + TLS、SOCKS5 握手
```

脚本在 `e2e/proxy-smoke.mjs`，CI 里会先起一个临时节点再跑。

### 嗅探器：判断站点适合哪种访问方式

```bash
./run/sniff -list instances.txt -proxy http://127.0.0.1:10090 -ca run/ca.pem \
             -json out.json -annotations annotations.json
```

输出每站的 ECH 支持、直连/代理可达性、挑战类型与推荐方式（`ech+moli` / `mihomo` / `direct` / `blocked`）。

**`-annotations` 输出可直接给 mysearch 用**（闭环，无需改代码/重新编译）：

```json
{
  "https://priv.au": { "mode": "ech+moli", "note": "none；直连: fail...；代理: 200 (8187 bytes)" },
  "https://xka.cz":  { "mode": "direct",   "note": "none；直连: 200 (8026 bytes)；代理: 200 (8026 bytes)" }
}
```

mysearch 侧指定路径（环境变量 `MYSEARCH_ANNOTATIONS` 或实例 `extra.annotations_file`），
外部标注**优先于** mysearch 内置的 knownModes，5 分钟内生效。

## 已知局限

- **站点必须支持 ECH**（DoH HTTPS 记录含 `ech=` 参数）。无 ECH 的站只能连上但拿不到加密 SNI；纯 TLS 指纹风控的站可能仍拦。
- **h2 帧指纹**是 `x/net/http2` 的（SETTINGS 非 Chrome 原生）；TLS 层（ClientHello/JA3）是 uTLS Chrome parrot，与真 Chrome 一致。
- **MITM 代价**：节点的 CA 私钥可解密经 CONNECT 的流量。仅在本机/可信网络部署。
- **DoH 端点可信度**：部分公共 DoH 会返回审查后答案（假 IP / 无 ECH）。多端点时只作"端点不可达"兜底，答案以能握手成功的 IP 为准（已实现逐 IP 试拨）。

## 依赖

- Go 1.26+（标准库 `crypto/tls` 内置 ECH）
- `github.com/refraction-networking/utls` v1.8.2（浏览器 ClientHello 指纹 + ECH）
- `golang.org/x/net`（http2）

## License

当前**未指定开源许可证**（私有自用项目）。如需分发或二次使用，请先与作者确认授权。
