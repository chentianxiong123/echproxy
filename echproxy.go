// echproxy — ECH 出口节点（TLS 终结 + 本地 CA + ECH 重发）
//
// 两种代理模式：
//  1. CONNECT 隧道：浏览器（moli）→ CONNECT host:443 → 本节点终结 TLS（本地 CA 签发
//     目标域名证书）→ 解出 HTTP 请求 → DoH 取真实 IP + ECH 握手 → 转发。浏览器侧用
//     --ca-cert 信任本地 CA（moli: --ca-cert <ca.pem>）。
//  2. 绝对 URI 正向代理：普通 HTTP 客户端 → GET https://host/path → 本节点用目标 URL
//     直接抓取（DoH+ECH）→ 返回响应。供 Node/Bun fetch（undici Agent.proxy）等
//     不做 CONNECT 隧道、而是发绝对 URI 的客户端使用，无需信任本地 CA。
//
// 管理端点（非 CONNECT 请求）：
//
//	GET /healthz  → {"ok":true,"fingerprint":"...","uptime_sec":...}
//	GET /ca.pem   → 本地 CA 证书（下载后供浏览器 --ca-cert 使用）
//
// CA 持久化：若 cfg.CAPath 与 cfg.CAKeyPath 同目录已有一对 CA，则复用（重启不换 CA，
// 客户端无需重新信任）。
package echproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// BuildVersion 构建版本，由 cmd 注入（-ldflags "-X main.version=..." → 这里）。
var BuildVersion = "dev"

// Config 出口节点配置
type Config struct {
	ListenAddr string // 监听地址，如 127.0.0.1:10090
	// DoHURL 单个端点（兼容旧用法）；DoHURLs 为端点列表，优先于 DoHURL。
	// 多端点时按轮询+故障切换：一次查询失败（网络错误/超时）自动换下一个。
	// 注意：部分公共 DoH（如国内运营商）会返回审查后的答案（假 IP / 无 ECH），
	// 只能当"端点挂了"的兜底，不能当等价答案源。生产默认只用可信端点
	// （返回真实 IP + ECHConfig 的 HTTPS 记录）。
	DoHURL    string   // DoH 端点（RFC 8484）
	DoHURLs   []string // DoH 端点列表
	CAPath    string   // 本地 CA 证书路径（供浏览器 --ca-cert 信任）
	CAKeyPath string   // 本地 CA 私钥路径（与 CAPath 同目录持久化；留空则自动推导）
	// Fingerprint 决定上游 TLS 指纹：
	//   "stdlib" —— Go 标准库 crypto/tls（默认，零依赖）
	//   "chrome" —— uTLS + Chrome ClientHello parrot（JA3/JA4 伪装成浏览器）
	//   "firefox" —— uTLS + Firefox ClientHello parrot
	Fingerprint string
	// SocksListen SOCKS5 监听地址（空则不监听）。与 ListenAddr 可同机不同端口，
	// 供只支持 SOCKS5 的客户端（curl --socks5、mihomo 出站等）使用。
	SocksListen string
	// ECHFallback ECH 握手失败时是否降级到明文 SNI 的普通 TLS。
	// 默认 false（失败即报错）；开启后至少保证"能连上"的站不丢（SNI 被切的站仍连不上）。
	ECHFallback bool
	// MaxConcurrent 并发上游请求上限（信号量），0=不限。自用低频场景建议 8~32 防打满 CPU。
	MaxConcurrent int
	// DNSFallback DoH 返回的 IP 全部握手失败时，用系统 DNS 再解析一轮重试。
	//
	// 为什么需要：部分 DoH 端点会返回被审查/污染的假 IP（实测某端点给 example.com
	// 返回 162.159.160.x 等非真实边缘节点，握手时证书签名校验失败）。
	// 节点拒绝伪造证书是正确的安全行为，但会导致整站不可用；
	// 系统 DNS 在部分网络环境下反而是正确的，用作最后兜底可显著提升可用性。
	// 默认开启；用 -dns-fallback=false 关闭。
	DNSFallback bool
}

// DefaultConfig 返回默认配置
func DefaultConfig() Config {
	return Config{
		ListenAddr:  "127.0.0.1:10090",
		DoHURL:      "https://edge.1molchuan.top/linuxdo",
		CAPath:      "/tmp/echproxy/ca.pem",
		CAKeyPath:   "",
		Fingerprint: "stdlib",
		SocksListen: "",
		// ECH 兜底默认开启：uTLS v1.8.2 + Go 1.26 下，部分 ECH provider
		// （实测 Cloudflare 的 cloudflare-ech.com）证书验证会失败
		// （ECDSA verification failure），且 uTLS 在该路径忽略 InsecureSkipVerify。
		// 不兜底会让这些站整体不可用；兜底后降级明文 SNI 仍可达。
		ECHFallback:   true,
		MaxConcurrent: 0,
		DNSFallback:   true,
	}
}

// caKeyPath 推导 CA 私钥路径：与证书同目录的 ca-key.pem
func caKeyPath(cfg Config) string {
	if cfg.CAKeyPath != "" {
		return cfg.CAKeyPath
	}
	dir := filepath.Dir(cfg.CAPath)
	return filepath.Join(dir, "ca-key.pem")
}

// ---------------- 本地 CA ----------------

// mkSem 创建并发信号量（max<=0 时返回 nil 表示不限）
func mkSem(max int) chan struct{} {
	if max <= 0 {
		return nil
	}
	return make(chan struct{}, max)
}

type localCA struct {
	cert        *x509.Certificate
	key         *ecdsa.PrivateKey
	der         []byte
	mu          sync.Mutex
	resolver    *dohResolver
	pool        *h2Pool
	fingerprint string
	echFallback bool
	dnsFallback bool
	sem         chan struct{} // 并发上游上限（nil=不限）
	startedAt   time.Time
}

// loadOrCreateCA 优先复用磁盘上的 CA（证书+私钥同时存在），否则生成新 CA 并写盘。
func loadOrCreateCA(certPath, keyPath string, r *dohResolver, fingerprint string, echFallback, dnsFallback bool, maxConcurrent int) (*localCA, error) {
	if c, err := loadCA(certPath, keyPath, r, fingerprint, echFallback, dnsFallback, maxConcurrent); err == nil {
		log.Printf("local CA loaded from %s (key %s)", certPath, keyPath)
		return c, nil
	}
	return createCA(certPath, keyPath, r, fingerprint, echFallback, dnsFallback, maxConcurrent)
}

func loadCA(certPath, keyPath string, r *dohResolver, fingerprint string, echFallback, dnsFallback bool, maxConcurrent int) (*localCA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("invalid CA cert PEM")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("invalid CA key PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return &localCA{cert: cert, key: key, der: certBlock.Bytes, resolver: r, pool: newH2Pool(), fingerprint: fingerprint, echFallback: echFallback, dnsFallback: dnsFallback, sem: mkSem(maxConcurrent), startedAt: time.Now()}, nil
}

func createCA(path, keyPath string, r *dohResolver, fingerprint string, echFallback, dnsFallback bool, maxConcurrent int) (*localCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "echproxy local CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		IsCA:                  true,
		MaxPathLen:            1, // 只能签叶子，禁止再签下级 CA（防 CA 泄露后无限扩散）
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		MaxPathLenZero:        false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return nil, err
	}
	log.Printf("local CA created: cert=%s key=%s", path, keyPath)
	return &localCA{cert: cert, key: key, der: der, resolver: r, pool: newH2Pool(), fingerprint: fingerprint, echFallback: echFallback, dnsFallback: dnsFallback, sem: mkSem(maxConcurrent), startedAt: time.Now()}, nil
}

func (ca *localCA) leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}, nil
}

// ---------------- DoH 多端点解析器 ----------------

// dohResolver 支持多 DoH 端点轮询 + 故障切换：一次查询失败（网络错误/超时）
// 自动换下一个端点重试。failure 计数供 /healthz 探活。
type dohResolver struct {
	urls    []string
	mu      sync.Mutex
	nextIdx int
	fails   map[string]int
	// negCache 负缓存：name+qtype -> 过期时间。短 TTL（60s），只缓存
	// "无答案"（空结果/错误码）的情况，避免对不存在的域名反复往返 DoH。
	negCache map[string]time.Time
}

func newDohResolver(urls []string) *dohResolver {
	var clean []string
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u != "" {
			clean = append(clean, u)
		}
	}
	if len(clean) == 0 {
		clean = []string{"https://edge.1molchuan.top/linuxdo"}
	}
	return &dohResolver{urls: clean, fails: map[string]int{}, negCache: map[string]time.Time{}}
}

// endpoints 返回端点列表副本
func (r *dohResolver) endpoints() []string {
	out := make([]string, len(r.urls))
	copy(out, r.urls)
	return out
}

// healthyCount 统计有失败记录但仍在列表中的端点数（粗略：无失败记录即健康）
func (r *dohResolver) healthyCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	ok := 0
	for _, u := range r.urls {
		if r.fails[u] == 0 {
			ok++
		}
	}
	return ok
}

// failures 汇总各端点失败计数
func (r *dohResolver) failures() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int, len(r.fails))
	for k, v := range r.fails {
		out[k] = v
	}
	return out
}

// next 返回下一个端点（轮询）
func (r *dohResolver) next() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.urls[r.nextIdx%len(r.urls)]
	r.nextIdx++
	return u
}

func (r *dohResolver) markOK(u string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fails[u] > 0 {
		r.fails[u] = 0
	}
}

func (r *dohResolver) markFail(u string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fails[u]++
}

// dohQuery 用 resolver 查询：单次失败换下一个端点重试（最多试完所有端点一轮）
func dohQuery(r *dohResolver, name string, qtype uint16) ([]byte, error) {
	negKey := fmt.Sprintf("%s/%d", name, qtype)
	r.mu.Lock()
	if exp, ok := r.negCache[negKey]; ok && time.Now().Before(exp) {
		r.mu.Unlock()
		return nil, fmt.Errorf("doh negative cache hit for %s", name)
	}
	r.mu.Unlock()
	var qname []byte
	for _, part := range strings.Split(name, ".") {
		qname = append(qname, byte(len(part)))
		qname = append(qname, []byte(part)...)
	}
	qname = append(qname, 0)
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	msg = append(msg, qname...)
	msg = append(msg, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	b64 := base64.RawURLEncoding.EncodeToString(msg)

	// 依次尝试每个端点（轮询起点），直到成功；全部失败返回最后一个错误
	var lastErr error
	for i := 0; i < len(r.urls); i++ {
		u := r.next()
		req, _ := http.NewRequest("GET", u+"?dns="+b64, nil)
		req.Header.Set("Accept", "application/dns-message")
		c := &http.Client{Timeout: 10 * time.Second}
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			r.markFail(u)
			continue
		}
		body, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			r.markFail(u)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("doh %s status %d", u, resp.StatusCode)
			r.markFail(u)
			continue
		}
		r.markOK(u)
		if len(body) == 0 {
			r.mu.Lock()
			r.negCache[negKey] = time.Now().Add(60 * time.Second)
			r.mu.Unlock()
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no doh endpoint succeeded")
	}
	return nil, lastErr
}

// ---------------- DoH ----------------

func readDNSName(b []byte, off int) (string, int, error) {
	return readDNSNameVisited(b, off, map[int]bool{})
}

// readDNSNameVisited 解析 DNS 名称（支持压缩指针）。
// visited 必须跨递归共享，否则自指/互指指针会无限递归 → 栈溢出崩溃节点。
func readDNSNameVisited(b []byte, off int, visited map[int]bool) (string, int, error) {
	var parts []string
	for {
		if off >= len(b) {
			return "", 0, fmt.Errorf("dns name overrun")
		}
		l := int(b[off])
		if l&0xc0 == 0xc0 {
			if off+1 >= len(b) {
				return "", 0, fmt.Errorf("dns pointer overrun")
			}
			ptr := (int(l&0x3f) << 8) | int(b[off+1])
			if visited[ptr] {
				return "", 0, fmt.Errorf("dns pointer loop")
			}
			visited[ptr] = true
			part, _, err := readDNSNameVisited(b, ptr, visited)
			if err != nil {
				return "", 0, err
			}
			parts = append(parts, part)
			off += 2
			break
		}
		if l == 0 {
			off++
			break
		}
		off++
		if off+l > len(b) {
			return "", 0, fmt.Errorf("dns label overrun")
		}
		parts = append(parts, string(b[off:off+l]))
		off += l
	}
	return strings.Join(parts, "."), off, nil
}

// parseDNS 返回 A 记录 IP 与 HTTPS(SVCB) 记录中的 ECHConfigList(key=5)
func parseDNS(resp []byte) (ips []string, ech []byte) {
	if len(resp) < 14 {
		return nil, nil
	}
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for off < len(resp) && resp[off] != 0 {
		off++
	}
	if off < len(resp) {
		off++
	}
	if off+4 > len(resp) {
		return nil, nil
	}
	off += 4 // qtype + qclass
	for i := 0; i < ancount; i++ {
		if off >= len(resp) {
			break
		}
		_, o2, err := readDNSName(resp, off)
		if err != nil {
			break
		}
		off = o2
		if off+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdlen > len(resp) {
			break
		}
		rdata := resp[off : off+rdlen]
		rdataStart := off
		off += rdlen
		if rtype == 1 && rdlen == 4 {
			ips = append(ips, net.IP(rdata).String())
		}
		if rtype == 65 && rdlen > 6 { // HTTPS / SVCB
			// SVCB rdata 里的 target name 若是压缩指针，其目标偏移是**相对整个 DNS 消息**的；
			// 只在 rdata 切片里解析会越界 → 整条记录被跳过 → ECH 漏检（节点静默降级为明文 SNI）。
			// 因此这里以整个 resp 为缓冲区、以 rdata 起始偏移解析 name，再把位置换算回 rdata 内偏移。
			_, pAbs, err := readDNSName(resp, rdataStart+2)
			if err != nil {
				continue
			}
			p := pAbs - rdataStart
			if p < 2 || p > len(rdata) {
				continue
			}
			for p+4 <= len(rdata) {
				key := binary.BigEndian.Uint16(rdata[p : p+2])
				vlen := int(binary.BigEndian.Uint16(rdata[p+2 : p+4]))
				if p+4+vlen > len(rdata) {
					break
				}
				val := rdata[p+4 : p+4+vlen]
				p += 4 + vlen
				if key == 5 { // ech
					ech = append([]byte(nil), val...)
				}
			}
		}
	}
	return ips, ech
}

// ---------------- h2 连接池 ----------------

// h2Pool 按 (host, port) 缓存 http2.Transport，从而复用同一条 h2 连接
// （moli 加载 SERP 页的十几个子资源只需一次 TLS+ECH 握手）。
// 连接被服务端关闭时，x/net/http2 的 Transport 会自动新建连接。
type h2Pool struct {
	mu         sync.Mutex
	transports map[string]*http2.Transport
	uconns     map[string]*utls.UConn
}

func newH2Pool() *h2Pool {
	return &h2Pool{transports: map[string]*http2.Transport{}, uconns: map[string]*utls.UConn{}}
}

// get 返回该 host:port 的 Transport；不存在时新建并记录 uconn（拨号钩子复用它）。
func (p *h2Pool) get(key string, uconn *utls.UConn) *http2.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t, ok := p.transports[key]; ok {
		return t
	}
	t := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return uconn, nil
		},
	}
	p.transports[key] = t
	p.uconns[key] = uconn
	return t
}

// peek 返回已缓存的 Transport（不新建），无则 nil
func (p *h2Pool) peek(key string) *http2.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.transports[key]
}

// has 是否已有该 key 的 Transport
func (p *h2Pool) has(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.transports[key]
	return ok
}

// owns 池里该 key 的连接是否是传入的 uconn
func (p *h2Pool) owns(key string, u *utls.UConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.uconns[key]
	return ok && c == u
}

// evict 移除某条连接（握手失败或协议错误时调用，下次自动重拨）
func (p *h2Pool) evict(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.transports, key)
	if c, ok := p.uconns[key]; ok {
		c.Close()
		delete(p.uconns, key)
	}
}

// ---------------- ECH 上游连接 ----------------

type dialTarget struct {
	host   string // SNI / 目标域名
	ip     string // DoH 解析出的真实 IP
	port   string // 目标端口（如 443）
	scheme string // "https"（默认，ECH-TLS）|"http"（明文 TCP）
}

// dialPlain 明文 TCP 到目标（http 目标用）：DoH 解析后直连，不走 TLS/ECH
func dialPlain(r *dohResolver, domain, port string) (net.Conn, error) {
	aResp, err := dohQuery(r, domain, 1)
	if err != nil {
		return nil, fmt.Errorf("doh A: %w", err)
	}
	ips, _ := parseDNS(aResp)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no A record for %s", domain)
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	return dialer.Dial("tcp", net.JoinHostPort(ips[0], port))
}

// utlsID 按指纹名选 uTLS 的浏览器 ClientHello ID
func utlsID(fingerprint string) (utls.ClientHelloID, bool) {
	switch strings.ToLower(fingerprint) {
	case "chrome":
		return utls.HelloChrome_133, true
	case "firefox":
		return utls.HelloFirefox_99, true
	default:
		var zero utls.ClientHelloID
		return zero, false
	}
}

// utlsForceALPN 把 spec 里的 ALPN 扩展替换为指定列表
func utlsForceALPN(exts []utls.TLSExtension, alpn []string) []utls.TLSExtension {
	for i, e := range exts {
		if _, ok := e.(*utls.ALPNExtension); ok {
			exts[i] = &utls.ALPNExtension{AlpnProtocols: alpn}
		}
	}
	return exts
}

// dialECH 用 DoH 解析真实 IP + ECH 握手，连到目标站。
// fingerprint 为 "chrome"/"firefox" 时用 uTLS 伪装浏览器 TLS 指纹。
func dialECH(r *dohResolver, t dialTarget, fingerprint string, echFallback, dnsFallback bool) (net.Conn, bool, error) {
	domain := t.host
	port := t.port
	if port == "" {
		port = "443"
	}
	aResp, err := dohQuery(r, domain, 1)
	if err != nil {
		return nil, false, fmt.Errorf("doh A: %w", err)
	}
	ips, _ := parseDNS(aResp)
	if len(ips) == 0 {
		return nil, false, fmt.Errorf("no A record for %s", domain)
	}
	// 同样查 HTTPS 记录取 ECH（若失败则无 ECH，走明文 SNI 的普通 TLS）
	var ech []byte
	if port == "443" {
		if httpsResp, err := dohQuery(r, domain, 65); err == nil {
			_, ech = parseDNS(httpsResp)
		}
	}

	// 依次试每个 A 记录 IP：某端点若返回被污染的假 IP（拨不通），自动换下一个。
	// 这保证多 DoH 端点时优先用能连上的真实 IP。
	var lastErr error
	for _, ip := range ips {
		conn, accepted, derr := dialOneECH(domain, ip, port, ech, fingerprint)
		if derr == nil {
			return conn, accepted, nil
		}
		lastErr = derr
		log.Printf("[dial] %s (%s:%s) failed, try next: %v", domain, ip, port, derr)
	}
	// ECH 兜底：带 ECH 全部失败且开启兜底时，清掉 ECH 再试一轮普通 TLS
	// （明文 SNI；能连上的站不丢，被 SNI 阻断的站仍连不上 —— 仅作容错）。
	if echFallback && len(ech) > 0 {
		log.Printf("[dial] %s ECH failed, fallback to plaintext SNI TLS", domain)
		for _, ip := range ips {
			conn, accepted, derr := dialOneECH(domain, ip, port, nil, fingerprint)
			if derr == nil {
				return conn, accepted, nil
			}
			lastErr = derr
		}
	}
	// 系统 DNS 兜底：DoH 给的 IP 全失败（常见于 DoH 端点返回被污染的假 IP），
	// 用系统解析器再取一轮 IP 重试。系统 DNS 在部分网络下反而是正确的。
	if dnsFallback {
		if sysIPs, serr := systemResolveIPs(domain); serr == nil && len(sysIPs) > 0 {
			log.Printf("[dial] %s: DoH IPs all failed, retry with system DNS: %v", domain, sysIPs)
			for _, ip := range sysIPs {
				conn, accepted, derr := dialOneECH(domain, ip, port, ech, fingerprint)
				if derr == nil {
					return conn, accepted, nil
				}
				lastErr = derr
				log.Printf("[dial] %s (sysdns %s:%s) failed: %v", domain, ip, port, derr)
			}
		}
	}
	return nil, false, fmt.Errorf("all IPs failed for %s: %w", domain, lastErr)
}

// systemResolveIPs 用系统 DNS 解析 A 记录（兜底用；失败返回空）
func systemResolveIPs(domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		ip := a.IP.String()
		if a.IP.To4() == nil || seen[ip] { // 只要 IPv4
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out, nil
}

// dialOneECH 对单个 IP 做一次 TLS/ECH 握手
func dialOneECH(domain, ip, port string, ech []byte, fingerprint string) (net.Conn, bool, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	target := net.JoinHostPort(ip, port)

	if id, ok := utlsID(fingerprint); ok {
		// uTLS：浏览器 JA3/JA4 指纹 + 真 ECH
		cfg := &utls.Config{
			ServerName:                     domain,
			InsecureSkipVerify:             true,
			NextProtos:                     []string{"http/1.1"},
			EncryptedClientHelloConfigList: ech,
		}
		raw, err := dialer.Dial("tcp", target)
		if err != nil {
			return nil, false, fmt.Errorf("dial %s(%s): %w", domain, ip, err)
		}
		// Chrome/Firefox parrot 默认 ALPN 含 h2，服务器会回 HTTP/2 帧；
		// 本节点只解析 HTTP/1.1，故把 ALPN 限制为 http/1.1。
		// 注意：必须用原生 parrot ID（HelloChrome_xxx）而非 HelloCustom，
		// 否则 uTLS 无法正确计算 ECH outer/inner 长度
		// （见 uTLS PR #432: build the inner ClientHello of a custom spec from the spec）。
		// 先取 spec 并改 ALPN，再用 ApplyPreset 装载到 UConn
		spec, serr := utls.UTLSIdToSpec(id)
		if serr != nil {
			raw.Close()
			return nil, false, fmt.Errorf("utls spec %s: %w", domain, serr)
		}
		spec.Extensions = utlsForceALPN(spec.Extensions, []string{"http/1.1"})
		uconn := utls.UClient(raw, cfg, utls.HelloCustom)
		if err := uconn.ApplyPreset(&spec); err != nil {
			raw.Close()
			return nil, false, fmt.Errorf("apply preset %s: %w", domain, err)
		}
		// ApplyPreset 会把 spec 的 ALPN 写回 config（Chrome parrot 默认 h2），
		// 这里强制回 http/1.1（节点只解析 HTTP/1.1）。
		cfg.NextProtos = []string{"http/1.1"}
		uconn.HandshakeState.Hello.AlpnProtocols = []string{"http/1.1"}
		// ApplyPreset 后把 ClientHelloID 改回原生 ID，避免 ECH outer/inner 长度计算失败
		uconn.ClientHelloID = id
		if err := uconn.Handshake(); err != nil {
			raw.Close()
			return nil, false, fmt.Errorf("utls handshake %s(%s): %w", domain, ip, err)
		}
		cs := uconn.ConnectionState()
		log.Printf("[utls] %s handshake ok: ECH=%v alpn=%q version=%x", domain, cs.ECHAccepted, cs.NegotiatedProtocol, cs.Version)
		return uconn, cs.ECHAccepted, nil
	}

	// Go 标准库
	cfg := &tls.Config{
		ServerName:                     domain,
		InsecureSkipVerify:             true,
		NextProtos:                     []string{"http/1.1"},
		EncryptedClientHelloConfigList: ech,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", target, cfg)
	if err != nil {
		return nil, false, fmt.Errorf("tls dial %s(%s): %w", domain, ip, err)
	}
	accepted := conn.ConnectionState().ECHAccepted
	return conn, accepted, nil
}

// forwardUpstream 把客户端请求用 ECH 转发到目标站，返回原始响应字节
func forwardUpstream(r *dohResolver, pool *h2Pool, fingerprint string, echFallback, dnsFallback bool, method string, t dialTarget, path string, hdr http.Header, body []byte) ([]byte, error) {
	host := t.host

	// 池优先（仅 https + uTLS 指纹模式）：命中缓存的 h2 Transport 直接发请求，
	// 避免每次 DoH+ECH 全握手。Transport 内部会在连接失效时自动重拨
	// （DialTLSContext 返回新建连接需重新握手，此处由 dialECH 完成）。
	if t.scheme != "http" && pool != nil {
		if tr := pool.peek(host + ":" + t.port); tr != nil {
			if out, ferr := forwardHTTP2Cached(tr, method, host, path, hdr, body, true, t.port); ferr == nil {
				return out, nil
			} else {
				log.Printf("[pool] %s cached conn failed (%v), redial", host, ferr)
				pool.evict(host + ":" + t.port)
			}
		}
	}

	var conn net.Conn
	var accepted bool
	var err error
	if t.scheme == "http" {
		// http 目标：明文 TCP（无 TLS/ECH），仍经 DoH 用真实 IP
		conn, err = dialPlain(r, host, t.port)
	} else {
		conn, accepted, err = dialECH(r, t, fingerprint, echFallback, dnsFallback)
	}
	if err != nil {
		return nil, err
	}

	// uTLS + Chrome parrot 协商出 h2（真实浏览器行为），需要用 HTTP/2 发送请求。
	if uconn, ok := conn.(*utls.UConn); ok {
		if uconn.ConnectionState().NegotiatedProtocol == "h2" {
			out, ferr := forwardHTTP2(uconn, pool, method, host, path, hdr, body, accepted, t.port)
			// 池收编了本次连接则不关；未收编（池里已有别的）关掉多余连接；非池模式随请求关闭。
			if pool == nil {
				conn.Close()
			} else if !pool.owns(host+":"+t.port, uconn) {
				conn.Close()
			}
			return out, ferr
		}
	}
	defer conn.Close()

	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&req, "Host: %s\r\n", host)
	for k, vv := range hdr {
		switch strings.ToLower(k) {
		case "proxy-connection", "connection", "proxy-authorization", "host":
			continue
		}
		for _, v := range vv {
			fmt.Fprintf(&req, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&req, "Connection: close\r\n\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		return nil, fmt.Errorf("write upstream req: %w", err)
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			return nil, fmt.Errorf("write upstream body: %w", err)
		}
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		return nil, fmt.Errorf("read upstream: %w (got %d bytes so far)", err, len(raw))
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty upstream response for %s", path)
	}
	log.Printf("[upstream] %s %s%s echAccepted=%v resp=%d bytes", method, host, path, accepted, len(raw))
	if len(raw) < 400 {
		log.Printf("[upstream raw] %s", strings.ReplaceAll(string(raw), "\r\n", " | "))
	}
	if method == "POST" {
		// 只打状态行（脱敏：不落 Set-Cookie / captcha_token 等头原文）
		statusLine := string(raw)
		if i := strings.Index(statusLine, "\r\n"); i >= 0 {
			statusLine = statusLine[:i]
		}
		log.Printf("[upstream POST] %s", statusLine)
	}
	return raw, nil
}

// pathOnly 从 path 中取出路径部分（去掉 query）
func pathOnly(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[:i]
	}
	return path
}

// rawQuery 从 path 中取出 query 部分
func rawQuery(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[i+1:]
	}
	return ""
}

// forwardHTTP2Cached 用池中已缓存的 Transport 发 h2 请求（连接复用路径）
func forwardHTTP2Cached(tr *http2.Transport, method, host, path string, hdr http.Header, body []byte, accepted bool, port string) ([]byte, error) {
	hostHdr := host
	if port != "" && port != "443" {
		hostHdr = net.JoinHostPort(host, port)
	}
	req := &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "https", Host: hostHdr, Path: pathOnly(path), RawQuery: rawQuery(path)},
		Host:   hostHdr,
		Header: hdr.Clone(),
		Proto:  "HTTP/2.0",
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("http2 cached round trip: %w", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("http2 read body: %w", err)
	}
	log.Printf("[upstream h2-pool] %s %s%s status=%s resp=%d bytes", method, host, path, resp.Status, len(respBody))
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP/1.1 %s\r\n", resp.Status)
	for k, vv := range resp.Header {
		for _, v := range vv {
			fmt.Fprintf(&out, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&out, "Content-Length: %d\r\n", len(respBody))
	fmt.Fprintf(&out, "Connection: close\r\n\r\n")
	out.Write(respBody)
	return []byte(out.String()), nil
}

// forwardHTTP2 在已握手的 uTLS 连接上用 HTTP/2 发请求，返回 HTTP/1.1 格式的原始响应
func forwardHTTP2(uconn *utls.UConn, pool *h2Pool, method, host, path string, hdr http.Header, body []byte, accepted bool, port string) ([]byte, error) {
	key := host + ":" + port
	var t *http2.Transport
	if pool != nil {
		t = pool.get(key, uconn)
	} else {
		t = &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				return uconn, nil
			},
		}
	}
	hostHdr := host
	if port != "" && port != "443" {
		hostHdr = net.JoinHostPort(host, port)
	}
	req := &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "https", Host: hostHdr, Path: pathOnly(path), RawQuery: rawQuery(path)},
		Host:   hostHdr,
		Header: hdr.Clone(),
		Proto:  "HTTP/2.0",
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	resp, err := t.RoundTrip(req)
	if err != nil {
		if pool != nil {
			pool.evict(key)
		}
		return nil, fmt.Errorf("http2 round trip: %w", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("http2 read body: %w", err)
	}
	log.Printf("[upstream h2] %s %s%s echAccepted=%v status=%s resp=%d bytes",
		method, host, path, accepted, resp.Status, len(respBody))

	// 转成 HTTP/1.1 原始响应，便于下游（moli 侧）按 HTTP/1.1 解析
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP/1.1 %s\r\n", resp.Status)
	for k, vv := range resp.Header {
		for _, v := range vv {
			fmt.Fprintf(&out, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&out, "Content-Length: %d\r\n", len(respBody))
	fmt.Fprintf(&out, "Connection: close\r\n\r\n")
	out.Write(respBody)
	return []byte(out.String()), nil
}

// ---------------- HTTP 处理 ----------------

// servePlain 处理绝对 URI 正向代理（http/https）：由节点完成抓取并返回响应。
func (ca *localCA) servePlain(w http.ResponseWriter, req *http.Request, target *url.URL) {
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		if target.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := target.RequestURI()
	if path == "" || path == "*" {
		path = "/"
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(req.Body, 32<<20))
	}
	raw, err := forwardUpstream(ca.resolver, ca.pool, ca.fingerprint, ca.echFallback, ca.dnsFallback, req.Method, dialTarget{host: host, port: port, scheme: target.Scheme}, path, req.Header, body)
	if err != nil {
		log.Printf("[proxy] fetch failed %s %s: %v", req.Method, target, err)
		http.Error(w, "echproxy fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	log.Printf("[proxy] %s %s -> %d bytes", req.Method, target, len(raw))

	// 解析上游响应后按 HTTP 语义回写（chunked 解码、Content-Length 重置）。
	if br, rerr := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req); rerr == nil {
		defer br.Body.Close()
		bodyBytes, _ := io.ReadAll(br.Body)
		for k, vv := range br.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.Header().Del("Content-Length")
		w.Header().Set("X-EchProxy", "1")
		w.WriteHeader(br.StatusCode)
		w.Write(bodyBytes)
		return
	}
	// 解析失败时原样透传
	w.Header().Set("X-EchProxy", "raw")
	w.WriteHeader(http.StatusOK)
	w.Write(raw)
}

func (ca *localCA) serve(conn net.Conn) {
	defer conn.Close()
	// SOCKS5 探测：首字节 0x05（HTTP 请求首字节是 ASCII 大写字母）
	peek := make([]byte, 1)
	if _, err := io.ReadFull(conn, peek); err != nil {
		return
	}
	if peek[0] == 0x05 {
		// 首字节已读出，塞回去供 SOCKS5 解析（greeting 第一个字节就是 VER=0x05）
		ca.serveSocks5Conn(&prefixConn{r: io.MultiReader(bytes.NewReader(peek), conn), Conn: conn})
		return
	}
	// 非 SOCKS5：把首字节塞回去再走 HTTP 路径
	conn = &prefixConn{r: io.MultiReader(bytes.NewReader(peek), conn), Conn: conn}
	br := bufio.NewReader(conn)

	req, err := http.ReadRequest(br)
	if err != nil {
		log.Printf("[mitm] read request: %v", err)
		return
	}

	// 管理端点
	if req.Method == http.MethodGet && req.URL.Path == "/healthz" {
		info := map[string]any{
			"ok":           true,
			"version":      BuildVersion,
			"fingerprint":  ca.fingerprint,
			"uptime_sec":   int64(time.Since(ca.startedAt).Seconds()),
			"doh":          ca.resolver.endpoints(),
			"doh_ok":       ca.resolver.healthyCount(),
			"doh_failures": ca.resolver.failures(),
		}
		out, _ := json.Marshal(info)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(out), out)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/ca.pem" {
		header := "HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nContent-Length: " +
			fmt.Sprint(len(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}))) +
			"\r\nConnection: close\r\n\r\n"
		conn.Write([]byte(header))
		conn.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}))
		return
	}

	// 绝对 URI 正向代理（http/https）：客户端发完整 URL，节点内部抓取并返回
	if req.URL.IsAbs() && (req.URL.Scheme == "http" || req.URL.Scheme == "https") {
		// 用 httptest 风格的 ResponseWriter 适配 servePlain
		ca.servePlain(&plainResponseWriter{conn: conn}, req, req.URL)
		return
	}

	if req.Method != "CONNECT" {
		log.Printf("[mitm] unsupported method %s", req.Method)
		return
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if host == "" {
		host = req.Host
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if port == "" {
				port = p
			}
		}
	}
	if port == "" {
		port = "443"
	}
	log.Printf("[mitm] CONNECT %s:%s", host, port)

	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	leaf, err := ca.leaf(host)
	if err != nil {
		log.Printf("[mitm] mint cert: %v", err)
		return
	}
	// 只有 443 目标的 TLS 终结需要证书；非 443 仍终结以保持代理语义一致（证书按 host 签发）
	tconn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	if err := tconn.Handshake(); err != nil {
		log.Printf("[mitm] tls handshake with client: %v", err)
		return
	}
	defer tconn.Close()

	tbr := bufio.NewReader(tconn)
	for {
		creq, err := http.ReadRequest(tbr)
		if err != nil {
			return
		}
		path := creq.URL.RequestURI()
		if path == "" {
			path = "/"
		}
		var body []byte
		if creq.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(creq.Body, 32<<20))
		}
		raw, err := forwardUpstream(ca.resolver, ca.pool, ca.fingerprint, ca.echFallback, ca.dnsFallback, creq.Method, dialTarget{host: host, port: port}, path, creq.Header, body)
		if err != nil {
			log.Printf("[mitm] upstream failed: %v", err)
			fmt.Fprintf(tconn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if _, err := tconn.Write(raw); err != nil {
			return
		}
		// 上游已 Connection: close，逐个响应后结束
		return
	}
}

// ---------------- SOCKS5 入口 ----------------

// serveSocks5Conn 处理一条 SOCKS5 连接（无认证）。
// 语义与 HTTP CONNECT 一致：建隧道后终结 TLS，客户端拿到的是它以为的到目标站的 TLS，
// 实际由节点用本地 CA 签发的证书应答，上游走 DoH+ECH。
// 支持 ATYP=域名(3)/IPv4(1)；IPv6(4) 直接拒绝（节点走域名+ECH，IPv6 字面量无意义）。
func (ca *localCA) serveSocks5Conn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	// 读 greeting：VER NMETHODS METHODS...
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	n, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(n))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// 回复：无认证（0x00）
	conn.Write([]byte{0x05, 0x00})

	// 读请求：VER CMD RSV ATYP DST.ADDR DST.PORT
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	cmd := hdr[1]
	atyp := hdr[3]
	if cmd != 0x01 { // 只支持 CONNECT
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch atyp {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // 域名
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04: // IPv6：不支持
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	default:
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := fmt.Sprintf("%d", int(pb[0])<<8|int(pb[1]))

	// 若 host 是 IP 字面量：无法做 DoH 解析/SNI，仍按字面量直连（无 ECH）
	if net.ParseIP(host) != nil {
		log.Printf("[socks5] CONNECT %s:%s (literal IP)", host, port)
		raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 15*time.Second)
		if err != nil {
			conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer raw.Close()
		conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		// greeting 之后的残余字节（br 里可能已有管道数据）需一并透传
		go io.Copy(raw, br)
		io.Copy(conn, raw)
		return
	}

	log.Printf("[socks5] CONNECT %s:%s", host, port)
	// 回成功（BIND.ADDR 用 0.0.0.0:0，客户端不在意）
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// Peek 首字节判断客户端意图：0x16=Tls ClientHello（https）/ ASCII=明文 HTTP。
	// https 走 TLS 终结；http 明文走 DoH 解析后直连透传。
	first := make([]byte, 1)
	if _, err := io.ReadFull(br, first); err != nil {
		return
	}
	withFirst := &prefixConn{r: io.MultiReader(bytes.NewReader(first), br), Conn: conn}

	if first[0] != 0x16 {
		// 明文 HTTP：按 HTTP 请求解析后转发（绝对 URI 或 origin-form 均可）
		log.Printf("[socks5] plaintext HTTP -> %s", host)
		pbr := bufio.NewReader(withFirst)
		creq, err := http.ReadRequest(pbr)
		if err != nil {
			log.Printf("[socks5] read plain request: %v", err)
			return
		}
		path := creq.URL.RequestURI()
		if path == "" {
			path = "/"
		}
		var body []byte
		if creq.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(creq.Body, 32<<20))
		}
		raw, err := forwardUpstream(ca.resolver, ca.pool, ca.fingerprint, ca.echFallback, ca.dnsFallback, creq.Method, dialTarget{host: host, port: port, scheme: "http"}, path, creq.Header, body)
		if err != nil {
			log.Printf("[socks5] plain upstream failed: %v", err)
			fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		conn.Write(raw)
		return
	}

	// 与 HTTP CONNECT 同路径：终结 TLS 后逐个请求转发
	leaf, err := ca.leaf(host)
	if err != nil {
		log.Printf("[socks5] mint cert: %v", err)
		return
	}
	tconn := tls.Server(withFirst, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	if err := tconn.Handshake(); err != nil {
		log.Printf("[socks5] tls handshake: %v", err)
		return
	}
	defer tconn.Close()
	tbr := bufio.NewReader(tconn)
	for {
		creq, err := http.ReadRequest(tbr)
		if err != nil {
			return
		}
		path := creq.URL.RequestURI()
		if path == "" {
			path = "/"
		}
		var body []byte
		if creq.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(creq.Body, 32<<20))
		}
		raw, err := forwardUpstream(ca.resolver, ca.pool, ca.fingerprint, ca.echFallback, ca.dnsFallback, creq.Method, dialTarget{host: host, port: port}, path, creq.Header, body)
		if err != nil {
			log.Printf("[socks5] upstream failed: %v", err)
			fmt.Fprintf(tconn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if _, err := tconn.Write(raw); err != nil {
			return
		}
		return
	}
}

// plainResponseWriter 把 http.ResponseWriter 适配到裸 net.Conn（写状态行+头+体）
type plainResponseWriter struct {
	conn   net.Conn
	header http.Header
	code   int
}

func (p *plainResponseWriter) Header() http.Header {
	if p.header == nil {
		p.header = http.Header{}
	}
	return p.header
}

func (p *plainResponseWriter) WriteHeader(code int) { p.code = code }

func (p *plainResponseWriter) Write(b []byte) (int, error) {
	if p.code == 0 {
		p.code = 200
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP/1.1 %d %s\r\n", p.code, http.StatusText(p.code))
	for k, vv := range p.header {
		for _, v := range vv {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")
	if _, err := p.conn.Write([]byte(sb.String())); err != nil {
		return 0, err
	}
	return p.conn.Write(b)
}

// Run 启动 ECH 出口节点，阻塞运行
func Run(cfg Config) error {
	dohURLs := cfg.DoHURLs
	if len(dohURLs) == 0 && cfg.DoHURL != "" {
		dohURLs = []string{cfg.DoHURL}
	}
	r := newDohResolver(dohURLs)
	ca, err := loadOrCreateCA(cfg.CAPath, caKeyPath(cfg), r, cfg.Fingerprint, cfg.ECHFallback, cfg.DNSFallback, cfg.MaxConcurrent)
	if err != nil {
		return fmt.Errorf("ca: %w", err)
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	// SOCKS5 同端口复用同一 Listener（靠 serve 首字节分流），SocksListen 非空才单独开
	log.Printf("echproxy %s listening on %s (DoH: %v, fingerprint: %s, maxConcurrent=%d, echFallback=%v, socks=%q)",
		BuildVersion, cfg.ListenAddr, r.endpoints(), cfg.Fingerprint, cfg.MaxConcurrent, cfg.ECHFallback, cfg.SocksListen)
	if cfg.SocksListen != "" {
		sln, serr := net.Listen("tcp", cfg.SocksListen)
		if serr != nil {
			return fmt.Errorf("socks listen: %w", serr)
		}
		log.Printf("echproxy socks5 listening on %s", cfg.SocksListen)
		go func() {
			for {
				c, err := sln.Accept()
				if err != nil {
					return
				}
				go ca.serveLimited(c)
			}
		}()
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go ca.serveLimited(c)
	}
}

// serveLimited 带并发上限地处理一条连接；超限直接关（自用低频场景防打满）
func (ca *localCA) serveLimited(c net.Conn) {
	if ca.sem != nil {
		select {
		case ca.sem <- struct{}{}:
			defer func() { <-ca.sem }()
		default:
			log.Printf("[mitm] concurrency limit reached, closing")
			c.Close()
			return
		}
	}
	ca.serve(c)
}

// prefixConn 把已读的首字节塞回读流（SOCKS5 探测用）
type prefixConn struct {
	r io.Reader
	net.Conn
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }
