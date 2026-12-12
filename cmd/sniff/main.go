// Command sniff 站点访问方式嗅探器：判断一个（或一组）站点适合用什么方式访问。
//
// 输出每个站的推荐访问方式：
//
//	ech+moli —— 支持 ECH（HTTPS 记录含 ech 参数）：可经 echproxy 出口 + moli 浏览器访问
//	mihomo   —— 不支持 ECH，但走代理节点可达（需实测连通性）
//	direct   —— 直连可达
//	blocked  —— 各路都不通
//
// 同时识别站点用的挑战类型（决定是否需要浏览器）：
//
//	metarefresh —— Anubis metarefresh 弱挑战（等 N 秒点链接，纯 HTTP 可过）
//	pow         —— PoW 挑战（需浏览器算哈希）
//	none        —— 无挑战
//
// 用法：
//
//	sniff -list instances.txt                    # 每行一个 URL
//	sniff -url https://priv.au                    # 单站
//	sniff -list instances.txt -proxy http://127.0.0.1:10090 -ca /path/ca.pem   # 走 echproxy 测
//	sniff -list instances.txt -proxy http://192.168.31.213:10020              # 走 mihomo 测
//	sniff -list instances.txt -json out.json      # 输出 JSON（供 mysearch 导入）
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	listFile  = flag.String("list", "", "实例列表文件（每行一个 URL）")
	singleURL = flag.String("url", "", "单个站点 URL")
	dohURL    = flag.String("doh", "https://edge.1molchuan.top/linuxdo", "DoH 端点")
	proxyURL  = flag.String("proxy", "", "测试用的代理（echproxy 或 mihomo 节点）")
	caCert    = flag.String("ca", "", "本地 CA（测 echproxy 时用）")
	jsonOut   = flag.String("json", "", "输出 JSON 文件")
	annoOut   = flag.String("annotations", "", "输出 mysearch 标注文件（JSON map：url -> {mode, note}）")
	workers   = flag.Int("workers", 6, "并发探测数（别太高，别把人家打爆）")
	timeoutMs = flag.Int("timeout", 25000, "单站超时毫秒")
)

// Result 一个站点的嗅探结果
type Result struct {
	URL         string `json:"url"`
	HasECH      bool   `json:"has_ech"`
	Recommended string `json:"recommended"` // ech+moli | mihomo | direct | blocked
	Direct      string `json:"direct"`      // 直连探测描述
	Proxied     string `json:"proxied"`     // 代理探测描述
	Challenge   string `json:"challenge"`   // none | metarefresh | pow | captcha
	Status      int    `json:"status"`
	ElapsedMs   int64  `json:"elapsed_ms"`
}

func main() {
	flag.Parse()
	targets := []string{}
	if *singleURL != "" {
		targets = append(targets, *singleURL)
	}
	if *listFile != "" {
		b, err := os.ReadFile(*listFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read list: %v\n", err)
			os.Exit(1)
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			targets = append(targets, l)
		}
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "need -list or -url")
		os.Exit(1)
	}

	results := sniffAll(targets)
	for _, r := range results {
		fmt.Printf("%-9s ECH=%-5v challenge=%-12s %s\n    direct: %s\n    proxied: %s\n",
			r.Recommended, r.HasECH, r.Challenge, r.URL, r.Direct, r.Proxied)
	}
	if *jsonOut != "" {
		out, _ := json.MarshalIndent(results, "", "  ")
		os.WriteFile(*jsonOut, out, 0644)
		fmt.Printf("\nJSON written to %s\n", *jsonOut)
	}
	if *annoOut != "" {
		// mysearch 可直接消费的标注格式：{"https://host": {"mode":"...","note":"..."}}
		anno := map[string]map[string]string{}
		for _, r := range results {
			// blocked 也要写进去：省略会让 mysearch 沿用旧的乐观标注
			// （例如"metarefresh 可过"，实际站点已换成 PoW 版）。
			note := r.Challenge
			if r.Direct != "" && r.Proxied != "" {
				note = fmt.Sprintf("%s；直连: %s；代理: %s", r.Challenge, r.Direct, r.Proxied)
			}
			anno[strings.TrimRight(r.URL, "/")] = map[string]string{
				"mode": r.Recommended,
				"note": note,
			}
		}
		out, _ := json.MarshalIndent(anno, "", "  ")
		if err := os.WriteFile(*annoOut, out, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write annotations: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("annotations written to %s (%d entries)\n", *annoOut, len(anno))
	}
}

// sniffAll 并发探测（限流，别打爆人家）
func sniffAll(targets []string) []Result {
	ch := make(chan string)
	var wg sync.WaitGroup
	out := make([]Result, len(targets))
	sem := make(chan struct{}, *workers)
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = sniffOne(t)
		}(i, t)
	}
	go func() {
		for _, t := range targets {
			ch <- t
		}
		close(ch)
	}()
	wg.Wait()
	return out
}

func sniffOne(raw string) Result {
	r := Result{URL: raw, Recommended: "blocked", Challenge: "none"}
	host := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	// 1) ECH 支持：查 DoH HTTPS 记录（type=65）有没有 ech 参数（key=5）
	r.HasECH = hasECH(host)
	// 探测 URL 用搜索路径而不是首页：很多站的挑战只在具体请求上触发
	// （实测 Anubis：首页 200 正常，/search?q=... 返回 202 挑战页），
	// 探测首页会漏判挑战类型。
	probeURL := searchProbeURL(raw)

	// 2) 直连探测
	st, body, el, err := probe(probeURL, "")
	r.Direct = describe(st, body, err)
	r.Status, r.ElapsedMs = st, el
	if err == nil {
		r.Challenge = detectChallenge(body)
	}
	directOK := err == nil && st == 200
	// 3) 代理探测
	proxyOK := false
	if *proxyURL != "" {
		st2, body2, _, err2 := probe(probeURL, *proxyURL)
		r.Proxied = describe(st2, body2, err2)
		// 200 才算可用；202/429/403 都是"连上了但被拒"，不算可用
		proxyOK = err2 == nil && st2 == 200
		// 挑战页通常返回 202（Anubis），所以检测挑战类型不能只看 200
		if err2 == nil {
			if c := detectChallenge(body2); c != "none" {
				r.Challenge = c
			}
		}
	}
	// 4) 定级：直连能用最省事；否则看代理；再否则看是否有 ECH（需自行配 echproxy 出口）
	switch {
	case directOK:
		r.Recommended = "direct"
	case proxyOK && r.HasECH:
		r.Recommended = "ech+moli"
	case proxyOK:
		r.Recommended = "mihomo"
	case r.HasECH:
		r.Recommended = "ech+moli" // 有 ECH 记录，配上出口即可
	default:
		r.Recommended = "blocked"
	}
	return r
}

// probe 请求一次首页，返回状态码/正文/耗时
func probe(rawURL, proxy string) (int, string, int64, error) {
	client := &http.Client{Timeout: time.Duration(*timeoutMs) * time.Millisecond}
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout: 12 * time.Second,
	}
	if proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil {
			return 0, "", 0, err
		}
		tr.Proxy = http.ProxyURL(pu)
		if *caCert != "" {
			if pem, err := os.ReadFile(*caCert); err == nil {
				pool := x509Pool(pem)
				if pool != nil {
					tr.TLSClientConfig = &tls.Config{RootCAs: pool}
				}
			}
		}
	}
	client.Transport = tr
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return 0, "", 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	start := time.Now()
	resp, err := client.Do(req)
	el := time.Since(start).Milliseconds()
	if err != nil {
		return 0, "", el, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	return resp.StatusCode, string(body), el, nil
}

// searchProbeURL 把站点 URL 转成搜索页 URL（/search?q=probe）。
// SearXNG 系实例统一是 /search?q=；其它站退回原 URL。
func searchProbeURL(raw string) string {
	u := strings.TrimRight(raw, "/")
	if strings.Contains(u, "?") {
		return u
	}
	return u + "/search?q=probe"
}

func describe(status int, body string, err error) string {
	if err != nil {
		return "fail: " + err.Error()
	}
	switch {
	case status == 200:
		return fmt.Sprintf("200 (%d bytes)", len(body))
	case status == 202:
		return "202 (challenge page)"
	case status == 429:
		return "429 (rate-limited / fingerprint rejected)"
	case status == 403:
		return "403 (blocked)"
	case status >= 300:
		return fmt.Sprintf("HTTP %d", status)
	}
	return fmt.Sprintf("HTTP %d", status)
}

// detectChallenge 识别挑战类型
func detectChallenge(body string) string {
	l := strings.ToLower(body)
	switch {
	case strings.Contains(l, "pass-challenge") && strings.Contains(l, "anubis"):
		return "metarefresh"
	// Anubis v1.2x 的 PoW 版：页面带 anubis_challenge / difficulty / algorithm
	// （旧版的 "working on the proof" 文案在新版已不再出现）
	case strings.Contains(l, "anubis_challenge"), strings.Contains(l, "anubis_version"):
		return "pow"
	case strings.Contains(l, "working on the proof"), strings.Contains(l, "hashes checked"):
		return "pow"
	case strings.Contains(l, "captcha"), strings.Contains(l, "just a moment"), strings.Contains(l, "安全验证"):
		return "captcha"
	}
	return "none"
}

// hasECH 查 DoH HTTPS 记录是否有 ech 参数（key=5）
func hasECH(host string) bool {
	resp, err := dohQuery(host, 65)
	if err != nil {
		return false
	}
	return parseHasECH(resp)
}

func dohQuery(host string, qtype uint16) ([]byte, error) {
	var qname []byte
	for _, part := range strings.Split(host, ".") {
		qname = append(qname, byte(len(part)))
		qname = append(qname, []byte(part)...)
	}
	qname = append(qname, 0)
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	msg = append(msg, qname...)
	msg = append(msg, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	b64 := base64.RawURLEncoding.EncodeToString(msg)
	req, err := http.NewRequest("GET", *dohURL+"?dns="+b64, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	c := &http.Client{Timeout: 12 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

func parseHasECH(resp []byte) bool {
	if len(resp) < 14 {
		return false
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
		return false
	}
	off += 4
	for i := 0; i < ancount; i++ {
		if off >= len(resp) {
			break
		}
		_, off = readName(resp, off)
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
		off += rdlen
		if rtype == 65 && rdlen > 6 { // HTTPS / SVCB
			p := 2
			_, p = readName(rdata, p)
			for p+4 <= len(rdata) {
				key := binary.BigEndian.Uint16(rdata[p : p+2])
				vlen := int(binary.BigEndian.Uint16(rdata[p+2 : p+4]))
				if p+4+vlen > len(rdata) {
					break
				}
				if key == 5 {
					return true
				}
				p += 4 + vlen
			}
		}
	}
	return false
}

func readName(b []byte, off int) ([]byte, int) {
	var parts []byte
	jumped := false
	orig := off
	for {
		if off >= len(b) {
			return parts, off
		}
		l := int(b[off])
		if l&0xc0 == 0xc0 {
			if off+1 >= len(b) {
				return parts, off
			}
			ptr := (l&0x3f)<<8 | int(b[off+1])
			if !jumped {
				orig = off + 2
			}
			off = ptr
			jumped = true
			continue
		}
		if l == 0 {
			off++
			break
		}
		off++
		if off+l > len(b) {
			return parts, off
		}
		parts = append(parts, b[off:off+l]...)
		off += l
	}
	if jumped {
		return parts, orig
	}
	return parts, off
}

// x509Pool 从 PEM 构建证书池
func x509Pool(pemBytes []byte) *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil
	}
	return pool
}
