// Command echproxy 启动 ECH 出口节点：TLS 终结 + DoH 解析 + ECH 重发。
//
// 用法:
//
//	echproxy -listen 127.0.0.1:10090 -doh https://edge.1molchuan.top/linuxdo -ca ~/.local/share/echproxy/ca.pem -fingerprint chrome
//
// 两种代理模式：
//  1. CONNECT 隧道（浏览器）：moli fetch --http-proxy http://127.0.0.1:10090 --ca-cert ~/.local/share/echproxy/ca.pem <url>
//  2. 绝对 URI 正向代理（Node/Bun fetch 等）：GET https://host/path → 节点内部抓取并返回
//
// 管理端点：GET /healthz、GET /ca.pem（CA 证书下载）。CA 持久化在 -ca 与 -cakey
// （默认同目录 ca-key.pem），重启不换 CA。
// 原理见仓库 docs/ECH-出口节点-moli方案.md
package main

import (
	"flag"
	"log"
	"strings"

	"github.com/chentianxiong123/echproxy"
)

// version 构建版本（make/release 用 -ldflags "-X main.version=..." 注入）
var version = "dev"

type dohList []string

func (d *dohList) String() string { return strings.Join(*d, ",") }

func (d *dohList) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			*d = append(*d, s)
		}
	}
	return nil
}

func main() {
	cfg := echproxy.DefaultConfig()
	var doh dohList
	flag.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "监听地址")
	flag.Var(&doh, "doh", "DoH 端点（RFC 8484），可逗号分隔多个，逗号轮询/故障切换")
	flag.StringVar(&cfg.CAPath, "ca", cfg.CAPath, "本地 CA 证书路径（供浏览器 --ca-cert 信任；持久化复用）")
	flag.StringVar(&cfg.CAKeyPath, "cakey", cfg.CAKeyPath, "本地 CA 私钥路径（默认同目录 ca-key.pem）")
	flag.StringVar(&cfg.Fingerprint, "fingerprint", cfg.Fingerprint, "上游 TLS 指纹: stdlib | chrome | firefox")
	flag.StringVar(&cfg.SocksListen, "socks", cfg.SocksListen, "SOCKS5 单独监听地址（空则 SOCKS 与 HTTP 同端口复用）")
	flag.BoolVar(&cfg.ECHFallback, "ech-fallback", cfg.ECHFallback, "ECH 握手失败时降级明文 SNI TLS")
	flag.BoolVar(&cfg.DNSFallback, "dns-fallback", cfg.DNSFallback, "DoH 的 IP 全握手失败时用系统 DNS 再试一轮（应对 DoH 返回污染 IP）")
	flag.IntVar(&cfg.MaxConcurrent, "max-concurrent", cfg.MaxConcurrent, "并发上游上限（0=不限）")
	flag.Parse()

	if len(doh) > 0 {
		cfg.DoHURLs = doh
	}

	echproxy.BuildVersion = version
	log.Fatal(echproxy.Run(cfg))
}
