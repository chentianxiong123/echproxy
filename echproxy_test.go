package echproxy

import (
	"encoding/binary"
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestPathOnlyAndRawQuery(t *testing.T) {
	cases := []struct{ in, path, query string }{
		{"/search?q=go", "/search", "q=go"},
		{"/search", "/search", ""},
		{"/a/b?x=1&y=2", "/a/b", "x=1&y=2"},
		{"/", "/", ""},
	}
	for _, c := range cases {
		if got := pathOnly(c.in); got != c.path {
			t.Errorf("pathOnly(%q) = %q, want %q", c.in, got, c.path)
		}
		if got := rawQuery(c.in); got != c.query {
			t.Errorf("rawQuery(%q) = %q, want %q", c.in, got, c.query)
		}
	}
}

func TestUTLSID(t *testing.T) {
	if _, ok := utlsID("chrome"); !ok {
		t.Error("chrome should be supported")
	}
	if _, ok := utlsID("firefox"); !ok {
		t.Error("firefox should be supported")
	}
	if _, ok := utlsID("stdlib"); ok {
		t.Error("stdlib should not map to a uTLS spec")
	}
	if _, ok := utlsID(""); ok {
		t.Error("empty fingerprint should not map")
	}
}

func TestNewDohResolverCleans(t *testing.T) {
	r := newDohResolver([]string{" https://a/doh ", "", "https://b/doh"})
	if len(r.endpoints()) != 2 {
		t.Fatalf("want 2 endpoints, got %d: %v", len(r.endpoints()), r.endpoints())
	}
	if r.endpoints()[0] != "https://a/doh" {
		t.Errorf("endpoint not trimmed: %q", r.endpoints()[0])
	}
}

func TestNewDohResolverDefaults(t *testing.T) {
	r := newDohResolver(nil)
	if len(r.endpoints()) != 1 {
		t.Fatalf("empty list should fall back to default, got %d", len(r.endpoints()))
	}
}

func TestResolverRotation(t *testing.T) {
	r := newDohResolver([]string{"https://a", "https://b"})
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		seen[r.next()] = true
	}
	if len(seen) != 2 {
		t.Errorf("rotation should cover all endpoints, got %v", seen)
	}
}

func TestResolverFailureCounters(t *testing.T) {
	r := newDohResolver([]string{"https://a"})
	r.markFail("https://a")
	r.markFail("https://a")
	if got := r.failures()["https://a"]; got != 2 {
		t.Errorf("fail count = %d, want 2", got)
	}
	if got := r.healthyCount(); got != 0 {
		t.Errorf("healthy count should be 0 after failures, got %d", got)
	}
	r.markOK("https://a")
	if got := r.healthyCount(); got != 1 {
		t.Errorf("healthy count should recover after markOK, got %d", got)
	}
}

func TestReadDNSName(t *testing.T) {
	buf := []byte{1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
	name, off, err := readDNSName(buf, 0)
	if err != nil {
		t.Fatalf("readDNSName: %v", err)
	}
	if name != "a.example" {
		t.Errorf("name = %q", name)
	}
	if off != len(buf) {
		t.Errorf("offset = %d, want %d", off, len(buf))
	}
}

func TestReadDNSNamePointerLoop(t *testing.T) {
	buf := []byte{0xc0, 0x00}
	if _, _, err := readDNSName(buf, 0); err == nil {
		t.Error("self-referencing pointer should error")
	}
}

func TestParseDNSFindsAAndECH(t *testing.T) {
	resp := buildDNSPayload()
	ips, ech := parseDNS(resp)
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Errorf("A record: %v", ips)
	}
	if len(ech) == 0 {
		t.Error("ECH config not found")
	}
}

func TestParseDNSRejectsGarbage(t *testing.T) {
	ips, ech := parseDNS([]byte{0x00})
	if len(ips) != 0 || len(ech) != 0 {
		t.Errorf("garbage should yield empty: ips=%v ech=%d", ips, len(ech))
	}
}

func TestMkSem(t *testing.T) {
	if mkSem(0) != nil {
		t.Error("max<=0 should return nil (unlimited)")
	}
	s := mkSem(1)
	if s == nil {
		t.Fatal("max=1 should create semaphore")
	}
	s <- struct{}{}
	select {
	case s <- struct{}{}:
		t.Error("semaphore should block at capacity")
	default:
	}
}

func TestDefaultCAPathPersistent(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "/custom/data")
	if got := DefaultConfig().CAPath; got != "/custom/data/echproxy/ca.pem" {
		t.Errorf("XDG CAPath = %q", got)
	}
	t.Setenv("XDG_DATA_HOME", "")
	if got := DefaultConfig().CAPath; strings.HasPrefix(got, "/tmp/") || !strings.HasSuffix(got, "/echproxy/ca.pem") {
		t.Errorf("default CAPath should be persistent, got %q", got)
	}
}

func TestCAKeyPath(t *testing.T) {
	if got := caKeyPath(Config{CAPath: "/x/y/ca.pem"}); got != "/x/y/ca-key.pem" {
		t.Errorf("derived key path: %q", got)
	}
	if got := caKeyPath(Config{CAPath: "/x/y/ca.pem", CAKeyPath: "/z/k.pem"}); got != "/z/k.pem" {
		t.Errorf("explicit key path should win: %q", got)
	}
}

func TestEnsureECHExtension(t *testing.T) {
	hasECH := func(exts []utls.TLSExtension) int {
		n := 0
		for _, e := range exts {
			if _, ok := e.(utls.EncryptedClientHelloExtension); ok {
				n++
			}
		}
		return n
	}
	ff, err := utls.UTLSIdToSpec(utls.HelloFirefox_99)
	if err != nil {
		t.Fatal(err)
	}
	got := ensureECHExtension(ff.Extensions, true)
	if hasECH(got) != 1 {
		t.Errorf("firefox ECH ext count = %d, want 1", hasECH(got))
	}
	chrome, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	got = ensureECHExtension(chrome.Extensions, true)
	if hasECH(got) != 1 {
		t.Errorf("chrome ECH ext count = %d, want 1", hasECH(got))
	}
	got = ensureECHExtension(ff.Extensions, false)
	if hasECH(got) != 0 {
		t.Errorf("disabled ECH should not add extension, got %d", hasECH(got))
	}
}

// buildDNSPayload 构造一条含 A 记录与 HTTPS(SVCB, ech 参数) 的 DNS 响应
func buildDNSPayload() []byte {
	var b []byte
	// header: id, flags, qd=1, an=2
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:], 1)
	binary.BigEndian.PutUint16(hdr[6:], 2)
	b = append(b, hdr...)
	// question: example.com A
	b = append(b, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	b = append(b, 0, 1, 0, 1) // type A, class IN
	// answer 1: A 1.2.3.4
	b = append(b, 0xc0, 0x0c)  // name ptr
	b = append(b, 0, 1, 0, 1)  // type A
	b = append(b, 0, 0, 0, 60) // ttl
	b = append(b, 0, 4, 1, 2, 3, 4)
	// answer 2: HTTPS(65) with ech param (key=5)
	var svcb []byte
	svcb = append(svcb, 0, 1) // priority
	svcb = append(svcb, 0xc0, 0x0c)
	// svcparams: key=5, len=4, value "ech!"
	svcb = append(svcb, 0, 5)
	svcb = append(svcb, 0, 4)
	svcb = append(svcb, 'e', 'c', 'h', '!')
	b = append(b, 0xc0, 0x0c)
	b = append(b, 0, 65, 0, 1) // type HTTPS
	b = append(b, 0, 0, 0, 60)
	b = append(b, byte(len(svcb)>>8), byte(len(svcb)))
	b = append(b, svcb...)
	return b
}

func TestDefaultConfigFallbacks(t *testing.T) {
	c := DefaultConfig()
	// ECH 兜底与系统 DNS 兜底都应默认开启：
	//  - ECH: uTLS v1.8.2 + Go 1.26 下 Cloudflare ECH provider 证书验证失败
	//  - DNS: 部分 DoH 端点返回被污染的假 IP
	if !c.ECHFallback {
		t.Error("ECHFallback should default to true")
	}
	if !c.DNSFallback {
		t.Error("DNSFallback should default to true")
	}
}

func TestSystemResolveIPs(t *testing.T) {
	ips, err := systemResolveIPs("example.com")
	if err != nil {
		t.Skipf("system DNS unavailable: %v", err)
	}
	if len(ips) == 0 {
		t.Skip("no A record via system DNS")
	}
	for _, ip := range ips {
		if ip == "" || ip == "0.0.0.0" {
			t.Errorf("bad IP: %q", ip)
		}
	}
}
