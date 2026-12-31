package tls

import (
	"crypto/sha256"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

// 回归测试：TLS 1.3 Certificate 消息解析后必须保留原始线上字节，
// 否则 ECH 场景下 transcriptMsg 会重新 marshal 导致与服务器不一致。
func TestCertificateMsgTLS13PreservesOriginalForTranscript(t *testing.T) {
	var b cryptobyte.Builder
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0) // certificate_request_context
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes([]byte{0xAA})
			})
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				// 未知扩展：marshal 会丢弃它，用来验证 transcript 确实用了原始字节
				b.AddUint16(0x1234)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {})
			})
		})
	})
	raw, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var m certificateMsgTLS13
	if !m.unmarshal(raw) {
		t.Fatal("unmarshal failed")
	}
	if string(m.originalBytes()) != string(raw) {
		t.Fatal("original bytes not preserved")
	}
	h := sha256.New()
	if err := transcriptMsg(&m, h); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	if string(h.Sum(nil)) != string(want[:]) {
		t.Fatal("transcriptMsg did not hash original wire bytes")
	}
}
