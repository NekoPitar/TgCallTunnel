package mtproxy

import (
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/gotd/td/mtproxy"
)

func TestParseLinkVariants(t *testing.T) {
	// Synthetic Fake-TLS secret: 0xee + 16 random-like bytes + ASCII("proxy.example.com")
	const syntheticSecret = "ee00112233445566778899aabbccddeeff70726f78792e6578616d706c652e636f6d"
	defaultLink := "https://telegram.dog/proxy?server=proxy.example.com&port=443&secret=" + syntheticSecret
	cfg, err := ParseLink(defaultLink)
	if err != nil {
		t.Fatalf("ParseLink defaultLink failed: %v", err)
	}
	if cfg.Server != "proxy.example.com" || cfg.Port != 443 {
		t.Fatalf("unexpected server/port: %+v", cfg)
	}
	if cfg.SecretType != mtproxy.TLS {
		t.Fatalf("expected Fake-TLS secret type, got %v", cfg.SecretType)
	}
	if cfg.CloakHost != "proxy.example.com" {
		t.Fatalf("expected CloakHost proxy.example.com, got %q", cfg.CloakHost)
	}

	// Test base64url Fake-TLS secret via tg://proxy
	rawBytes, _ := hex.DecodeString(syntheticSecret)
	b64Secret := base64.RawURLEncoding.EncodeToString(rawBytes)
	tgLink := "tg://proxy?server=proxy.example.com&port=443&secret=" + b64Secret
	cfg2, err := ParseLink(tgLink)
	if err != nil {
		t.Fatalf("ParseLink base64url tg:// failed: %v", err)
	}
	if cfg2.SecretHex != cfg.SecretHex || cfg2.CloakHost != "proxy.example.com" {
		t.Fatalf("base64url decoded mismatch: %+v vs %+v", cfg2, cfg)
	}

	// Test dd secured secret & simple secret via ParseMany
	batch := `
Check out our whitelist proxies:
1) https://t.me/proxy?server=1.2.3.4&port=8443&secret=dd00112233445566778899aabbccddeeff
2) tg:proxy?server=5.6.7.8&port=443&secret=00112233445566778899aabbccddeeff
`
	list, errs := ParseMany(batch)
	if len(errs) != 0 {
		t.Fatalf("unexpected ParseMany errors: %v", errs)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 proxies, got %d", len(list))
	}
	if list[0].SecretType != mtproxy.Secured {
		t.Fatalf("expected Secured secret type, got %v", list[0].SecretType)
	}
	if list[1].SecretType != mtproxy.Simple {
		t.Fatalf("expected Simple secret type, got %v", list[1].SecretType)
	}
}
