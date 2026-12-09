package netpolicy

import (
	"errors"
	"net"
	"testing"
)

func TestParseHTTPSOriginAcceptsOnlyPublicHTTPSOrigins(t *testing.T) {
	allowed, err := ParseHTTPSOrigin("https://api.openai.com")
	if err != nil {
		t.Fatalf("ParseHTTPSOrigin() error = %v", err)
	}
	if allowed.String() != "https://api.openai.com:443" {
		t.Fatalf("origin = %q", allowed.String())
	}

	for _, value := range []string{
		"http://api.openai.com",
		"https://localhost",
		"https://127.0.0.1",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1",
		"https://api.openai.com:8443",
		"https://user:secret@api.openai.com",
		"https://api.openai.com/base",
		"https://api.openai.com?target=private",
		"https://api_openai.com",
	} {
		t.Run(value, func(t *testing.T) {
			if _, err := ParseHTTPSOrigin(value); !errors.Is(err, ErrForbiddenDestination) {
				t.Fatalf("ParseHTTPSOrigin() error = %v", err)
			}
		})
	}
}

func TestAllowedIPRejectsPrivateMetadataAndSpecialRanges(t *testing.T) {
	for _, value := range []string{
		"0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.0.2.1", "192.168.0.1", "198.18.0.1", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "240.0.0.1", "::1", "2001:db8::1", "fc00::1", "fe80::1",
	} {
		if AllowedIP(net.ParseIP(value)) {
			t.Fatalf("AllowedIP(%q) = true", value)
		}
	}
	if !AllowedIP(net.ParseIP("8.8.8.8")) || !AllowedIP(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatal("public resolver addresses were rejected")
	}
}
