package runtimeprincipal

import "testing"

func TestConfigRequiresSecureIssuerAndAbsoluteBundle(t *testing.T) {
	valid := Config{Issuer: "https://identity.example.com/runtime", TrustBundleFile: "/run/praxis/identity-jwks.json"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"issuer":   func(value *Config) { value.Issuer = "" },
		"http":     func(value *Config) { value.Issuer = "http://identity.example.com/runtime" },
		"userinfo": func(value *Config) { value.Issuer = "https://user:secret@identity.example.com/runtime" },
		"query":    func(value *Config) { value.Issuer = "https://identity.example.com/runtime?target=other" },
		"relative": func(value *Config) { value.TrustBundleFile = "identity-jwks.json" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if candidate.Validate() == nil {
				t.Fatal("invalid runtime principal config accepted")
			}
		})
	}
	development := valid
	development.Issuer = "http://127.0.0.1:31810/runtime"
	development.Development = true
	if err := development.Validate(); err != nil {
		t.Fatalf("loopback development issuer rejected: %v", err)
	}
}
