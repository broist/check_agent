package config

import (
	"strings"
	"testing"
	"time"
)

const appHealthBase = `
agent_id: node-01
server_url: https://monitor.example.test
token: 01234567890123456789012345678901
`

func TestLoadAgentAppHealthDefaultsAndTokenFromEnvironment(t *testing.T) {
	const secret = "app-health-secret-0123456789"
	t.Setenv(DefaultAppHealthTokenEnv, secret)
	cfg, err := LoadAgent(writeAgentConfig(t, appHealthBase+`
app_health:
  - name: acusoft
    url: https://cloud.example.test/api/monitor/health
`))
	if err != nil {
		t.Fatal(err)
	}
	check := cfg.AppHealth[0]
	if check.Token != secret || check.TokenEnv != DefaultAppHealthTokenEnv ||
		check.Interval != time.Minute || check.Timeout != 10*time.Second {
		t.Fatalf("defaults or token not applied: %+v", check)
	}
}

func TestLoadAgentAppHealthRejectsUnsafeDefinitions(t *testing.T) {
	const secret = "never-in-errors-0123456789abcdef"
	t.Setenv("ACUSOFT_TOKEN", secret)
	tests := []struct{ name, extra, want string }{
		{"token in yaml", "app_health:\n  - name: a\n    url: https://x.test/h\n    token: abc\n", "field token not found"},
		{"plain http", "app_health:\n  - name: a\n    url: http://x.test/h\n    token_env: ACUSOFT_TOKEN\n", "must use HTTPS"},
		{"credentials", "app_health:\n  - name: a\n    url: https://u:p@x.test/h\n    token_env: ACUSOFT_TOKEN\n", "without credentials"},
		{"query", "app_health:\n  - name: a\n    url: https://x.test/h?token=1\n    token_env: ACUSOFT_TOKEN\n", "without credentials, query"},
		{"missing env", "app_health:\n  - name: a\n    url: https://x.test/h\n    token_env: MISSING_TOKEN_ENV\n", "MISSING_TOKEN_ENV environment variable"},
		{"bad env name", "app_health:\n  - name: a\n    url: https://x.test/h\n    token_env: lower-case\n", "token_env must be"},
		{"interval", "app_health:\n  - name: a\n    url: https://x.test/h\n    token_env: ACUSOFT_TOKEN\n    interval: 5s\n", "interval must be"},
		{"timeout", "app_health:\n  - name: a\n    url: https://x.test/h\n    token_env: ACUSOFT_TOKEN\n    interval: 20s\n    timeout: 25s\n", "timeout must be"},
		{"duplicate", "app_health:\n  - name: a\n    url: https://x.test/h\n    token_env: ACUSOFT_TOKEN\n  - name: a\n    url: https://y.test/h\n    token_env: ACUSOFT_TOKEN\n", "duplicate app_health"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := LoadAgent(writeAgentConfig(t, appHealthBase+test.extra))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v, want substring %q", err, test.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("configuration error leaks the token")
			}
		})
	}
}

func TestLoadServerAppHealthFailureCount(t *testing.T) {
	cfg, err := LoadServer(writeServerConfig(t, ""))
	if err != nil || cfg.AppHealthFailureCount != 2 {
		t.Fatalf("default app_health_failure_count: %d, %v", cfg.AppHealthFailureCount, err)
	}
	if _, err := LoadServer(writeServerConfig(t, "app_health_failure_count: 0\n")); err == nil {
		t.Fatal("app_health_failure_count 0 accepted")
	}
}
