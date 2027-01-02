// Package testutil provides synthetic input for tests and local benchmarks.
package testutil

import "strings"

type Paste struct {
	Name  string
	Input string
	Want  int
}

// LargePastes returns the same UTF-8 payloads for both detector implementations.
func LargePastes() []Paste {
	return []Paste{
		{
			Name:  "100KB_benign_logs_with_one_secret",
			Input: strings.Repeat("2027-01-01 INFO service=worker status=ok request_id=abc12345 latency_ms=12\n", 1400) + strings.Join([]string{"测试站密码：", "Xy9#", "kL2m\n"}, ""),
			Want:  1,
		},
		{
			Name:  "100KB_adversarial_sk_prefix_no_digits",
			Input: strings.Repeat("sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ", 2300),
			Want:  0,
		},
		{
			Name:  "100KB_adversarial_postgres_without_at",
			Input: strings.Repeat("postgres://user:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ", 2100),
			Want:  0,
		},
		{
			Name:  "100KB_adversarial_unclosed_pem",
			Input: strings.Repeat("-----BEGIN RSA PRIVATE KEY-----\n"+strings.Repeat("A", 64)+"\n", 1100),
			Want:  0,
		},
		{
			Name:  "100KB_data_uri_base64_image",
			Input: "data:image/png;base64," + strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 4300),
			Want:  0,
		},
		{
			Name:  "100KB_repeated_keywords_and_punctuation",
			Input: strings.Repeat("password: string, secret: number, token: changeme, 密钥：AES-256-GCM\n", 1500),
			Want:  0,
		},
	}
}
