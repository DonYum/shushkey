package detect

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRewriteBasicAndSemanticLabel(t *testing.T) {
	input := "测试站密码：s3cr3t!99"
	res := Rewrite(input)
	if len(res.Matches) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(res.Matches), res.Matches)
	}
	if res.Rewritten != "测试站密码：[secret $T1]" {
		t.Fatalf("unexpected rewrite: %q", res.Rewritten)
	}
	m := res.Matches[0]
	if m.Value != "s3cr3t!99" {
		t.Fatalf("unexpected value: %q", m.Value)
	}
	if input[m.Start:m.End] != m.Value {
		t.Fatalf("byte slice mismatch: %q != %q", input[m.Start:m.End], m.Value)
	}
	if m.Label != "测试站密码" {
		t.Fatalf("unexpected label: %q", m.Label)
	}
}

func TestRewriteRangeAndUTF16Range(t *testing.T) {
	input := "登录口令是 1234，请妥善保管"
	val := "1234"
	bStart := strings.Index(input, val)
	bEnd := bStart + len(val)

	res, err := RewriteRange(input, bStart, bEnd, ManualRangeOptions{
		Handle: "T7",
		Label:  "登录口令",
		Kind:   KindPassword,
	})
	if err != nil {
		t.Fatalf("RewriteRange failed: %v", err)
	}
	if res.Rewritten != "登录口令是 [secret $T7]，请妥善保管" {
		t.Fatalf("unexpected RewriteRange result: %q", res.Rewritten)
	}
	if res.Matches[0].Value != "1234" {
		t.Fatalf("unexpected manual match value: %q", res.Matches[0].Value)
	}

	// Verify UTF-16 range with non-BMP emoji before selection.
	emojiInput := "🔑 pin: 1234"
	// "🔑" = 2 UTF-16 units, " pin: " = 6 UTF-16 units -> "1234" is [8, 12)
	res2, err := RewriteUTF16Range(emojiInput, 8, 12, ManualRangeOptions{
		Handle: "T9",
		Label:  "PIN",
		Kind:   KindPassword,
	})
	if err != nil {
		t.Fatalf("RewriteUTF16Range failed: %v", err)
	}
	if res2.Rewritten != "🔑 pin: [secret $T9]" {
		t.Fatalf("unexpected UTF-16 rewrite: %q", res2.Rewritten)
	}
	if res2.Matches[0].Value != "1234" || res2.Matches[0].UTF16Start != 8 || res2.Matches[0].UTF16End != 12 {
		t.Fatalf("unexpected UTF-16 match: %+v", res2.Matches[0])
	}

	resDefault, err := RewriteUTF16Range(emojiInput, 8, 12, ManualRangeOptions{})
	if err != nil {
		t.Fatalf("RewriteUTF16Range default opts failed: %v", err)
	}
	if resDefault.Rewritten != "🔑 pin: [secret $T1]" || resDefault.Matches[0].Label != "Manual secret" {
		t.Fatalf("unexpected default manual rewrite: %+v", resDefault)
	}
}

func TestRewriteCustomHandlesAndStartIndex(t *testing.T) {
	input := "密码：s3cr3t!99\nAPI_KEY=sk-proj-abc123456789012345678"
	res := Rewrite(input, RewriteOptions{
		StartIndex: 5,
	})
	if len(res.Replacements) != 2 {
		t.Fatalf("expected 2 replacements, got %d", len(res.Replacements))
	}
	if res.Replacements[0].Handle != "T5" || res.Replacements[1].Handle != "T6" {
		t.Fatalf("unexpected handles: %+v", res.Replacements)
	}

	resExplicit := Rewrite(input, RewriteOptions{
		Handles: []string{"T42", "T43"},
	})
	if resExplicit.Rewritten != "密码：[secret $T42]\nAPI_KEY=[secret $T43]" {
		t.Fatalf("unexpected explicit handle rewrite: %q", resExplicit.Rewritten)
	}
}

func TestConcurrentScanSafety(t *testing.T) {
	inputs := []string{
		"测试站密码：s3cr3t!99",
		"账号密码：admin / Xy9#kL2m",
		"DB_PASSWORD=p@ss#123,456;789\nFOO_PASSWORD=\nBAR=1",
		"sk-proj-abc123456789012345678",
		"password: string; secret: number; process.env.SECRET",
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				in := inputs[(id+i)%len(inputs)]
				_ = Rewrite(in)
			}
		}(g)
	}
	wg.Wait()
}

func TestLarge100KBNoReDoS(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  int
	}{
		{
			name:  "100KB_benign_logs_with_one_secret",
			input: strings.Repeat("2027-01-01 INFO service=worker status=ok request_id=abc12345 latency_ms=12\n", 1400) + "测试站密码：Xy9#kL2m\n",
			want:  1,
		},
		{
			name:  "100KB_adversarial_sk_prefix_no_digits",
			input: strings.Repeat("sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ", 2300),
			want:  0,
		},
		{
			name:  "100KB_adversarial_postgres_without_at",
			input: strings.Repeat("postgres://user:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ", 2100),
			want:  0,
		},
		{
			name:  "100KB_adversarial_unclosed_pem",
			input: strings.Repeat("-----BEGIN RSA PRIVATE KEY-----\n"+strings.Repeat("A", 64)+"\n", 1100),
			want:  0,
		},
		{
			name:  "100KB_data_uri_base64_image",
			input: "data:image/png;base64," + strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 4300),
			want:  0,
		},
		{
			name:  "100KB_repeated_keywords_and_punctuation",
			input: strings.Repeat("password: string, secret: number, token: changeme, 密钥：AES-256-GCM\n", 1500),
			want:  0,
		},
	}

	// Warm up singleton engine outside timing.
	_ = DefaultEngine()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.input) < 95*1024 {
				t.Fatalf("test payload too small: %d bytes", len(tc.input))
			}
			start := time.Now()
			matches := Scan(tc.input)
			elapsed := time.Since(start)
			if len(matches) != tc.want {
				t.Fatalf("expected %d matches, got %d", tc.want, len(matches))
			}
			// Under -race, Go adds ~3-5x overhead; 250ms ceiling still proves linear time with huge margin.
			if elapsed > 250*time.Millisecond {
				t.Fatalf("potential ReDoS or non-linear slowdown: %s took %v for %d bytes", tc.name, elapsed, len(tc.input))
			}
			t.Logf("%s (%d bytes): %d matches in %v", tc.name, len(tc.input), len(matches), elapsed)
		})
	}
}

func TestRandomnessScoringSeparation(t *testing.T) {
	highSecrets := []string{
		"s3cr3t!99",
		"Xy9#kL2m",
		"Abc123!@#",
		"Tr0ub4dor&3",
		"p@ss#123,456;789",
		"P@ssw0rd",
		"tok_9f8e7d6c5b4a3210",
		"a8f4k2m9",
	}
	for _, s := range highSecrets {
		sc := ScoreRandomness(s)
		if sc < DefaultRuleSet().L3Config.MinScore {
			t.Errorf("expected secret %q to pass min_score, got %.3f", s, sc)
		}
	}

	lowWords := []string{
		"string",
		"number",
		"changeme",
		"getUserPassword",
		"my_secret_value",
		"password1",
		"********",
		"847291",
		"123456",
	}
	for _, w := range lowWords {
		sc := ScoreRandomness(w)
		if sc >= DefaultRuleSet().L3Config.MinScore {
			t.Errorf("expected non-random token %q to score below min_score (%.2f), got %.3f", w, DefaultRuleSet().L3Config.MinScore, sc)
		}
	}
}

func TestZeroWidthAndNFKCOffsetMapping(t *testing.T) {
	// Embedded zero-width char inside OpenAI key + fullwidth Chinese colon.
	input := "我的密钥：s\u200bk-proj-abc123456789012345678请收好"
	res := Rewrite(input)
	if len(res.Matches) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(res.Matches), res.Matches)
	}
	wantRewritten := "我的密钥：[secret $T1]请收好"
	if res.Rewritten != wantRewritten {
		t.Fatalf("got %q, want %q", res.Rewritten, wantRewritten)
	}
	m := res.Matches[0]
	if m.Value != "s\u200bk-proj-abc123456789012345678" {
		t.Fatalf("unexpected raw value: %q", m.Value)
	}
	if fmt.Sprintf("%s", input[m.Start:m.End]) != m.Value {
		t.Fatalf("offset mismatch")
	}
}
