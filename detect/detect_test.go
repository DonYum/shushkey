package detect

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DonYum/shushkey/internal/testutil"
)

func TestRewriteBasicAndSemanticLabel(t *testing.T) {
	input := "测试站密码：s3cr3t!99"
	res := Rewrite(input)
	if len(res.Matches) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(res.Matches), res.Matches)
	}
	if res.Rewritten != "测试站密码：[凭据 $T1]" {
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
	if res.Rewritten != "登录口令是 [凭据 $T7]，请妥善保管" {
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
	if res2.Rewritten != "🔑 pin: [凭据 $T9]" {
		t.Fatalf("unexpected UTF-16 rewrite: %q", res2.Rewritten)
	}
	if res2.Matches[0].Value != "1234" || res2.Matches[0].UTF16Start != 8 || res2.Matches[0].UTF16End != 12 {
		t.Fatalf("unexpected UTF-16 match: %+v", res2.Matches[0])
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
	if resExplicit.Rewritten != "密码：[凭据 $T42]\nAPI_KEY=[凭据 $T43]" {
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
	pad100KB := func(s string) string {
		if len(s) < 102400 {
			return s + strings.Repeat(" ", 102400-len(s))
		}
		return s
	}
	cases := append(testutil.LargePastes(),
		testutil.Paste{
			Name:  "100KB_adversarial_paired_trailing_close_parens",
			Input: pad100KB(strings.Repeat("账号密码：\nadmin / "+strings.Repeat(")", 12000)+"\n", 8)),
			Want:  0,
		},
		testutil.Paste{
			Name:  "100KB_adversarial_label_trailing_close_brackets",
			Input: pad100KB(strings.Repeat("密码："+strings.Repeat("]", 12000)+"\n", 8)),
			Want:  0,
		},
		testutil.Paste{
			Name:  "100KB_adversarial_label_repeated_open_parens",
			Input: pad100KB(strings.Repeat("密码：a"+strings.Repeat("(", 12000)+"\n", 8)),
			Want:  0,
		},
	)

	// Warm up singleton engine outside timing.
	_ = DefaultEngine()

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			if len(tc.Input) < 95*1024 {
				t.Fatalf("test payload too small: %d bytes", len(tc.Input))
			}
			start := time.Now()
			matches := Scan(tc.Input)
			elapsed := time.Since(start)
			if len(matches) != tc.Want {
				t.Fatalf("expected %d matches, got %d", tc.Want, len(matches))
			}
			// Under -race, Go adds ~3-5x overhead; 250ms ceiling still proves linear time with huge margin.
			if elapsed > 250*time.Millisecond {
				t.Fatalf("potential ReDoS or non-linear slowdown: %s took %v for %d bytes", tc.Name, elapsed, len(tc.Input))
			}
			t.Logf("%s (%d bytes): %d matches in %v", tc.Name, len(tc.Input), len(matches), elapsed)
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
	wantRewritten := "我的密钥：[凭据 $T1]请收好"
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

func TestManualRangeSurrogateAndBoundaryValidation(t *testing.T) {
	input := "🔑A" // 5 UTF-8 bytes (4 + 1), 3 UTF-16 units (2 + 1)

	for _, bad := range [][2]int{{0, 1}, {1, 2}, {1, 3}, {-1, 2}, {0, 4}, {2, 2}, {3, 2}} {
		if _, err := RewriteUTF16Range(input, bad[0], bad[1], ManualRangeOptions{}); err == nil {
			t.Errorf("RewriteUTF16Range(%q, %d, %d) expected error, got nil", input, bad[0], bad[1])
		}
	}
	for _, bad := range [][2]int{{0, 1}, {0, 2}, {0, 3}, {1, 4}, {2, 5}, {-1, 4}, {0, 6}, {4, 4}} {
		if _, err := RewriteRange(input, bad[0], bad[1], ManualRangeOptions{}); err == nil {
			t.Errorf("RewriteRange(%q, %d, %d) expected error, got nil", input, bad[0], bad[1])
		}
	}

	resEmoji, err := RewriteUTF16Range(input, 0, 2, ManualRangeOptions{Handle: "T1"})
	if err != nil {
		t.Fatalf("RewriteUTF16Range([0,2)) failed: %v", err)
	}
	if resEmoji.Rewritten != "[凭据 $T1]A" || resEmoji.Matches[0].Start != 0 || resEmoji.Matches[0].End != 4 || resEmoji.Matches[0].Value != "🔑" {
		t.Fatalf("unexpected [0,2) result: %+v", resEmoji)
	}

	resTail, err := RewriteUTF16Range(input, 2, 3, ManualRangeOptions{Handle: "T2"})
	if err != nil {
		t.Fatalf("RewriteUTF16Range([2,3)) failed: %v", err)
	}
	if resTail.Rewritten != "🔑[凭据 $T2]" || resTail.Matches[0].Start != 4 || resTail.Matches[0].End != 5 || resTail.Matches[0].Value != "A" {
		t.Fatalf("unexpected [2,3) result: %+v", resTail)
	}
}

func TestRewriteMatchesSubsetAndHandles(t *testing.T) {
	input := "口令：s3cr3t!99\n口令：Xy9#kL2m"
	all := Scan(input)
	if len(all) != 2 {
		t.Fatalf("expected 2 matches, got %d", len(all))
	}

	// Simulate A ignored, only B rewritten with explicit handle T9.
	res := RewriteMatches(input, all[1:], RewriteOptions{Handles: []string{"T9"}})
	want := "口令：s3cr3t!99\n口令：[凭据 $T9]"
	if res.Rewritten != want {
		t.Fatalf("got %q, want %q", res.Rewritten, want)
	}
	if len(res.Matches) != 1 || len(res.Replacements) != 1 || res.Replacements[0].Handle != "T9" || res.Replacements[0].Match.Value != "Xy9#kL2m" {
		t.Fatalf("unexpected replacements: %+v", res.Replacements)
	}

	// StartIndex without explicit handles applies only to the kept subset.
	resIdx := RewriteMatches(input, all[1:], RewriteOptions{StartIndex: 5})
	if resIdx.Rewritten != "口令：s3cr3t!99\n口令：[凭据 $T5]" {
		t.Fatalf("unexpected StartIndex rewrite: %q", resIdx.Rewritten)
	}
}

func TestCrossLinePairedAndNumericBoundaries(t *testing.T) {
	// CRLF cross-line paired credentials preserve username and line ending.
	crlf := "login:\r\nadmin:s3cr3t!99"
	res := Rewrite(crlf)
	if res.Rewritten != "login:\r\nadmin:[凭据 $T1]" {
		t.Fatalf("CRLF paired mismatch: %q", res.Rewritten)
	}

	// '=' must NOT cross newline for paired keywords (consistent with .env safety).
	if m := Scan("账号密码=\nadmin / s3cr3t!99"); len(m) != 0 {
		t.Fatalf("expected 0 matches after '=' newline, got %+v", m)
	}

	// Numeric password boundaries: 5 digits skipped; 6, 32, 33, 40, 64 digits matched.
	if m := Scan("密码：12345"); len(m) != 0 {
		t.Fatalf("expected 5 digits skipped, got %+v", m)
	}
	for _, n := range []int{6, 32, 33, 40, 64} {
		digits := strings.Repeat("1234567890", n/10+1)[:n]
		for _, in := range []string{
			"密码：" + digits,
			"密码：\n" + digits,
			"账号密码：admin / " + digits,
			"账号密码：\nadmin / " + digits,
		} {
			got := Scan(in)
			if len(got) != 1 || got[0].Value != digits || got[0].RuleID != "l3_zh_numeric_password" {
				t.Fatalf("len=%d input=%q: got %+v", n, in, got)
			}
		}
	}
}

func TestNFKCCircledAndCompatibilityForms(t *testing.T) {
	// Circled digits ①..⑥ match exact UTF-8 [9,27) and UTF-16 [3,9) matching TS.
	in := "密码：①②③④⑤⑥"
	res := Rewrite(in)
	if res.Rewritten != "密码：[凭据 $T1]" || len(res.Matches) != 1 {
		t.Fatalf("unexpected circled digits rewrite: %+v", res)
	}
	m := res.Matches[0]
	if m.Start != 9 || m.End != 27 || m.UTF16Start != 3 || m.UTF16End != 9 || m.Value != "①②③④⑤⑥" {
		t.Fatalf("unexpected circled digits span: %+v", m)
	}
}

func TestPairedQuotesAndNestedBracketVariants(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"账号密码：\n\"admin\" / \"123456\"", "账号密码：\n\"admin\" / \"[凭据 $T1]\""},
		{"账号密码：\n\"admin\" / \"Xy9#kL2m\"", "账号密码：\n\"admin\" / \"[凭据 $T1]\""},
		{"账号密码：\n'admin' / 'Xy9#kL2m'", "账号密码：\n'admin' / '[凭据 $T1]'"},
		{"账号密码：\n`admin` / `Xy9#kL2m`", "账号密码：\n`admin` / `[凭据 $T1]`"},
		{"账号密码：\n\"admin\" / 123456", "账号密码：\n\"admin\" / [凭据 $T1]"},
		{"账号密码：\nadmin / \"123456\"", "账号密码：\nadmin / \"[凭据 $T1]\""},
		{"账号密码：\n\"admin / 123456\"", "账号密码：\n\"admin / [凭据 $T1]\""},
		{"账号密码：\"admin, 123456\", please login", "账号密码：\"admin, [凭据 $T1]\", please login"},
		{"账号密码：\n\"admin, 123456\", please login", "账号密码：\n\"admin, [凭据 $T1]\", please login"},
		{"账号密码：\"admin; 123456\"; please login", "账号密码：\"admin; [凭据 $T1]\"; please login"},
		{"账号密码：\n\"admin; 123456\"; please login", "账号密码：\n\"admin; [凭据 $T1]\"; please login"},
		{"账号密码：\"admin\"：\"123456\"", "账号密码：\"admin\"：\"[凭据 $T1]\""},
		{"账号密码：\n\"admin\"：\"123456\"", "账号密码：\n\"admin\"：\"[凭据 $T1]\""},
		{"账号密码：'admin'：'123456'", "账号密码：'admin'：'[凭据 $T1]'"},
		{"账号密码：`admin`：`123456`", "账号密码：`admin`：`[凭据 $T1]`"},
		{"账号密码：\"admin\"，\"123456\"", "账号密码：\"admin\"，\"[凭据 $T1]\""},
		{"账号密码：\"admin\"；\"123456\"", "账号密码：\"admin\"；\"[凭据 $T1]\""},
		{"账号密码：\"admin\"／\"123456\"", "账号密码：\"admin\"／\"[凭据 $T1]\""},
		{"账号密码：\"admin\"：123456", "账号密码：\"admin\"：[凭据 $T1]"},
		{"账号密码：admin：\"123456\"", "账号密码：admin：\"[凭据 $T1]\""},
		{"账号密码：\"admin：123456\"：备注", "账号密码：\"admin：[凭据 $T1]\"：备注"},
		{"账号密码：\"admin；123456\"；备注", "账号密码：\"admin；[凭据 $T1]\"；备注"},
		{"账号密码：\"admin\"，请尽快登录", "账号密码：\"admin\"，请尽快登录"},
		{"账号密码：\"admin\", please login", "账号密码：\"admin\", please login"},
		{"账号密码：\"corp/admin\" : \"123456\"", "账号密码：\"corp/admin\" : \"[凭据 $T1]\""},
		{"账号密码：\n\"corp/admin\" : \"123456\"", "账号密码：\n\"corp/admin\" : \"[凭据 $T1]\""},
		{"账号密码：\"corp/654321\" : \"123456\"", "账号密码：\"corp/654321\" : \"[凭据 $T1]\""},
		{"账号密码：\n\"corp/654321\" : \"123456\"", "账号密码：\n\"corp/654321\" : \"[凭据 $T1]\""},
		{"账号密码：\"corp/654321\"：\"123456\"", "账号密码：\"corp/654321\"：\"[凭据 $T1]\""},
		{"账号密码：\"admin / 123456\", \"请尽快登录\"", "账号密码：\"admin / [凭据 $T1]\", \"请尽快登录\""},
		{"账号密码：\nadmin / Ab3[Xy[9]kL2m]", "账号密码：\nadmin / [凭据 $T1]"},
		{"密码：Ab3(Xy(9)kL2m) 后文", "密码：[凭据 $T1] 后文"},
		{"密码：Ab3(9)kL2m)", "密码：[凭据 $T1])"},
		{"密码：os.Getenv(\"API KEY\")", "密码：os.Getenv(\"API KEY\")"},
	}
	for _, tc := range cases {
		if got := Rewrite(tc.in).Rewritten; got != tc.want {
			t.Errorf("Rewrite(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
