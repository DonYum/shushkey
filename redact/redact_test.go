package redact

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"
)

func check(t *testing.T, m *Matcher, in, want string) {
	t.Helper()
	for _, size := range []int{1, 2, 7, 64, len(in)} {
		var buf bytes.Buffer
		w := m.Writer(&buf)
		for i := 0; i < len(in); i += size {
			if _, err := io.WriteString(w, in[i:min(len(in), i+size)]); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if buf.String() != want {
			t.Fatalf("chunk %d got %q want %q", size, buf.String(), want)
		}
	}
}
func TestElevenEncodingsAcrossChunks(t *testing.T) {
	raw := "a?&\"<💡"
	b := []byte(raw)
	m := New(b)
	j, _ := json.Marshal(raw)
	for name, s := range map[string]string{
		"raw": raw, "base64": base64.StdEncoding.EncodeToString(b), "unpadded": base64.RawStdEncoding.EncodeToString(b),
		"url64": base64.URLEncoding.EncodeToString(b), "url64raw": base64.RawURLEncoding.EncodeToString(b),
		"base32": base32.StdEncoding.EncodeToString(b), "hex": hex.EncodeToString(b), "HEX": strings.ToUpper(hex.EncodeToString(b)),
		"url": url.QueryEscape(raw), "double": url.QueryEscape(url.QueryEscape(raw)), "json": string(j[1 : len(j)-1]), "html": html.EscapeString(raw),
		"unicode": `\u0061\u003f\u0026\u0022\u003c\ud83d\udca1`,
	} {
		t.Run(name, func(t *testing.T) {
			check(t, m, strings.Repeat("x", 80)+s+"!"+s, strings.Repeat("x", 80)+Mask+"!"+Mask)
		})
	}
}
func TestLongestAndOverlaps(t *testing.T) {
	m := New([]byte("abcd"), []byte("bcde"), []byte("abcdef"), []byte("efgh"))
	check(t, m, "abcdef/abcdefgh/abcdabcd", Mask+"/"+Mask+"/"+Mask+Mask)
	check(t, New([]byte("aaaa")), strings.Repeat("a", 500), Mask)
}
func TestShortWordBoundaries(t *testing.T) {
	m := New([]byte("24"), []byte("猫"))
	check(t, m, "[ref=e24] 24,猫。小猫 24_1 <24> 24", "[ref=e24] "+Mask+","+Mask+"。小猫 24_1 <"+Mask+"> "+Mask)
}
func BenchmarkStream10MB(b *testing.B) {
	data := make([]byte, 10<<20)
	rand.NewChaCha8([32]byte{}).Read(data)
	for i := 0; i < len(data); i += 64 << 10 {
		copy(data[i:], "test-secret-1234")
	}
	m := New([]byte("test-secret-1234"), []byte("demo-value"), []byte("sample-key"))
	for _, size := range []int{1024, 4096, 32768, 65536} {
		b.Run(fmt.Sprintf("chunk=%dKiB", size/1024), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				w := m.Writer(io.Discard)
				for i := 0; i < len(data); i += size {
					if _, err := w.Write(data[i:min(i+size, len(data))]); err != nil {
						b.Fatal(err)
					}
				}
				if err := w.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
