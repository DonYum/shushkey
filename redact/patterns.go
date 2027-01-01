// Package redact masks credentials in byte streams, including common encodings.
package redact

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func patterns(b []byte, add func(string)) {
	raw := string(b)
	add(raw)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		add(enc.EncodeToString(b))
	}
	add(base32.StdEncoding.EncodeToString(b))
	add(hex.EncodeToString(b))
	add(strings.ToUpper(hex.EncodeToString(b)))
	for _, escape := range []func(string) string{url.QueryEscape, url.PathEscape} {
		x := escape(raw)
		add(x)
		add(escape(x))
	}
	if !utf8.Valid(b) {
		return
	}
	for _, escape := range []bool{true, false} {
		var out strings.Builder
		e := json.NewEncoder(&out)
		e.SetEscapeHTML(escape)
		if e.Encode(raw) == nil {
			add(out.String()[1 : out.Len()-2])
		}
	}
	add(html.EscapeString(raw))
	for _, digits := range []string{"0123456789abcdef", "0123456789ABCDEF"} {
		var out strings.Builder
		for _, u := range utf16.Encode([]rune(raw)) {
			out.WriteString(`\u`)
			for shift := 12; shift >= 0; shift -= 4 {
				out.WriteByte(digits[u>>shift&15])
			}
		}
		add(out.String())
	}
}
