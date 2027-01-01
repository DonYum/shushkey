// Package runner delivers short-lived credentials to one child command.
package runner

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var nameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func ValidName(name string) bool {
	return nameRE.MatchString(name) && !strings.HasPrefix(strings.ToUpper(name), "SHUSHKEY_") && !strings.EqualFold(name, "PATH")
}
func encode(values map[string][]byte, format string) ([]byte, error) {
	if len(values) == 1 && format == "raw" {
		for _, v := range values {
			return bytes.Clone(v), nil
		}
	}
	if format != "dotenv" || len(values) == 0 {
		return nil, errors.New("raw expects one value, dotenv expects named values")
	}
	names := make([]string, 0, len(values))
	for k := range values {
		if !ValidName(k) {
			return nil, errors.New("invalid mapping")
		}
		names = append(names, k)
	}
	sort.Strings(names)
	var out bytes.Buffer
	for _, k := range names {
		v := values[k]
		if bytes.ContainsAny(v, "\x00\r\n") {
			return nil, errors.New("dotenv cannot encode NUL or line breaks")
		}
		// Some readers interpolate braced variables even inside single quotes.
		// A doubled or trailing backslash may be decoded or consume the delimiter.
		if !utf8.Valid(v) || bytes.Contains(v, []byte("${")) ||
			bytes.Contains(v, []byte("\\\\")) || bytes.HasSuffix(v, []byte("\\")) {
			return nil, errors.New("ambiguous dotenv value; use raw format")
		}
		quote := byte('\'')
		if bytes.IndexByte(v, quote) >= 0 {
			// Double quotes enable escape sequences and shell expansions.
			quote = '"'
			if bytes.ContainsAny(v, "\"\\$`") {
				return nil, errors.New("ambiguous dotenv quoting")
			}
		}
		out.WriteString(k + "=")
		out.WriteByte(quote)
		out.Write(v)
		out.WriteByte(quote)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

type File struct {
	Path string
	f    *os.File
	dir  string
	size int64
}

// NewFile keeps the original descriptor so cleanup never follows a replacement symlink.
func NewFile(values map[string][]byte, format string) (*File, error) {
	data, err := encode(values, format)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	dir, err := os.MkdirTemp("", "shushkey-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "secret")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		os.Remove(dir)
		return nil, err
	}
	file := &File{path, f, dir, int64(len(data))}
	if _, err = f.Write(data); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}
func (f *File) Close() error {
	if f.f == nil {
		return nil
	}
	_, seek := f.f.Seek(0, io.SeekStart)
	_, write := io.CopyN(f.f, zeroReader{}, f.size)
	err := errors.Join(seek, write, f.f.Sync(), f.f.Close(), os.Remove(f.Path), os.Remove(f.dir))
	f.f = nil
	return err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }
