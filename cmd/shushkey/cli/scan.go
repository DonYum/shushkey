package cli

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/DonYum/shushkey/detect"
)

// Bound memory per input and preserve multiline matches. Never scan a truncated prefix.
const scanLimit = 4 << 20

// Keep the output schema independent of detect.Match, which contains the secret.
type finding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	RuleID      string `json:"rule_id"`
	Fingerprint string `json:"fingerprint"`
	Start       int    `json:"byte_start"`
	End         int    `json:"byte_end"`
	UTF16Start  int    `json:"utf16_start"`
	UTF16End    int    `json:"utf16_end"`
}

func scan() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use: "scan [FILE|DIR|-]...", Short: "List findings without printing values (default: stdin)",
		RunE: func(c *cobra.Command, args []string) error {
			rules := *detect.DefaultRuleSet()
			rules.Limits.MaxInputBytes = scanLimit
			engine, err := detect.NewEngine(&rules)
			if err != nil {
				return err
			}
			// A fresh key allows grouping duplicates without a reusable password hash.
			s := scanner{engine: engine, findings: []finding{}}
			rand.Read(s.key[:])
			defer clear(s.key[:])
			if len(args) == 0 {
				args = []string{"-"}
			}
			for _, arg := range args {
				if arg == "-" {
					if err := s.read("<stdin>", c.InOrStdin()); err != nil {
						return err
					}
					continue
				}
				err = s.walk(arg)
				if err != nil {
					return err
				}
			}
			out := c.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(s.findings)
			}
			for _, f := range s.findings {
				if _, err := fmt.Fprintf(out, "%q:%d %s %s bytes=[%d,%d) utf16=[%d,%d)\n", f.File, f.Line, f.RuleID, f.Fingerprint, f.Start, f.End, f.UTF16Start, f.UTF16End); err != nil {
					return err
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "write a JSON array")
	return c
}

type scanner struct {
	engine   *detect.Engine
	key      [32]byte
	findings []finding
}

func (s *scanner) walk(arg string) error {
	return filepath.WalkDir(arg, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("scan: cannot access path")
		}
		if d.IsDir() {
			if d.Name() == ".git" && path != arg {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			if path == arg {
				return errors.New("scan: expected regular file or directory")
			}
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return errors.New("scan: cannot open file")
		}
		defer f.Close()
		return s.read(path, f)
	})
}

func (s *scanner) read(name string, r io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(r, scanLimit+1))
	defer clear(data)
	if err != nil {
		return errors.New("scan: cannot read input")
	}
	if len(data) > scanLimit {
		return errors.New("scan: input exceeds 4 MiB, split it before scanning")
	}
	matches := s.engine.Scan(string(data))
	if len(matches) == 0 {
		return nil
	}
	for _, m := range matches {
		if strings.Contains(name, m.Value) {
			name = "[REDACTED]"
			break
		}
	}
	if len(s.engine.Scan(name)) > 0 {
		name = "[REDACTED]"
	}
	line, prev := 1, 0
	for _, m := range matches {
		line += bytes.Count(data[prev:m.Start], []byte{'\n'})
		prev = m.Start
		mac := hmac.New(sha256.New, s.key[:])
		mac.Write(data[m.Start:m.End])
		s.findings = append(s.findings, finding{
			File: name, Line: line, RuleID: m.RuleID, Fingerprint: fmt.Sprintf("%x", mac.Sum(nil)[:12]),
			Start: m.Start, End: m.End, UTF16Start: m.UTF16Start, UTF16End: m.UTF16End,
		})
	}
	return nil
}
