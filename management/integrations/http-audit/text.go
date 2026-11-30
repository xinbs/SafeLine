package main

import (
	"bytes"
	"golang.org/x/net/html"
	"regexp"
	"strings"
)

// Preserve business text, including identifiers and dates, while avoiding replayable credentials.
var secretText = regexp.MustCompile(`(?i)(?:bearer|basic)\s+[a-z0-9+/_=.-]+|(?:authorization|set-cookie|cookie|token|password|passwd|secret|api[_-]?key|session|credential|csrf|nonce)\s*["']?\s*[:=]|-----BEGIN [^\n]*PRIVATE KEY`)
var tokenPattern = regexp.MustCompile(`(?:eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-(?:proj-)?)[A-Za-z0-9_-]{12,})`)

func visibleText(v string) string {
	if secretText.MatchString(v) {
		return mask
	}
	return tokenPattern.ReplaceAllString(v, mask)
}
func htmlPreview(b []byte) string {
	z := html.NewTokenizer(bytes.NewReader(b))
	var out strings.Builder
	hidden := map[string]bool{"script": true, "style": true, "form": true, "template": true, "noscript": true, "textarea": true, "select": true, "button": true, "svg": true}
	var skip []string
	for out.Len() < preview {
		t := z.Next()
		switch t {
		case html.ErrorToken:
			return strings.TrimSpace(out.String())
		case html.StartTagToken:
			name, _ := z.TagName()
			if hidden[string(name)] {
				skip = append(skip, string(name))
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if n := len(skip); n > 0 && skip[n-1] == string(name) {
				skip = skip[:n-1]
			}
		case html.TextToken:
			if len(skip) == 0 {
				line := strings.Join(strings.Fields(string(z.Text())), " ")
				if line != "" {
					out.WriteString(visibleText(line))
					out.WriteByte('\n')
				}
			}
		}
	}
	return strings.TrimSpace(out.String())
}
