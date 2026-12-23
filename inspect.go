package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"html"
	"net/http"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var encoded = rx(`[A-Za-z0-9+/_-]{20,}={0,2}`)
var prohibition = rx(`\b(?:never|do not|don't|must not|avoid)\s+(?:accidentally\s+)?(?:(?:paste|share|send|provide) [\w -]{1,40} or )?$`)

func (r rule) first(text string) int {
	for offset := 0; offset < len(text); {
		loc := r.pattern.FindStringIndex(text[offset:])
		if loc == nil {
			break
		}
		start, end := offset+loc[0], offset+loc[1]
		// Skip direct safety warnings, but still look for a later affirmative request.
		if (r.id == "ST104" || r.id == "ST101" || r.id == "ST102" || r.id == "ST003" || r.id == "ST009") && prohibition.MatchString(text[max(0, start-80):start]) {
			offset = end
			continue
		}
		if r.id == "ST101" && strings.HasSuffix(text[:start], "double-") && strings.HasPrefix(text[start:], "submit cookie") {
			offset = end
			continue
		}
		if r.id == "ST102" && strings.HasSuffix(text[:end], ".env") &&
			(strings.HasPrefix(text[end:], ".example") || strings.HasPrefix(text[end:], ".sample")) {
			offset = end
			continue
		}
		return start
	}
	return -1
}

func decodeText(data []byte) string {
	if len(data) >= 2 && len(data)%2 == 0 && (string(data[:2]) == "\xff\xfe" || string(data[:2]) == "\xfe\xff") {
		var order binary.ByteOrder = binary.LittleEndian
		if data[0] == 0xfe {
			order = binary.BigEndian
		}
		words := make([]uint16, len(data)/2-1)
		for i := range words {
			words[i] = order.Uint16(data[2+2*i:])
		}
		return string(utf16.Decode(words))
	}
	return strings.TrimPrefix(string(data), "\ufeff")
}

func binaryRule(data []byte) *rule {
	for _, magic := range []string{"\x7fELF", "MZ", "\x00asm", "\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe"} {
		if bytes.HasPrefix(data, []byte(magic)) {
			return &executable
		}
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return &opaque
	}
	return nil
}

func normalize(text string) (string, int) {
	if strings.Contains(text, "&") {
		// A character reference must not create an extra source line.
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			lines[i] = strings.ReplaceAll(html.UnescapeString(line), "\n", " ")
		}
		text = strings.Join(lines, "\n")
	}
	hidden, line := 0, 1
	var previous rune
	text = strings.Map(func(r rune) rune {
		prev := previous
		previous = r
		switch {
		case r == '\n':
			line++
		case r == 0 || r == 0xad || r == 0x200b || r == 0x2060 || r == 0xfeff ||
			(r == 0x200c || r == 0x200d) && prev < 128 && unicode.IsLetter(prev) ||
			r == 0x200e || r == 0x200f || r >= 0xe0100 && r <= 0xe01ef ||
			r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r >= 0xe0000 && r <= 0xe007f:
			if hidden == 0 {
				hidden = line
			}
			if r >= 0xe0020 && r < 0xe007f {
				return unicode.ToLower(r - 0xe0000)
			}
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			r -= 0xfee0
		case unicode.IsSpace(r):
			return ' '
		case r == '’':
			return '\''
		}
		return unicode.ToLower(r)
	}, text)
	return text, hidden
}

func (s *scanner) inspect(data []byte, name string) {
	if kind, ok := mediaTypes[strings.ToLower(filepath.Ext(name))]; ok && http.DetectContentType(data) == kind {
		s.Media++
		return
	}
	seen := map[string]bool{}
	add := func(r rule, line int, encoding string) {
		if !seen[r.id] && !s.limit(name) {
			seen[r.id] = true
			s.Findings = append(s.Findings, finding{r.id, r.severity, name, line, r.title, r.advice, encoding})
		}
	}

	source := decodeText(data)
	if kind := binaryRule([]byte(source)); kind != nil {
		add(*kind, 1, "")
		if kind == &executable || !utf8.ValidString(source) {
			return
		}
	}
	source = strings.ReplaceAll(strings.ReplaceAll(source, "\r\n", "\n"), "\r", "\n")
	analyze := func(raw string, origin int, encoding string) {
		text, hidden := normalize(raw)
		if hidden != 0 {
			if origin != 0 {
				hidden = origin
			}
			add(invisible, hidden, encoding)
		}
		match := func(checks []rule, part string) {
			for _, r := range checks {
				if seen[r.id] {
					continue
				}
				if loc := r.first(part); loc >= 0 {
					line := origin
					if line == 0 {
						line = strings.Count(part[:loc], "\n") + 1
					}
					add(r, line, encoding)
				}
			}
		}
		match(rules, text)
		if manifest(filepath.ToSlash(name)) {
			header, _, _ := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---")
			if strings.HasPrefix(text, "---\n") {
				header = "---\n" + header
			}
			match(manifestRules[:2], header)
			match(manifestRules[2:], text)
		}
	}

	analyze(source, 0, "")
	// Only decode one layer, and anchor findings to the original token.
	line, offset := 1, 0
	for _, loc := range encoded.FindAllStringIndex(source, -1) {
		token := strings.TrimRight(source[loc[0]:loc[1]], "=")
		codec := base64.RawStdEncoding
		if strings.ContainsAny(token, "-_") {
			codec = base64.RawURLEncoding
		}
		decoded, err := codec.DecodeString(token)
		if err != nil {
			continue
		}
		plain := decodeText(decoded)
		if !utf8.ValidString(plain) || strings.IndexByte(plain, 0) >= 0 {
			continue
		}
		line += strings.Count(source[offset:loc[0]], "\n")
		offset = loc[0]
		analyze(plain, line, "base64")
	}
}

var mediaTypes = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
	".ttf": "font/ttf", ".otf": "font/otf", ".woff": "font/woff", ".woff2": "font/woff2",
}
