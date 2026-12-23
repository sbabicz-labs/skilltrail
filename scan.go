package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxFile    = 2 << 20
	maxArchive = 16 << 20
	maxTotal   = 64 << 20
	maxEntries = 20000
	maxDepth   = 64
	maxResults = 1000
)

type scanner struct {
	report
	entries, bytes int
	stopped        bool
}

func scan(paths []string) report {
	s := scanner{report: report{Schema: 1, Version: version, Findings: []finding{}, Errors: []problem{}}}
	if len(paths) == 0 {
		s.problem("", "no installed skill directories found")
	}
	for _, name := range paths {
		if s.limit(name) {
			break
		}
		if name == "" || !utf8.ValidString(name) {
			s.problem(name, "invalid scan path")
			continue
		}
		before, errs := s.Files, len(s.Errors)
		s.target(filepath.Clean(name))
		if s.Files == before && len(s.Errors) == errs {
			s.problem(name, "no SKILL.md or .skill found")
		}
	}
	return s.report
}

func (s *scanner) stop(name, reason string) {
	s.problem(name, reason)
	s.stopped = true
}

func (s *scanner) limit(name string) bool {
	if !s.stopped && len(s.Errors)+len(s.Findings) >= maxResults {
		s.stop(name, "result limit reached")
	}
	return s.stopped
}

func manifest(name string) bool {
	return strings.EqualFold(path.Base(name), "SKILL.md")
}

func (s *scanner) target(name string) {
	info, err := os.Lstat(name)
	if err != nil {
		s.problem(name, "cannot access path")
		return
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		s.problem(name, "refusing a link or special file")
		return
	}
	dir := name
	if !info.IsDir() {
		dir = filepath.Dir(name)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		s.problem(name, "cannot open directory")
		return
	}
	defer root.Close()
	if info.IsDir() || manifest(filepath.Base(name)) {
		s.walk(root, dir, ".", false, 0)
	} else {
		s.file(root, filepath.Base(name), name, info)
	}
}

func (s *scanner) walk(root *os.Root, dir, rel string, inside bool, depth int) {
	full := filepath.Join(dir, rel)
	if depth > maxDepth {
		s.problem(full, "directory depth limit reached")
		return
	}
	d, err := root.Open(rel)
	if err != nil {
		s.problem(full, "cannot open directory")
		return
	}
	entries, err := d.ReadDir(maxEntries - s.entries + 1)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		s.problem(full, "cannot list directory")
		return
	}
	s.entries += len(entries)
	if s.entries > maxEntries {
		s.stop(full, "entry limit reached")
		return
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range entries {
		if manifest(e.Name()) {
			inside = true
			break
		}
	}
	for _, e := range entries {
		if s.limit(full) {
			return
		}
		if e.Name() == ".git" && e.IsDir() {
			continue
		}
		child := filepath.Join(rel, e.Name())
		name := filepath.Join(dir, child)
		switch {
		case !utf8.ValidString(e.Name()):
			s.problem(name, "invalid UTF-8 filename")
		case e.Type()&os.ModeSymlink != 0:
			s.problem(name, "symbolic link skipped")
		case e.IsDir():
			if manifest(e.Name()) {
				s.problem(name, "expected a regular manifest")
			} else {
				s.walk(root, dir, child, inside, depth+1)
			}
		case inside || strings.EqualFold(filepath.Ext(e.Name()), ".skill"):
			info, err := root.Lstat(child)
			if err != nil || !info.Mode().IsRegular() {
				s.problem(name, "unreadable or special file")
				continue
			}
			s.file(root, child, name, info)
		}
	}
}

func (s *scanner) file(root *os.Root, rel, name string, info fs.FileInfo) {
	f, err := root.Open(rel)
	if err != nil {
		s.problem(name, "cannot open file")
		return
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		s.problem(name, "file changed while opening")
		return
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".zip", ".skill":
		if current.Size() > maxArchive {
			s.problem(name, "archive exceeds 16 MiB")
			return
		}
		s.bytes += int(current.Size())
		if s.bytes > maxTotal {
			s.stop(name, "scan exceeds 64 MiB")
			return
		}
		s.archive(f, current.Size(), name)
	default:
		s.read(f, name)
	}
}

func (s *scanner) archive(src io.ReaderAt, size int64, name string) {
	z, err := zip.NewReader(src, size)
	if err != nil {
		s.problem(name, "cannot read ZIP archive")
		return
	}
	s.entries += len(z.File)
	if s.entries > maxEntries {
		s.stop(name, "entry limit reached")
		return
	}
	seen := make(map[string]bool)
	before := s.Skills
	for _, member := range z.File {
		if s.limit(name) {
			return
		}
		p := strings.TrimSuffix(member.Name, "/")
		key := strings.ToLower(p)
		if !fs.ValidPath(p) || p == "." || strings.ContainsAny(p, "\\:\x00") || seen[key] || strings.Count(p, "/") >= maxDepth || len(p) > 4096 {
			s.problem(name, "unsafe or duplicate ZIP entry")
			continue
		}
		seen[key] = true
		if member.FileInfo().IsDir() {
			continue
		}
		label := name + "!/" + p
		if !member.Mode().IsRegular() || strings.EqualFold(path.Ext(p), ".zip") || strings.EqualFold(path.Ext(p), ".skill") {
			s.problem(label, "link, special file or nested archive skipped")
			continue
		}
		if member.UncompressedSize64 > maxFile {
			s.problem(label, "file exceeds 2 MiB")
			continue
		}
		f, err := member.Open()
		if err != nil {
			s.problem(label, "cannot open ZIP entry")
			continue
		}
		s.read(f, label)
		f.Close()
	}
	if before == s.Skills && !s.stopped {
		s.problem(name, "no readable SKILL.md in archive")
	}
}

func (s *scanner) read(src io.Reader, name string) {
	data, err := io.ReadAll(io.LimitReader(src, maxFile+1))
	s.bytes += len(data)
	switch {
	case s.bytes > maxTotal:
		s.stop(name, "scan exceeds 64 MiB")
	case err != nil:
		s.problem(name, "cannot read complete file")
	case len(data) > maxFile:
		s.problem(name, "file exceeds 2 MiB")
	default:
		if manifest(filepath.ToSlash(name)) {
			s.Skills++
			if len(bytes.TrimSpace(data)) == 0 {
				s.problem(name, "empty manifest")
			}
		}
		s.Files++
		s.inspect(data, name)
	}
}
