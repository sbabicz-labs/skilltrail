package main

import (
	"encoding/json"
	"errors"
	"fmt"
	goversion "go/version"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	releaseAPI  = "https://api.github.com/repos/sbabicz-labs/skilltrail/releases/latest"
	releasePage = "https://github.com/sbabicz-labs/skilltrail/releases/tag/"
)

var stable = rx(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func newer(latest string) bool {
	return stable.MatchString(latest) && goversion.Compare("go"+latest[1:], "go"+version[1:]) > 0
}

func latestVersion(timeout time.Duration) (string, error) {
	client := http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, releaseAPI, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "skilltrail")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	var release struct {
		Tag       string `json:"tag_name"`
		Immutable bool   `json:"immutable"`
		Draft     bool   `json:"draft"`
		Pre       bool   `json:"prerelease"`
	}
	const maxResponse = 256 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || json.Unmarshal(data, &release) != nil ||
		!release.Immutable || release.Draft || release.Pre || !stable.MatchString(release.Tag) {
		return "", errors.New("invalid GitHub release")
	}
	return release.Tag, nil
}

func printUpdate(out io.Writer, tag string) {
	fmt.Fprintf(out, "skilltrail %s is available (installed %s)\n%s%s\n", tag, version, releasePage, tag)
}

func checkUpdate(out, stderr io.Writer, machine bool) int {
	tag, err := latestVersion(5 * time.Second)
	if err != nil {
		const msg = "Could not confirm the latest stable release on GitHub."
		if machine {
			writeJSON(out, map[string]string{"version": version, "error": msg})
		} else {
			fmt.Fprintln(stderr, msg)
		}
		return 2
	}
	if machine {
		return writeJSON(out, map[string]any{"version": version, "latest": tag, "update_available": newer(tag), "url": releasePage + tag})
	}
	if newer(tag) {
		printUpdate(out, tag)
	} else {
		fmt.Fprintln(out, "skilltrail", version, "· no newer stable release")
	}
	return 0
}

func notifyUpdate(out io.Writer) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return
	}
	dir = filepath.Join(dir, "skilltrail")
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	cache := filepath.Join(dir, "latest")
	if info, err := os.Lstat(cache); err == nil {
		if !info.Mode().IsRegular() {
			return
		}
		if time.Since(info.ModTime()) < 24*time.Hour && info.Size() < 64 {
			if data, err := os.ReadFile(cache); err == nil {
				if tag := strings.TrimSpace(string(data)); newer(tag) {
					printUpdate(out, tag)
				}
			}
			return
		}
	}
	tag, _ := latestVersion(1500 * time.Millisecond)
	if newer(tag) {
		printUpdate(out, tag)
	}
	// Cache failures too, so an offline terminal does not wait on every scan.
	f, err := os.CreateTemp(dir, "latest-*")
	if err != nil {
		return
	}
	_, err = f.WriteString(tag)
	if f.Close() != nil || err != nil || os.Rename(f.Name(), cache) != nil {
		os.Remove(f.Name())
	}
}
