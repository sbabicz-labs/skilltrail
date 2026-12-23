package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func fakeReleases(t *testing.T, body string, status int) *int {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	calls := 0
	http.DefaultTransport = testTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != releaseAPI || req.Method != "GET" || req.Body != nil ||
			req.Header.Get("Authorization") != "" || req.Header.Get("User-Agent") != "skilltrail" {
			t.Errorf("unexpected update request to %s", req.URL)
		}
		if status == 0 {
			return nil, errors.New("test offline")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://example.invalid/elsewhere"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return &calls
}

func TestReleaseCheck(t *testing.T) {
	for _, tc := range []struct {
		response      string
		status        int
		ok, available bool
	}{
		{`{"immutable":true,"tag_name":"v99.12.1"}`, 200, true, true},
		{`{"immutable":false,"tag_name":"v99.12.1"}`, 200, false, false},
		{`{"tag_name":"v99.12.1"}`, 200, false, false},
		{`{"immutable":true,"tag_name":"` + version + `"}`, 200, true, false},
		{`{"immutable":true,"tag_name":"v0.1.0"}`, 200, true, false},
		{`{"immutable":true,"tag_name":"v99.0.0-rc1"}`, 200, false, false},
		{`{"immutable":true,"tag_name":"v99.0.0","prerelease":true}`, 200, false, false},
		{`{"immutable":true,"tag_name":"v99.0.0","draft":true}`, 200, false, false},
		{`{"immutable":true,"tag_name":"v99.0.0\nalert"}`, 200, false, false},
		{`{"immutable":true,"tag_name":"v99.0.0","html_url":"https://example.invalid"}`, 200, true, true},
		{`{"immutable":true,"tag_name":"v99.0.0"}`, 302, false, false},
		{`{}`, 403, false, false},
		{`{}`, 0, false, false},
		{strings.Repeat(" ", 256<<10) + `{"immutable":true,"tag_name":"v99.0.0"}`, 200, false, false},
	} {
		calls := fakeReleases(t, tc.response, tc.status)
		code := 2
		if tc.ok {
			code = 0
		}
		data := cli(t, code, "update", "--check", "--json")
		var result struct {
			Available bool   `json:"update_available"`
			Version   string `json:"version"`
		}
		if err := json.Unmarshal([]byte(data), &result); err != nil || result.Available != tc.available || result.Version != version || strings.Contains(data, "example.invalid") || *calls != 1 {
			t.Fatalf("unexpected response %s", data)
		}
	}
}

func TestTerminalNotifications(t *testing.T) {
	home := t.TempDir()
	for _, key := range []string{"HOME", "LOCALAPPDATA", "XDG_CACHE_HOME"} {
		t.Setenv(key, home)
	}
	t.Setenv("SKILLTRAIL_NO_UPDATE_CHECK", "")
	t.Setenv("CI", "")
	calls := fakeReleases(t, `{"immutable":true,"tag_name":"v99.0.0"}`, 200)
	var out, stderr bytes.Buffer
	for _, args := range [][]string{{"--version"}, {"--version", "--json"}, {"--json", "testdata/ordinary"}, {"--offline", "testdata/ordinary"}} {
		if run(args, &out, &stderr, true) != 0 {
			t.Fatal(args)
		}
	}
	for _, key := range []string{"CI", "SKILLTRAIL_NO_UPDATE_CHECK"} {
		t.Setenv(key, "1")
		run([]string{"testdata/ordinary"}, &out, &stderr, true)
		t.Setenv(key, "")
	}
	cli(t, 0, "testdata/ordinary")
	if *calls != 0 {
		t.Fatal("unrequested update check")
	}
	for i := 0; i < 2; i++ {
		stderr.Reset()
		if run([]string{"testdata/review"}, &out, &stderr, true) != 1 || !strings.Contains(stderr.String(), releasePage+"v99.0.0") || *calls != 1 {
			t.Fatalf("update message or cache: %s (%d calls)", stderr.String(), *calls)
		}
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(filepath.Join(cache, "skilltrail", "latest"), past, past); err != nil {
		t.Fatal(err)
	}
	failed := fakeReleases(t, "", 0)
	for i := 0; i < 2; i++ {
		stderr.Reset()
		if run([]string{"testdata/ordinary"}, &out, &stderr, true) != 0 || stderr.Len() != 0 || *failed != 1 {
			t.Fatal("failed lookup affected scan")
		}
	}
}
