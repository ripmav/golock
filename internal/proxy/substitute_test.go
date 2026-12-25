package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	testPH1 = "golock_placeholder_API_KEY_ab12cd34"
	testPH2 = "golock_placeholder_API_SECRET_ef56gh78"
	testPH3 = "golock_placeholder_OTHER_9a0b1c2d"
)

func testMutator(targets ...Target) *RequestMutator {
	if len(targets) == 0 {
		targets = []Target{{Kind: TargetHeaderAll}}
	}
	return NewRequestMutator(map[string]string{
		testPH1: "REAL-VALUE-1",
		testPH2: "REAL-VALUE-2",
		testPH3: "REAL-VALUE-3",
	}, targets)
}

func TestReplaceKnown(t *testing.T) {
	t.Parallel()
	ordered := []string{testPH1, testPH2}
	secrets := map[string]string{testPH1: "R1", testPH2: "R2"}
	tests := []struct {
		name     string
		in       string
		want     string
		conflict bool
	}{
		{"no placeholder", "hello world", "hello world", false},
		{"single", "Bearer " + testPH1, "Bearer R1", false},
		{"repeated same", testPH1 + "/" + testPH1, "R1/R1", false},
		{"two distinct", testPH1 + " " + testPH2, "", true},
		{"substring placeholder", "x" + testPH1 + "y", "xR1y", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, _, conflict := replaceKnown(ordered, secrets, tc.in)
			if conflict != tc.conflict {
				t.Fatalf("conflict = %v, want %v", conflict, tc.conflict)
			}
			if !tc.conflict && got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	// Longest-first: a placeholder containing another one matches whole.
	ordered2 := []string{"abcdef", "abc"}
	secrets2 := map[string]string{"abcdef": "LONG", "abc": "SHORT"}
	got, found, conflict := replaceKnown(ordered2, secrets2, "abcdef")
	if conflict || got != "LONG" || len(found) != 1 || found[0] != "abcdef" {
		t.Errorf("got %q %v %v", got, found, conflict)
	}
}

func TestApplyHeaders(t *testing.T) {
	t.Parallel()
	t.Run("default header target substitutes", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/x", nil)
		req.Header.Set("Authorization", "Bearer "+testPH1)
		if err := testMutator().Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if got := req.Header.Get("Authorization"); got != "Bearer REAL-VALUE-1" {
			t.Errorf("Authorization = %q", got)
		}
	})
	t.Run("never-substitute headers pass through", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/x", nil)
		req.Header.Set("Cookie", "session="+testPH1)
		req.Header.Set("X-Forwarded-For", testPH1)
		req.Header.Set("Proxy-Authorization", "Bearer "+testPH1)
		req.Header.Set("Connection", testPH1)
		if err := testMutator().Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		for _, name := range []string{"Cookie", "X-Forwarded-For", "Proxy-Authorization", "Connection"} {
			if !strings.Contains(req.Header.Get(name), testPH1) {
				t.Errorf("%s was substituted: %q", name, req.Header.Get(name))
			}
		}
	})
	t.Run("named header target", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/x", nil)
		req.Header.Set("X-Key", testPH1)
		req.Header.Set("Authorization", "Bearer "+testPH2)
		m := testMutator(Target{Kind: TargetHeaderNamed, Name: "x-key"})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if got := req.Header.Get("X-Key"); got != "REAL-VALUE-1" {
			t.Errorf("X-Key = %q, want substituted", got)
		}
		if got := req.Header.Get("Authorization"); !strings.Contains(got, testPH2) {
			t.Errorf("Authorization = %q, want untouched", got)
		}
	})
	t.Run("conflict in one header is refused", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/x", nil)
		req.Header.Set("X-Multi", testPH1+"|"+testPH2)
		err := testMutator().Apply(req, DefaultBodyLimit)
		if !errors.Is(err, ErrTargetConflict) {
			t.Fatalf("err = %v, want ErrTargetConflict", err)
		}
	})
	t.Run("no known placeholder leaves the request alone", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/x", nil)
		req.Header.Set("Authorization", "Bearer something-else")
		if err := testMutator().Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if got := req.Header.Get("Authorization"); got != "Bearer something-else" {
			t.Errorf("Authorization = %q", got)
		}
	})
}

func TestApplyPathAndQuery(t *testing.T) {
	t.Parallel()
	t.Run("path target", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/v1/"+testPH1+"/data", nil)
		m := testMutator(Target{Kind: TargetPath})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if got := req.URL.Path; got != "/v1/REAL-VALUE-1/data" {
			t.Errorf("path = %q", got)
		}
	})
	t.Run("path conflict refused", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("GET", "https://api.example.com/"+testPH1+"/"+testPH2, nil)
		m := testMutator(Target{Kind: TargetPath})
		if err := m.Apply(req, DefaultBodyLimit); !errors.Is(err, ErrTargetConflict) {
			t.Errorf("err = %v, want conflict", err)
		}
	})
	t.Run("query all", func(t *testing.T) {
		t.Parallel()
		u, _ := url.Parse("https://api.example.com/v1/x?token=" + testPH1 + "&other=keep")
		req := &http.Request{URL: u, Header: http.Header{}}
		m := testMutator(Target{Kind: TargetQueryAll})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		q := req.URL.Query()
		if q.Get("token") != "REAL-VALUE-1" {
			t.Errorf("token = %q", q.Get("token"))
		}
		if q.Get("other") != "keep" {
			t.Errorf("other = %q", q.Get("other"))
		}
	})
	t.Run("query named", func(t *testing.T) {
		t.Parallel()
		u, _ := url.Parse("https://api.example.com/v1/x?token=" + testPH1 + "&other=" + testPH2)
		req := &http.Request{URL: u, Header: http.Header{}}
		m := testMutator(Target{Kind: TargetQueryNamed, Name: "token"})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		q := req.URL.Query()
		if q.Get("token") != "REAL-VALUE-1" {
			t.Errorf("token = %q", q.Get("token"))
		}
		if !strings.Contains(q.Get("other"), testPH2) {
			t.Errorf("other = %q, want untouched", q.Get("other"))
		}
	})
}

func TestApplyBody(t *testing.T) {
	t.Parallel()
	t.Run("body all substring", func(t *testing.T) {
		t.Parallel()
		body := `{"greeting":"hello ","key":"` + testPH1 + `"}`
		req, _ := http.NewRequest("POST", "https://api.example.com/v1/x", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		m := testMutator(Target{Kind: TargetBodyAll})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		got, _ := io.ReadAll(req.Body)
		if !strings.Contains(string(got), "REAL-VALUE-1") || strings.Contains(string(got), testPH1) {
			t.Errorf("body = %q", got)
		}
		if req.ContentLength != int64(len(got)) {
			t.Errorf("ContentLength = %d, want %d", req.ContentLength, len(got))
		}
	})
	t.Run("body json path", func(t *testing.T) {
		t.Parallel()
		body := `{"auth":{"token":"` + testPH1 + `","keep":"x"},"other":"` + testPH2 + `"}`
		req, _ := http.NewRequest("POST", "https://api.example.com/v1/x", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		m := testMutator(Target{Kind: TargetBodyPath, Name: "auth.token"})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		got, _ := io.ReadAll(req.Body)
		if !strings.Contains(string(got), "REAL-VALUE-1") {
			t.Errorf("body = %q, want substituted", got)
		}
		if !strings.Contains(string(got), testPH2) {
			t.Errorf("body = %q, want other path untouched", got)
		}
	})
	t.Run("body path missing is skipped", func(t *testing.T) {
		t.Parallel()
		body := `{"auth":{"other":"x"}}`
		req, _ := http.NewRequest("POST", "https://api.example.com/v1/x", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		m := testMutator(Target{Kind: TargetBodyPath, Name: "auth.token"})
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		got, _ := io.ReadAll(req.Body)
		if !bytes.Equal(got, []byte(body)) {
			t.Errorf("body = %q, want untouched", got)
		}
	})
	t.Run("oversized body skips substitution", func(t *testing.T) {
		t.Parallel()
		big := strings.Repeat("x", 2048) + testPH1
		req, _ := http.NewRequest("POST", "https://api.example.com/v1/x", strings.NewReader(big))
		m := testMutator(Target{Kind: TargetBodyAll})
		if err := m.Apply(req, 1024); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		got, _ := io.ReadAll(req.Body)
		if !strings.Contains(string(got), testPH1) {
			t.Errorf("body substitution happened despite the limit")
		}
		if !bytes.Equal(got, []byte(big)) {
			t.Errorf("body was modified despite the limit")
		}
	})
	t.Run("no body target leaves the body untouched", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequest("POST", "https://api.example.com/v1/x", strings.NewReader(`{"k":"`+testPH1+`"}`))
		m := testMutator() // header-only target
		if err := m.Apply(req, DefaultBodyLimit); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		got, _ := io.ReadAll(req.Body)
		if !strings.Contains(string(got), testPH1) {
			t.Errorf("body was touched without a body target: %q", got)
		}
	})
}

func TestScrubBody(t *testing.T) {
	t.Parallel()
	secretToPh := map[string]string{"REAL-VALUE-1": testPH1, "REAL-VALUE-2": testPH2}
	ordered := []string{"REAL-VALUE-1", "REAL-VALUE-2"}
	got := ScrubBody(ordered, secretToPh, []byte(`{"token":"REAL-VALUE-1","other":"plain"}`))
	if !bytes.Contains(got, []byte(testPH1)) || bytes.Contains(got, []byte("REAL-VALUE-1")) {
		t.Errorf("scrubbed body = %q", got)
	}
	if !bytes.Contains(got, []byte("plain")) {
		t.Errorf("scrubbed body lost content: %q", got)
	}
}

func TestIsNeverSubstitute(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Cookie", "HOST", "x-forwarded-for", "X-Forwarded-Proto", "Proxy-Authorization", "proxy-connection", "Connection", "Transfer-Encoding", "Content-Length", "TE", "Trailer", "Upgrade", "Keep-Alive"} {
		if !IsNeverSubstitute(name) {
			t.Errorf("IsNeverSubstitute(%q) = false", name)
		}
	}
	for _, name := range []string{"Authorization", "X-Api-Key", "User-Agent", "Accept"} {
		if IsNeverSubstitute(name) {
			t.Errorf("IsNeverSubstitute(%q) = true", name)
		}
	}
}
