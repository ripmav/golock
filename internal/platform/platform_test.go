package platform

import (
	"os"
	"runtime"
	"slices"
	"testing"
)

// WP E12S3 tests: the full §4.9 platform matrix (detection + per-platform
// env mapping), the GOLOCK_ENV priority chain, the GOLOCK_* builtin
// values and the detection-env surface. The detection tests inject a
// fixed environment lookup (no host-env dependence); TestDetectWithOSLookup
// additionally verifies the os.LookupEnv path with t.Setenv isolation.

// lookupFromMap returns an EnvLookup over the given environment.
func lookupFromMap(env map[string]string) EnvLookup {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

// clearHostEnv isolates the detection from the host environment: every
// detection variable is set to "" for the duration of the test.
func clearHostEnv(t *testing.T) {
	t.Helper()
	for _, name := range DetectionEnvs() {
		t.Setenv(name, "")
	}
}

// TestDetectPlatformMatrix covers acceptance criterion A1: every §4.9
// platform (and dev sandbox) is detected by its marker with the
// canonical E2S3 name and the right IsCI; sandboxes are platforms but
// not CI. The local case detects nothing.
func TestDetectPlatformMatrix(t *testing.T) {
	tests := []struct {
		name         string
		env          map[string]string
		wantPlatform string
		wantIsCI     bool
	}{
		{name: "local", env: nil, wantPlatform: "", wantIsCI: false},
		{name: "local empty env", env: map[string]string{}, wantPlatform: "", wantIsCI: false},
		{name: "github actions", env: map[string]string{"GITHUB_ACTIONS": "true"}, wantPlatform: "github-actions", wantIsCI: true},
		{name: "gitlab ci", env: map[string]string{"GITLAB_CI": "true"}, wantPlatform: "gitlab-ci", wantIsCI: true},
		{name: "vercel", env: map[string]string{"VERCEL": "1"}, wantPlatform: "vercel", wantIsCI: true},
		{name: "netlify", env: map[string]string{"NETLIFY": "true"}, wantPlatform: "netlify", wantIsCI: true},
		{name: "cloudflare pages", env: map[string]string{"CF_PAGES": "1"}, wantPlatform: "cloudflare-pages", wantIsCI: true},
		{name: "aws codebuild", env: map[string]string{"CODEBUILD_BUILD_ID": "proj:abc"}, wantPlatform: "aws-codebuild", wantIsCI: true},
		{name: "azure pipelines", env: map[string]string{"TF_BUILD": "True"}, wantPlatform: "azure-pipelines", wantIsCI: true},
		{name: "bitbucket", env: map[string]string{"BITBUCKET_BUILD_NUMBER": "42"}, wantPlatform: "bitbucket", wantIsCI: true},
		{name: "buildkite", env: map[string]string{"BUILDKITE": "true"}, wantPlatform: "buildkite", wantIsCI: true},
		{name: "circleci", env: map[string]string{"CIRCLECI": "true"}, wantPlatform: "circleci", wantIsCI: true},
		{name: "jenkins via JENKINS_URL", env: map[string]string{"JENKINS_URL": "http://jenkins/"}, wantPlatform: "jenkins", wantIsCI: true},
		{name: "jenkins via JENKINS_HOME", env: map[string]string{"JENKINS_HOME": "/var/jenkins"}, wantPlatform: "jenkins", wantIsCI: true},
		{name: "railway", env: map[string]string{"RAILWAY_ENVIRONMENT": "prod"}, wantPlatform: "railway", wantIsCI: true},
		{name: "render", env: map[string]string{"RENDER": "true"}, wantPlatform: "render", wantIsCI: true},
		{name: "travis", env: map[string]string{"TRAVIS": "true"}, wantPlatform: "travis", wantIsCI: true},
		{name: "google cloud run", env: map[string]string{"K_SERVICE": "svc"}, wantPlatform: "google-cloud-run", wantIsCI: true},
		{name: "deno deploy", env: map[string]string{"DENO_DEPLOYMENT_ID": "abc"}, wantPlatform: "deno-deploy", wantIsCI: true},
		{name: "fly", env: map[string]string{"FLY_APP_NAME": "app"}, wantPlatform: "fly", wantIsCI: true},
		{name: "codespaces sandbox", env: map[string]string{"CODESPACES": "true"}, wantPlatform: "codespaces", wantIsCI: false},
		{name: "gitpod sandbox", env: map[string]string{"GITPOD_WORKSPACE_ID": "ws"}, wantPlatform: "gitpod", wantIsCI: false},
		{name: "replit sandbox", env: map[string]string{"REPL_ID": "r"}, wantPlatform: "replit", wantIsCI: false},
		{name: "codesandbox sandbox", env: map[string]string{"CODESANDBOX_SSE": "1"}, wantPlatform: "codesandbox", wantIsCI: false},
		{
			name: "CI marker wins over sandbox marker",
			env:  map[string]string{"GITHUB_ACTIONS": "true", "CODESPACES": "true"},
			// E2S3 order kept: CI markers are checked first.
			wantPlatform: "github-actions", wantIsCI: true,
		},
		{
			name:         "blank marker does not detect",
			env:          map[string]string{"GITHUB_ACTIONS": "  ", "TRAVIS": ""},
			wantPlatform: "", wantIsCI: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := Detect(lookupFromMap(tt.env))
			if info.Platform != tt.wantPlatform || info.IsCI != tt.wantIsCI {
				t.Errorf("Detect() = {platform:%q isCI:%v}, want {platform:%q isCI:%v}",
					info.Platform, info.IsCI, tt.wantPlatform, tt.wantIsCI)
			}
		})
	}
}

// TestDetectPlatformValues covers the per-platform env mapping of A1:
// marker + metadata variables → Branch/PRNumber/CommitSHA/BuildURL/Repo.
func TestDetectPlatformValues(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want Info
	}{
		{
			name: "github actions branch push",
			env: map[string]string{
				"GITHUB_ACTIONS":    "true",
				"GITHUB_REF":        "refs/heads/main",
				"GITHUB_SHA":        "0123456789abcdef0123456789abcdef01234567",
				"GITHUB_REPOSITORY": "ripmav/golock",
				"GITHUB_SERVER_URL": "https://github.com",
				"GITHUB_RUN_ID":     "123",
			},
			want: Info{
				Platform: "github-actions", IsCI: true,
				Branch: "main", CommitSHA: "0123456789abcdef0123456789abcdef01234567",
				BuildURL: "https://github.com/ripmav/golock/actions/runs/123", Repo: "ripmav/golock",
				Env: "production",
			},
		},
		{
			name: "github actions pull request",
			env: map[string]string{
				"GITHUB_ACTIONS":  "true",
				"GITHUB_REF":      "refs/pull/42/merge",
				"GITHUB_HEAD_REF": "feature-x",
				"GITHUB_SHA":      "abc",
			},
			want: Info{
				Platform: "github-actions", IsCI: true,
				Branch: "feature-x", PRNumber: "42", CommitSHA: "abc",
				Env: "preview",
			},
		},
		{
			name: "github actions build URL needs all parts",
			env:  map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com"},
			// No GITHUB_REF → no branch → tier 4 CI fallback; the build
			// URL stays empty because GITHUB_REPOSITORY/RUN_ID are absent.
			want: Info{Platform: "github-actions", IsCI: true, Env: "preview"},
		},
		{
			name: "gitlab ci push pipeline",
			env: map[string]string{
				"GITLAB_CI":        "true",
				"CI_COMMIT_BRANCH": "develop",
				"CI_COMMIT_SHA":    "sha123",
				"CI_PIPELINE_URL":  "https://gitlab.com/x/y/-/pipelines/1",
				"CI_PROJECT_URL":   "https://gitlab.com/x/y",
			},
			want: Info{
				Platform: "gitlab-ci", IsCI: true,
				Branch: "develop", CommitSHA: "sha123",
				BuildURL: "https://gitlab.com/x/y/-/pipelines/1", Repo: "https://gitlab.com/x/y",
				Env: "staging",
			},
		},
		{
			name: "gitlab ci merge request pipeline",
			env: map[string]string{
				"GITLAB_CI":                           "true",
				"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "main",
				"CI_MERGE_REQUEST_IID":                "7",
			},
			want: Info{
				Platform: "gitlab-ci", IsCI: true,
				Branch: "main", PRNumber: "7",
				Env: "production",
			},
		},
		{
			name: "vercel production",
			env: map[string]string{
				"VERCEL":                     "1",
				"VERCEL_ENV":                 "production",
				"VERCEL_GIT_COMMIT_REF":      "main",
				"VERCEL_GIT_PULL_REQUEST_ID": "9",
				"VERCEL_GIT_COMMIT_SHA":      "vsha",
				"VERCEL_GIT_REPO_SLUG":       "golock",
			},
			want: Info{
				Platform: "vercel", IsCI: true,
				Branch: "main", PRNumber: "9", CommitSHA: "vsha", Repo: "golock",
				Env: "production",
			},
		},
		{
			name: "netlify deploy preview",
			env: map[string]string{
				"NETLIFY":        "true",
				"CONTEXT":        "deploy-preview",
				"HEAD":           "feature-y",
				"REVIEW_ID":      "12",
				"COMMIT_REF":     "nsha",
				"REPOSITORY_URL": "https://github.com/x/y",
			},
			want: Info{
				Platform: "netlify", IsCI: true,
				Branch: "feature-y", PRNumber: "12", CommitSHA: "nsha",
				Repo: "https://github.com/x/y",
				Env:  "preview",
			},
		},
		{
			name: "netlify branch deploy falls back to BRANCH",
			env: map[string]string{
				"NETLIFY": "true",
				"BRANCH":  "main",
			},
			want: Info{
				Platform: "netlify", IsCI: true,
				Branch: "main",
				Env:    "production",
			},
		},
		{
			name: "cloudflare pages",
			env: map[string]string{
				"CF_PAGES":            "1",
				"CF_PAGES_BRANCH":     "main",
				"CF_PAGES_COMMIT_SHA": "cfsha",
			},
			want: Info{
				Platform: "cloudflare-pages", IsCI: true,
				Branch: "main", CommitSHA: "cfsha",
				Env: "production",
			},
		},
		{
			name: "aws codebuild webhook build",
			env: map[string]string{
				"CODEBUILD_BUILD_ID":                "proj:1",
				"CODEBUILD_WEBHOOK_HEAD_REF":        "refs/heads/main",
				"CODEBUILD_RESOLVED_SOURCE_VERSION": "cbsha",
				"CODEBUILD_BUILD_URL":               "https://codebuild.aws/us-east-1:1",
				"CODEBUILD_SOURCE_REPO_URL":         "https://git-codecommit.us-east-1.amazonaws.com/v1/repos/x",
			},
			want: Info{
				Platform: "aws-codebuild", IsCI: true,
				Branch: "main", CommitSHA: "cbsha",
				BuildURL: "https://codebuild.aws/us-east-1:1",
				Repo:     "https://git-codecommit.us-east-1.amazonaws.com/v1/repos/x",
				Env:      "production",
			},
		},
		{
			name: "azure pipelines pull request",
			env: map[string]string{
				"TF_BUILD":                             "True",
				"SYSTEM_PULLREQUEST_SOURCEBRANCH":      "refs/heads/feature-z",
				"SYSTEM_PULLREQUEST_PULLREQUESTNUMBER": "5",
				"BUILD_SOURCEVERSION":                  "azsha",
				"BUILD_BUILDURI":                       "https://dev.azure.com/x/y/_build/results?buildId=5",
				"BUILD_REPOSITORY_URI":                 "https://dev.azure.com/x/y/_git/repo",
			},
			want: Info{
				Platform: "azure-pipelines", IsCI: true,
				Branch: "feature-z", PRNumber: "5", CommitSHA: "azsha",
				BuildURL: "https://dev.azure.com/x/y/_build/results?buildId=5",
				Repo:     "https://dev.azure.com/x/y/_git/repo",
				Env:      "preview",
			},
		},
		{
			name: "azure pipelines push pipeline",
			env: map[string]string{
				"TF_BUILD":           "True",
				"BUILD_SOURCEBRANCH": "refs/heads/main",
			},
			want: Info{
				Platform: "azure-pipelines", IsCI: true,
				Branch: "main",
				Env:    "production",
			},
		},
		{
			name: "bitbucket",
			env: map[string]string{
				"BITBUCKET_BUILD_NUMBER":   "42",
				"BITBUCKET_BRANCH":         "main",
				"BITBUCKET_PR_ID":          "5",
				"BITBUCKET_COMMIT":         "bbsha",
				"BITBUCKET_REPO_FULL_NAME": "workspace/repo",
			},
			want: Info{
				Platform: "bitbucket", IsCI: true,
				Branch: "main", PRNumber: "5", CommitSHA: "bbsha",
				Repo: "workspace/repo",
				Env:  "production",
			},
		},
		{
			name: "buildkite non-PR build",
			env: map[string]string{
				"BUILDKITE":              "true",
				"BUILDKITE_BRANCH":       "main",
				"BUILDKITE_PULL_REQUEST": "false",
				"BUILDKITE_COMMIT":       "bksha",
				"BUILDKITE_BUILD_URL":    "https://buildkite.com/x/y/builds/1",
				"BUILDKITE_REPO":         "git@github.com:x/y.git",
			},
			want: Info{
				Platform: "buildkite", IsCI: true,
				Branch: "main", CommitSHA: "bksha",
				BuildURL: "https://buildkite.com/x/y/builds/1", Repo: "git@github.com:x/y.git",
				Env: "production",
			},
		},
		{
			name: "buildkite PR build",
			env: map[string]string{
				"BUILDKITE":              "true",
				"BUILDKITE_PULL_REQUEST": "42",
			},
			want: Info{
				Platform: "buildkite", IsCI: true,
				PRNumber: "42",
				Env:      "preview",
			},
		},
		{
			name: "circleci",
			env: map[string]string{
				"CIRCLECI":              "true",
				"CIRCLE_BRANCH":         "main",
				"CIRCLE_PR_NUMBER":      "3",
				"CIRCLE_SHA1":           "cisha",
				"CIRCLE_BUILD_URL":      "https://app.circleci.com/pipelines/1",
				"CIRCLE_REPOSITORY_URL": "https://github.com/x/y",
			},
			want: Info{
				Platform: "circleci", IsCI: true,
				Branch: "main", PRNumber: "3", CommitSHA: "cisha",
				BuildURL: "https://app.circleci.com/pipelines/1", Repo: "https://github.com/x/y",
				Env: "production",
			},
		},
		{
			name: "jenkins multibranch",
			env: map[string]string{
				"JENKINS_URL": "http://jenkins/",
				"BRANCH_NAME": "main",
				"CHANGE_ID":   "8",
				"GIT_COMMIT":  "jsha",
				"BUILD_URL":   "http://jenkins/job/x/8/",
			},
			want: Info{
				Platform: "jenkins", IsCI: true,
				Branch: "main", PRNumber: "8", CommitSHA: "jsha",
				BuildURL: "http://jenkins/job/x/8/",
				Env:      "production",
			},
		},
		{
			name: "jenkins git plugin branch",
			env: map[string]string{
				"JENKINS_HOME": "/var/jenkins",
				"GIT_BRANCH":   "origin/develop",
			},
			want: Info{
				Platform: "jenkins", IsCI: true,
				Branch: "develop",
				Env:    "staging",
			},
		},
		{
			name: "travis pull request",
			env: map[string]string{
				"TRAVIS":                     "true",
				"TRAVIS_PULL_REQUEST_BRANCH": "feature-w",
				"TRAVIS_BRANCH":              "main",
				"TRAVIS_PULL_REQUEST":        "11",
				"TRAVIS_COMMIT":              "tsha",
				"TRAVIS_BUILD_WEB_URL":       "https://app.travis-ci.com/x/y/1",
				"TRAVIS_REPO_SLUG":           "x/y",
			},
			want: Info{
				Platform: "travis", IsCI: true,
				Branch: "feature-w", PRNumber: "11", CommitSHA: "tsha",
				BuildURL: "https://app.travis-ci.com/x/y/1", Repo: "x/y",
				Env: "preview",
			},
		},
		{
			name: "travis push build",
			env: map[string]string{
				"TRAVIS":              "true",
				"TRAVIS_BRANCH":       "master",
				"TRAVIS_PULL_REQUEST": "false",
			},
			want: Info{
				Platform: "travis", IsCI: true,
				Branch: "master",
				Env:    "production",
			},
		},
		{
			name: "render",
			env: map[string]string{
				"RENDER":               "true",
				"RENDER_GIT_BRANCH":    "main",
				"RENDER_GIT_COMMIT":    "rsha",
				"RENDER_GIT_REPO_SLUG": "svc",
			},
			want: Info{
				Platform: "render", IsCI: true,
				Branch: "main", CommitSHA: "rsha", Repo: "svc",
				Env: "production",
			},
		},
		{
			name: "platforms without metadata provide none",
			env: map[string]string{
				"RAILWAY_ENVIRONMENT": "prod",
				"K_SERVICE":           "svc",
				"DENO_DEPLOYMENT_ID":  "abc",
				"FLY_APP_NAME":        "app",
				"CODESPACES":          "true",
				"GITPOD_WORKSPACE_ID": "ws",
				"REPL_ID":             "r",
				"CODESANDBOX_SSE":     "1",
			},
			// railway wins (CI before sandboxes); no metadata anywhere.
			want: Info{
				Platform: "railway", IsCI: true,
				Env: "preview",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Detect(lookupFromMap(tt.env))
			if got.Platform != tt.want.Platform || got.IsCI != tt.want.IsCI ||
				got.Branch != tt.want.Branch || got.PRNumber != tt.want.PRNumber ||
				got.CommitSHA != tt.want.CommitSHA || got.BuildURL != tt.want.BuildURL ||
				got.Repo != tt.want.Repo || got.Env != tt.want.Env {
				t.Errorf("Detect() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestDetectEnvChain covers acceptance criterion A2: the GOLOCK_ENV
// priority chain tiers 2–5 (tier 1, the explicit process.env
// GOLOCK_ENV, is the callers' top layer and is covered by the load
// e2e test TestGolockEnvFlagEndToEnd and the resolve builtin tests).
func TestDetectEnvChain(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		// Tier 5: local / sandbox.
		{name: "local is development", env: nil, want: "development"},
		{name: "sandbox is development (gitpod)", env: map[string]string{"GITPOD_WORKSPACE_ID": "x"}, want: "development"},
		{name: "sandbox is development (codesandbox)", env: map[string]string{"CODESANDBOX_SSE": "1"}, want: "development"},
		// Tier 4: CI fallback.
		{name: "CI without branch falls back to preview", env: map[string]string{"CIRCLECI": "true"}, want: "preview"},
		{name: "CI without metadata falls back to preview", env: map[string]string{"K_SERVICE": "svc"}, want: "preview"},
		// Tier 2: platform env mapping (vercel).
		{name: "vercel production", env: map[string]string{"VERCEL": "1", "VERCEL_ENV": "production"}, want: "production"},
		{name: "vercel preview", env: map[string]string{"VERCEL": "1", "VERCEL_ENV": "preview"}, want: "preview"},
		{name: "vercel development", env: map[string]string{"VERCEL": "1", "VERCEL_ENV": "development"}, want: "development"},
		{
			name: "vercel unmappable VERCEL_ENV falls through to branch inference",
			env:  map[string]string{"VERCEL": "1", "VERCEL_ENV": "custom", "VERCEL_GIT_COMMIT_REF": "main"},
			want: "production",
		},
		// Tier 2: platform env mapping (netlify).
		{name: "netlify production context", env: map[string]string{"NETLIFY": "true", "CONTEXT": "production"}, want: "production"},
		{name: "netlify deploy-preview context", env: map[string]string{"NETLIFY": "true", "CONTEXT": "deploy-preview"}, want: "preview"},
		{name: "netlify branch-deploy context", env: map[string]string{"NETLIFY": "true", "CONTEXT": "branch-deploy"}, want: "preview"},
		{name: "netlify dev context", env: map[string]string{"NETLIFY": "true", "CONTEXT": "dev"}, want: "development"},
		{
			name: "NETLIFY_CONTEXT wins over CONTEXT",
			env:  map[string]string{"NETLIFY": "true", "NETLIFY_CONTEXT": "production", "CONTEXT": "deploy-preview"},
			want: "production",
		},
		{
			name: "netlify context applies only when netlify is detected",
			// CONTEXT without the NETLIFY marker: not a netlify build —
			// tier 2 is gated on the detected platform; local fallback.
			env:  map[string]string{"CONTEXT": "production"},
			want: "development",
		},
		// Tier 3: branch inference in CI (the open-mapping table).
		{name: "github main is production", env: map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/heads/main"}, want: "production"},
		{name: "github master is production", env: map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/heads/master"}, want: "production"},
		{name: "github MAIN is production (case-insensitive)", env: map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/heads/Main"}, want: "production"},
		{name: "github develop is staging", env: map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/heads/develop"}, want: "staging"},
		{name: "github development is staging", env: map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/heads/development"}, want: "staging"},
		{name: "github feature branch is preview", env: map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/heads/feature-x"}, want: "preview"},
		{
			name: "gitlab MR source branch inference",
			env:  map[string]string{"GITLAB_CI": "true", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "main"},
			want: "production",
		},
		// Tier 2 beats tier 3.
		{
			name: "vercel platform env beats branch inference",
			env:  map[string]string{"VERCEL": "1", "VERCEL_ENV": "preview", "VERCEL_GIT_COMMIT_REF": "main"},
			want: "preview",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Detect(lookupFromMap(tt.env)).Env; got != tt.want {
				t.Errorf("Detect().Env = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestDetectWithOSLookup verifies the os.LookupEnv path with t.Setenv
// isolation (the load/resolve wiring uses the real process env).
func TestDetectWithOSLookup(t *testing.T) {
	clearHostEnv(t)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_SHA", "0123456789abcdef")
	info := Detect(os.LookupEnv)
	if info.Platform != "github-actions" || !info.IsCI || info.Branch != "main" || info.Env != "production" {
		t.Errorf("Detect(os.LookupEnv) = %+v, want github-actions/main/production", info)
	}
}

// TestDetectNilLookup: a nil lookup behaves as a local environment.
func TestDetectNilLookup(t *testing.T) {
	info := Detect(nil)
	if info.Platform != "" || info.IsCI || info.Env != "development" {
		t.Errorf("Detect(nil) = %+v, want local development", info)
	}
}

// TestIsBuiltinName covers the builtin reference set (A3): the ten
// GOLOCK_* names are builtins; GOLOCK_RUNTIME (JS-specific, out of
// scope), unknown GOLOCK_* names and the reserved _GOLOCK_* namespace
// are not.
func TestIsBuiltinName(t *testing.T) {
	yes := []string{
		"GOLOCK_ENV", "GOLOCK_IS_CI", "GOLOCK_BRANCH", "GOLOCK_PR_NUMBER",
		"GOLOCK_COMMIT_SHA", "GOLOCK_COMMIT_SHA_SHORT", "GOLOCK_PLATFORM",
		"GOLOCK_BUILD_URL", "GOLOCK_REPO", "GOLOCK_OS",
	}
	for _, name := range yes {
		if !IsBuiltinName(name) {
			t.Errorf("IsBuiltinName(%q) = false, want true", name)
		}
	}
	no := []string{
		"GOLOCK_RUNTIME", // JS-specific — deliberately not a builtin (§4.9).
		"GOLOCK_FOO", "GOLOCK_ENV_KEY", "", "_GOLOCK_FOO", "__GOLOCK_ENV",
		"GOLOCX_K_ENV", "golock_env",
	}
	for _, name := range no {
		if IsBuiltinName(name) {
			t.Errorf("IsBuiltinName(%q) = true, want false", name)
		}
	}
}

// TestInfoBuiltinCI checks the builtin values on a CI detection.
func TestInfoBuiltinCI(t *testing.T) {
	info := Detect(lookupFromMap(map[string]string{
		"GITHUB_ACTIONS":    "true",
		"GITHUB_REF":        "refs/heads/main",
		"GITHUB_SHA":        "0123456789abcdef0123456789abcdef01234567",
		"GITHUB_REPOSITORY": "ripmav/golock",
	}))
	tests := []struct {
		name string
		want string
	}{
		{"GOLOCK_ENV", "production"},
		{"GOLOCK_IS_CI", "true"},
		{"GOLOCK_BRANCH", "main"},
		{"GOLOCK_PR_NUMBER", ""},
		{"GOLOCK_COMMIT_SHA", "0123456789abcdef0123456789abcdef01234567"},
		{"GOLOCK_COMMIT_SHA_SHORT", "0123456"},
		{"GOLOCK_PLATFORM", "github-actions"},
		{"GOLOCK_BUILD_URL", ""},
		{"GOLOCK_REPO", "ripmav/golock"},
		{"GOLOCK_OS", runtime.GOOS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := info.Builtin(tt.name)
			if !ok {
				t.Fatalf("Builtin(%q) ok = false, want true", tt.name)
			}
			if got != tt.want {
				t.Errorf("Builtin(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
	if _, ok := info.Builtin("GOLOCK_FOO"); ok {
		t.Error("Builtin(GOLOCK_FOO) ok = true, want false")
	}
}

// TestInfoBuiltinLocal: locally every builtin exists (ok=true) with the
// documented local values; unreferenced builtins are the callers'
// concern (opt-in — resolve only consults referenced keys).
func TestInfoBuiltinLocal(t *testing.T) {
	info := Detect(lookupFromMap(nil))
	tests := []struct {
		name string
		want string
	}{
		{"GOLOCK_ENV", "development"},
		{"GOLOCK_IS_CI", "false"},
		{"GOLOCK_BRANCH", ""},
		{"GOLOCK_PR_NUMBER", ""},
		{"GOLOCK_COMMIT_SHA", ""},
		{"GOLOCK_COMMIT_SHA_SHORT", ""},
		{"GOLOCK_PLATFORM", ""},
		{"GOLOCK_BUILD_URL", ""},
		{"GOLOCK_REPO", ""},
		{"GOLOCK_OS", runtime.GOOS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := info.Builtin(tt.name)
			if !ok {
				t.Fatalf("Builtin(%q) ok = false, want true", tt.name)
			}
			if got != tt.want {
				t.Errorf("Builtin(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

// TestShortCommitSHA covers the 7-char short form (§4.9 parity).
func TestShortCommitSHA(t *testing.T) {
	tests := []struct {
		sha  string
		want string
	}{
		{"", ""},
		{"abc", "abc"},
		{"abcdefg", "abcdefg"},
		{"abcdefgh", "abcdefg"},
		{"0123456789abcdef0123456789abcdef01234567", "0123456"},
	}
	for _, tt := range tests {
		if got := shortCommitSHA(tt.sha); got != tt.want {
			t.Errorf("shortCommitSHA(%q) = %q, want %q", tt.sha, got, tt.want)
		}
	}
}

// TestDetectionEnvs guards the detection-env surface: no duplicates and
// a superset of the marker/mapping tables (drift guard for the
// hand-maintained list).
func TestDetectionEnvs(t *testing.T) {
	envs := DetectionEnvs()
	seen := map[string]bool{}
	for _, name := range envs {
		if seen[name] {
			t.Errorf("DetectionEnvs() contains %q twice", name)
		}
		seen[name] = true
	}
	for _, group := range [][]platformDef{ciPlatforms, devSandboxes} {
		for _, p := range group {
			for _, m := range p.markers {
				if !seen[m] {
					t.Errorf("DetectionEnvs() missing marker %q (platform %q)", m, p.name)
				}
			}
			for _, m := range p.envMapping {
				if !seen[m] {
					t.Errorf("DetectionEnvs() missing env mapping %q (platform %q)", m, p.name)
				}
			}
		}
	}
	for _, name := range []string{"GOLOCK_ENV", "GITHUB_REF", "VERCEL_GIT_COMMIT_SHA", "BUILDKITE_BUILD_URL"} {
		if !seen[name] {
			t.Errorf("DetectionEnvs() missing %q", name)
		}
	}
	// The returned slice must not alias the package state.
	envs[0] = "CLOBBERED"
	if DetectionEnvs()[0] == "CLOBBERED" {
		t.Error("DetectionEnvs() aliases the package state")
	}
	if !slices.Contains(DetectionEnvs(), "GOLOCK_ENV") {
		t.Error("DetectionEnvs() lost GOLOCK_ENV after clobber check")
	}
}
