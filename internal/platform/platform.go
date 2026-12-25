// Package platform implements the CI/deploy platform detection and the
// GOLOCK_* builtin values (WP E12S3, functional analysis §4.9).
//
// Clean-room per docs/adr/0002-clean-room-formate.md: the functional
// analysis (§4.9) is the sanctioned bridge; the marker and metadata
// variable names are public CI-vendor facts (verified against vendor
// documentation where possible — the per-variable verification status
// is recorded in docs/tasks/E12S3.log.md), never varlock source.
//
// The package is the single detection home (WP E12S3 design note):
// internal/load consumes it for the `@currentEnv=$GOLOCK_ENV`
// auto-detect, internal/resolve for the GOLOCK_* builtin references.
// Detection is a pure function of an environment lookup — no global
// state; callers inject os.LookupEnv or their test lookup.
package platform

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// EnvLookup resolves one environment variable, mirroring os.LookupEnv.
// A nil lookup behaves as "nothing set" (a local environment).
type EnvLookup func(string) (string, bool)

// Info is the result of one platform detection (WP E12S3). Detect never
// returns an empty Env; the zero value of Info is not produced by
// Detect.
type Info struct {
	// Platform is the canonical platform name (the E2S3 names, e.g.
	// "github-actions"); empty for a local/unknown environment.
	Platform string
	// IsCI reports whether the detected platform is a CI system; dev
	// sandboxes are reported as platforms but are NOT CI (§4.9).
	IsCI bool
	// Branch, PRNumber, CommitSHA, BuildURL and Repo are the
	// per-platform metadata values; empty when the platform does not
	// provide the value or the variable is absent.
	Branch    string
	PRNumber  string
	CommitSHA string
	BuildURL  string
	Repo      string
	// Env is the auto-detected GOLOCK_ENV value — the §4.9 priority
	// chain tiers 2–5 (platform env → branch inference in CI → CI
	// fallback "preview" → local "development"; see detectEnv). The
	// explicit process.env GOLOCK_ENV (tier 1) is the callers' top
	// layer and is NOT applied here: load checks it before calling
	// Detect, and resolve's lookup consults process.env/config before
	// the builtin (WP E12S3 scope 2: "existing top layer — unchanged").
	Env string
}

// values is the per-platform metadata extracted from the environment.
type values struct {
	branch    string
	prNumber  string
	commitSHA string
	buildURL  string
	repo      string
}

// platformDef is one entry of the §4.9 platform matrix.
type platformDef struct {
	// name is the canonical platform name (kept from E2S3:
	// "github-actions", … — tests and docs reference them).
	name string
	// markers are the environment variables that mark this platform;
	// any non-empty marker detects the platform. CI markers are
	// checked before dev sandboxes and the first matching platform
	// wins (E2S3 order, kept).
	markers []string
	// envMapping lists environment variables whose values map onto the
	// GOLOCK_ENV chain (tier 2), in priority order; only consulted
	// when this platform is detected. Platforms without a direct
	// env→env mapping have none.
	envMapping []string
	// values extracts the per-platform metadata (Branch/PRNumber/
	// CommitSHA/BuildURL/Repo); noValues for platforms without any.
	values func(EnvLookup) values
}

// ciPlatforms is the CI/deploy platform matrix (§4.9; WP E12S3 scope
// 1). Marker and metadata variable names are public CI-vendor facts;
// the verification status of each entry is recorded in
// docs/tasks/E12S3.log.md (E12S3, L-3). Platforms from the §4.9/WP
// list with no discoverable public marker (AWS Amplify, Zeabur,
// Firebase App Hosting, StackBlitz, Cloudflare Workers) are deferred
// there as documented gaps — no fabricated variables.
var ciPlatforms = []platformDef{
	{
		name:    "github-actions",
		markers: []string{"GITHUB_ACTIONS"},
		// GitHub Actions default environment variables (docs.github.com,
		// "Default environment variables referenced in workflows"):
		// GITHUB_REF is refs/heads/<branch> on branch pushes and
		// refs/pull/<n>/merge on pull_request events; GITHUB_HEAD_REF
		// is the PR head branch (pull_request events only). The build
		// URL is assembled from the documented run variables.
		values: func(l EnvLookup) values {
			ref := env(l, "GITHUB_REF")
			branch := env(l, "GITHUB_HEAD_REF")
			if branch == "" {
				branch = trimRefPrefix(ref)
			}
			return values{
				branch:    branch,
				prNumber:  prNumberFromRef(ref),
				commitSHA: env(l, "GITHUB_SHA"),
				buildURL:  githubBuildURL(l),
				repo:      env(l, "GITHUB_REPOSITORY"),
			}
		},
	},
	{
		name:    "gitlab-ci",
		markers: []string{"GITLAB_CI"},
		// GitLab CI/CD predefined variables (docs.gitlab.com, "CI/CD
		// variable reference"): CI_COMMIT_BRANCH is the branch on push
		// pipelines (empty on merge-request pipelines), where
		// CI_MERGE_REQUEST_SOURCE_BRANCH_NAME is the MR source branch;
		// CI_MERGE_REQUEST_IID is the MR number (the "PR" here);
		// CI_PIPELINE_URL is the pipeline page; CI_PROJECT_URL the
		// project URL.
		values: func(l EnvLookup) values {
			branch := env(l, "CI_COMMIT_BRANCH")
			if branch == "" {
				branch = env(l, "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")
			}
			return values{
				branch:    branch,
				prNumber:  env(l, "CI_MERGE_REQUEST_IID"),
				commitSHA: env(l, "CI_COMMIT_SHA"),
				buildURL:  env(l, "CI_PIPELINE_URL"),
				repo:      env(l, "CI_PROJECT_URL"),
			}
		},
	},
	{
		name:    "vercel",
		markers: []string{"VERCEL"},
		// VERCEL=1 marks Vercel builds. VERCEL_ENV is one of
		// production|preview|development and maps directly onto the
		// GOLOCK_ENV chain (tier 2). The VERCEL_GIT_* system variables
		// (vercel.com/docs, "System environment variables") carry the
		// deployment metadata.
		envMapping: []string{"VERCEL_ENV"},
		values: func(l EnvLookup) values {
			return values{
				branch:    env(l, "VERCEL_GIT_COMMIT_REF"),
				prNumber:  env(l, "VERCEL_GIT_PULL_REQUEST_ID"),
				commitSHA: env(l, "VERCEL_GIT_COMMIT_SHA"),
				repo:      env(l, "VERCEL_GIT_REPO_SLUG"),
			}
		},
	},
	{
		name:    "netlify",
		markers: []string{"NETLIFY"},
		// NETLIFY is "always true" in Netlify builds (docs.netlify.com,
		// "Build environment variables"). CONTEXT is the deploy context
		// (production|deploy-preview|branch-deploy|dev) and maps onto
		// the chain (tier 2). NETLIFY_CONTEXT is checked first as the
		// WP E12S3-sanctioned name; the vendor documentation names the
		// variable CONTEXT — both are accepted, NETLIFY_CONTEXT wins.
		// Metadata: HEAD (head branch of a PR) with BRANCH fallback,
		// REVIEW_ID (the PR/deploy-preview number), COMMIT_REF (the
		// built commit SHA), REPOSITORY_URL (the linked repo URL).
		envMapping: []string{"NETLIFY_CONTEXT", "CONTEXT"},
		values: func(l EnvLookup) values {
			branch := env(l, "HEAD")
			if branch == "" {
				branch = env(l, "BRANCH")
			}
			return values{
				branch:    branch,
				prNumber:  env(l, "REVIEW_ID"),
				commitSHA: env(l, "COMMIT_REF"),
				repo:      env(l, "REPOSITORY_URL"),
			}
		},
	},
	{
		name:    "cloudflare-pages",
		markers: []string{"CF_PAGES"},
		// CF_PAGES=1 marks Cloudflare Pages builds (E2S3 marker). The
		// CF_PAGES_* metadata variables are long-standing public facts
		// of the Pages build environment; the current vendor docs page
		// is client-side rendered and could not be re-verified in this
		// session — flagged in the E12S3 task log. (CF_PAGES_URL is a
		// deploy URL, not a build page, so it is NOT mapped to
		// BuildURL — see the BUILD_URL decision in the task log.)
		values: func(l EnvLookup) values {
			return values{
				branch:    env(l, "CF_PAGES_BRANCH"),
				commitSHA: env(l, "CF_PAGES_COMMIT_SHA"),
			}
		},
	},
	{
		name:    "aws-codebuild",
		markers: []string{"CODEBUILD_BUILD_ID"},
		// AWS CodeBuild build-environment variables (docs.aws.amazon.com,
		// "Environment variables available in builds"): CODEBUILD_BUILD_ID
		// marks the build; CODEBUILD_WEBHOOK_HEAD_REF is the source ref
		// (webhook builds, refs/heads/<branch>);
		// CODEBUILD_RESOLVED_SOURCE_VERSION the resolved commit SHA;
		// CODEBUILD_BUILD_URL the build page; CODEBUILD_SOURCE_REPO_URL
		// the source repository URL.
		values: func(l EnvLookup) values {
			return values{
				branch:    trimRefPrefix(env(l, "CODEBUILD_WEBHOOK_HEAD_REF")),
				commitSHA: env(l, "CODEBUILD_RESOLVED_SOURCE_VERSION"),
				buildURL:  env(l, "CODEBUILD_BUILD_URL"),
				repo:      env(l, "CODEBUILD_SOURCE_REPO_URL"),
			}
		},
	},
	{
		name:    "azure-pipelines",
		markers: []string{"TF_BUILD"},
		// Azure Pipelines agent variables (learn.microsoft.com, "Build
		// variables"): TF_BUILD is set when a build task runs. The
		// macro-form variables convert to environment names by
		// uppercasing and replacing dots with underscores (documented
		// behavior): Build.SourceBranch → BUILD_SOURCEBRANCH;
		// System.PullRequest.SourceBranch →
		// SYSTEM_PULLREQUEST_SOURCEBRANCH;
		// System.PullRequest.PullRequestNumber →
		// SYSTEM_PULLREQUEST_PULLREQUESTNUMBER; Build.SourceVersion →
		// BUILD_SOURCEVERSION; Build.BuildUri → BUILD_BUILDURI;
		// Build.Repository.Uri → BUILD_REPOSITORY_URI.
		values: func(l EnvLookup) values {
			branch := trimRefPrefix(env(l, "SYSTEM_PULLREQUEST_SOURCEBRANCH"))
			if branch == "" {
				branch = trimRefPrefix(env(l, "BUILD_SOURCEBRANCH"))
			}
			return values{
				branch:    branch,
				prNumber:  env(l, "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER"),
				commitSHA: env(l, "BUILD_SOURCEVERSION"),
				buildURL:  env(l, "BUILD_BUILDURI"),
				repo:      env(l, "BUILD_REPOSITORY_URI"),
			}
		},
	},
	{
		name:    "bitbucket",
		markers: []string{"BITBUCKET_BUILD_NUMBER"},
		// Bitbucket Pipelines build environment variables (support.atlassian.com,
		// "Variables and secrets"): BITBUCKET_BUILD_NUMBER marks the build;
		// BITBUCKET_BRANCH the source branch (the PR source branch on
		// pull-request builds); BITBUCKET_PR_ID the PR id; BITBUCKET_COMMIT
		// the source commit; BITBUCKET_REPO_FULL_NAME the repository slug
		// (workspace/repo). Bitbucket does not provide a build-page URL.
		values: func(l EnvLookup) values {
			return values{
				branch:    env(l, "BITBUCKET_BRANCH"),
				prNumber:  env(l, "BITBUCKET_PR_ID"),
				commitSHA: env(l, "BITBUCKET_COMMIT"),
				repo:      env(l, "BITBUCKET_REPO_FULL_NAME"),
			}
		},
	},
	{
		name:    "buildkite",
		markers: []string{"BUILDKITE"},
		// Buildkite pipeline environment variables (buildkite.com/docs,
		// "Environment variables"): BUILDKITE marks the agent;
		// BUILDKITE_BRANCH/COMMIT/BUILD_URL/REPO the metadata;
		// BUILDKITE_PULL_REQUEST is the PR number, or "false" on
		// non-PR builds.
		values: func(l EnvLookup) values {
			pr := env(l, "BUILDKITE_PULL_REQUEST")
			if pr == "false" {
				pr = ""
			}
			return values{
				branch:    env(l, "BUILDKITE_BRANCH"),
				prNumber:  pr,
				commitSHA: env(l, "BUILDKITE_COMMIT"),
				buildURL:  env(l, "BUILDKITE_BUILD_URL"),
				repo:      env(l, "BUILDKITE_REPO"),
			}
		},
	},
	{
		name:    "circleci",
		markers: []string{"CIRCLECI"},
		// CircleCI environment variables (circleci.com/docs, "Environment
		// variables"): CIRCLECI marks the build; CIRCLE_BRANCH,
		// CIRCLE_SHA1, CIRCLE_PR_NUMBER, CIRCLE_BUILD_URL,
		// CIRCLE_REPOSITORY_URL the metadata. The vendor docs page is
		// client-side rendered; CIRCLECI/CIRCLE_BRANCH/CIRCLE_SHA1 are
		// additionally E2S3-shipped facts, the remaining names are
		// long-standing documented CircleCI facts — flagged in the
		// E12S3 task log.
		values: func(l EnvLookup) values {
			return values{
				branch:    env(l, "CIRCLE_BRANCH"),
				prNumber:  env(l, "CIRCLE_PR_NUMBER"),
				commitSHA: env(l, "CIRCLE_SHA1"),
				buildURL:  env(l, "CIRCLE_BUILD_URL"),
				repo:      env(l, "CIRCLE_REPOSITORY_URL"),
			}
		},
	},
	{
		name:    "jenkins",
		markers: []string{"JENKINS_URL", "JENKINS_HOME"},
		// Jenkins: JENKINS_URL/JENKINS_HOME mark the controller (E2S3
		// markers). BRANCH_NAME is the multibranch branch name
		// (jenkins.io); GIT_BRANCH/GIT_COMMIT come from the Git plugin
		// (GIT_BRANCH is often "origin/<branch>"); CHANGE_ID is the PR
		// id on multibranch PR builds; BUILD_URL the build page (Jenkins
		// core). The plugin-provided names are long-standing documented
		// facts — flagged in the E12S3 task log.
		values: func(l EnvLookup) values {
			branch := env(l, "BRANCH_NAME")
			if branch == "" {
				branch = strings.TrimPrefix(env(l, "GIT_BRANCH"), "origin/")
			}
			return values{
				branch:    branch,
				prNumber:  env(l, "CHANGE_ID"),
				commitSHA: env(l, "GIT_COMMIT"),
				buildURL:  env(l, "BUILD_URL"),
			}
		},
	},
	{
		name:    "railway",
		markers: []string{"RAILWAY_ENVIRONMENT"},
		// Railway injects RAILWAY_ENVIRONMENT (E2S3 marker); no
		// branch/PR/SHA metadata variables are publicly documented —
		// recorded as a gap in the E12S3 task log.
		values: noValues,
	},
	{
		name:    "render",
		markers: []string{"RENDER"},
		// Render: RENDER marks the service; RENDER_GIT_BRANCH,
		// RENDER_GIT_COMMIT and RENDER_GIT_REPO_SLUG are documented
		// Render environment variables (docs.render.com, "Environment
		// variables").
		values: func(l EnvLookup) values {
			return values{
				branch:    env(l, "RENDER_GIT_BRANCH"),
				commitSHA: env(l, "RENDER_GIT_COMMIT"),
				repo:      env(l, "RENDER_GIT_REPO_SLUG"),
			}
		},
	},
	{
		name:    "travis",
		markers: []string{"TRAVIS"},
		// Travis CI environment variables (docs.travis-ci.com, "Environment
		// Variables"): TRAVIS marks the build; TRAVIS_PULL_REQUEST_BRANCH
		// is the PR source branch (PR builds), TRAVIS_BRANCH the branch
		// otherwise; TRAVIS_PULL_REQUEST is the PR number, or "false" on
		// non-PR builds; TRAVIS_COMMIT the commit; TRAVIS_BUILD_WEB_URL
		// the build page; TRAVIS_REPO_SLUG the repository slug.
		values: func(l EnvLookup) values {
			branch := env(l, "TRAVIS_PULL_REQUEST_BRANCH")
			if branch == "" {
				branch = env(l, "TRAVIS_BRANCH")
			}
			pr := env(l, "TRAVIS_PULL_REQUEST")
			if pr == "false" {
				pr = ""
			}
			return values{
				branch:    branch,
				prNumber:  pr,
				commitSHA: env(l, "TRAVIS_COMMIT"),
				buildURL:  env(l, "TRAVIS_BUILD_WEB_URL"),
				repo:      env(l, "TRAVIS_REPO_SLUG"),
			}
		},
	},
	{
		name:    "google-cloud-run",
		markers: []string{"K_SERVICE"},
		// K_SERVICE marks a Google Cloud Run service (E2S3 marker); the
		// runtime carries no CI metadata.
		values: noValues,
	},
	{
		name:    "deno-deploy",
		markers: []string{"DENO_DEPLOYMENT_ID"},
		// DENO_DEPLOYMENT_ID marks Deno Deploy (E2S3 marker); no
		// additional metadata variables are documented — task-log gap.
		values: noValues,
	},
	{
		name:    "fly",
		markers: []string{"FLY_APP_NAME"},
		// FLY_APP_NAME marks a Fly.io app (E2S3 marker); the runtime
		// carries no CI metadata.
		values: noValues,
	},
}

// devSandboxes are the development sandboxes reported as platforms but
// NOT CI (§4.9; WP E12S3). Markers per E2S3 (public facts: GitHub
// Codespaces CODESPACES, Gitpod GITPOD_WORKSPACE_ID, Replit REPL_ID,
// CodeSandbox CODESANDBOX_SSE). StackBlitz is listed in §4.9 but no
// public marker variable could be verified — recorded as a gap in
// docs/tasks/E12S3.log.md (E12S3).
var devSandboxes = []platformDef{
	{name: "codespaces", markers: []string{"CODESPACES"}, values: noValues},
	{name: "gitpod", markers: []string{"GITPOD_WORKSPACE_ID"}, values: noValues},
	{name: "replit", markers: []string{"REPL_ID"}, values: noValues},
	{name: "codesandbox", markers: []string{"CODESANDBOX_SSE"}, values: noValues},
}

// noValues is the values extractor for platforms without metadata
// variables (the platform is detected, but provides no
// Branch/PRNumber/CommitSHA/BuildURL/Repo).
func noValues(EnvLookup) values { return values{} }

// Detect detects the CI/deploy platform and computes the auto-detected
// GOLOCK_ENV value from the environment resolved by lookup (nil: a
// local environment). Detection is deterministic: CI markers are
// checked before dev sandboxes, the first matching marker wins (E2S3
// order).
func Detect(lookup EnvLookup) Info {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	var info Info
	var def *platformDef
	for i := range ciPlatforms {
		if anyMarkerSet(lookup, ciPlatforms[i].markers) {
			def = &ciPlatforms[i]
			info.Platform = def.name
			info.IsCI = true
			break
		}
	}
	if def == nil {
		for i := range devSandboxes {
			if anyMarkerSet(lookup, devSandboxes[i].markers) {
				def = &devSandboxes[i]
				info.Platform = def.name
				break
			}
		}
	}
	if def != nil {
		v := def.values(lookup)
		info.Branch = v.branch
		info.PRNumber = v.prNumber
		info.CommitSHA = v.commitSHA
		info.BuildURL = v.buildURL
		info.Repo = v.repo
	}
	info.Env = detectEnv(lookup, &info, def)
	return info
}

// detectEnv computes the auto-detected GOLOCK_ENV value — the §4.9
// priority chain tiers 2–5 (the explicit process.env GOLOCK_ENV is
// tier 1 and belongs to the callers; see Info.Env):
//
//  1. (callers) explicit GOLOCK_ENV in process.env;
//  2. platform env: the DETECTED platform's env→env mapping
//     (VERCEL_ENV, NETLIFY_CONTEXT/CONTEXT — mapped onto
//     development|preview|staging|production);
//  3. branch inference in CI (the branchEnv table);
//  4. CI fallback: "preview";
//  5. locally (and in dev sandboxes, which are not CI): "development".
func detectEnv(l EnvLookup, info *Info, def *platformDef) string {
	// Tier 2: platform env mapping (only for the detected platform).
	if def != nil {
		for _, name := range def.envMapping {
			if mapped := mapPlatformEnv(env(l, name)); mapped != "" {
				return mapped
			}
		}
	}
	// Tier 3: branch inference in CI.
	if info.IsCI && info.Branch != "" {
		return inferBranchEnv(info.Branch)
	}
	// Tier 4: CI fallback.
	if info.IsCI {
		return "preview"
	}
	// Tier 5: local / sandbox.
	return "development"
}

// branchEnv is the branch-inference table for the GOLOCK_ENV chain
// (WP E12S3 scope 2 — OPEN MAPPING, documented decision, flagged for
// review in the PR): the functional analysis (§4.9) names "branch
// inference in CI" without a mapping; this is the conservative
// convention-based rule. Single table — change here only.
var branchEnv = map[string]string{
	"main":        "production",
	"master":      "production",
	"develop":     "staging",
	"development": "staging",
}

// inferBranchEnv maps a CI branch name onto the GOLOCK_ENV vocabulary
// (case-insensitive); any other branch is a "preview".
func inferBranchEnv(branch string) string {
	if e, ok := branchEnv[strings.ToLower(branch)]; ok {
		return e
	}
	return "preview"
}

// mapPlatformEnv maps a platform-environment value (VERCEL_ENV,
// NETLIFY_CONTEXT/CONTEXT, …) onto the GOLOCK_ENV vocabulary
// (development|preview|staging|production; WP E12S3 scope 2). Values
// outside the table map to "" (no mapping — the chain falls through to
// branch inference / the CI fallback).
func mapPlatformEnv(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "production":
		return "production"
	case "preview", "deploy-preview", "branch-deploy":
		return "preview"
	case "staging":
		return "staging"
	case "development", "dev":
		return "development"
	default:
		return ""
	}
}

// detectionEnvs is the hand-maintained surface of environment variables
// the detection consults (markers + per-platform metadata + env
// mappings + the explicit GOLOCK_ENV top layer). TestDetectionEnvs
// guards it against drift of the marker/mapping tables.
var detectionEnvs = []string{
	// Explicit top layer (callers; cleared for test isolation).
	"GOLOCK_ENV",
	// github-actions
	"GITHUB_ACTIONS", "GITHUB_REF", "GITHUB_HEAD_REF", "GITHUB_SHA",
	"GITHUB_REPOSITORY", "GITHUB_SERVER_URL", "GITHUB_RUN_ID",
	// gitlab-ci
	"GITLAB_CI", "CI_COMMIT_BRANCH", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
	"CI_MERGE_REQUEST_IID", "CI_COMMIT_SHA", "CI_PIPELINE_URL", "CI_PROJECT_URL",
	// vercel
	"VERCEL", "VERCEL_ENV", "VERCEL_GIT_COMMIT_REF", "VERCEL_GIT_PULL_REQUEST_ID",
	"VERCEL_GIT_COMMIT_SHA", "VERCEL_GIT_REPO_SLUG",
	// netlify
	"NETLIFY", "NETLIFY_CONTEXT", "CONTEXT", "HEAD", "BRANCH", "REVIEW_ID",
	"COMMIT_REF", "REPOSITORY_URL",
	// cloudflare-pages
	"CF_PAGES", "CF_PAGES_BRANCH", "CF_PAGES_COMMIT_SHA",
	// aws-codebuild
	"CODEBUILD_BUILD_ID", "CODEBUILD_WEBHOOK_HEAD_REF",
	"CODEBUILD_RESOLVED_SOURCE_VERSION", "CODEBUILD_BUILD_URL",
	"CODEBUILD_SOURCE_REPO_URL",
	// azure-pipelines
	"TF_BUILD", "SYSTEM_PULLREQUEST_SOURCEBRANCH", "BUILD_SOURCEBRANCH",
	"SYSTEM_PULLREQUEST_PULLREQUESTNUMBER", "BUILD_SOURCEVERSION",
	"BUILD_BUILDURI", "BUILD_REPOSITORY_URI",
	// bitbucket
	"BITBUCKET_BUILD_NUMBER", "BITBUCKET_BRANCH", "BITBUCKET_PR_ID",
	"BITBUCKET_COMMIT", "BITBUCKET_REPO_FULL_NAME",
	// buildkite
	"BUILDKITE", "BUILDKITE_PULL_REQUEST", "BUILDKITE_BRANCH",
	"BUILDKITE_COMMIT", "BUILDKITE_BUILD_URL", "BUILDKITE_REPO",
	// circleci
	"CIRCLECI", "CIRCLE_BRANCH", "CIRCLE_PR_NUMBER", "CIRCLE_SHA1",
	"CIRCLE_BUILD_URL", "CIRCLE_REPOSITORY_URL",
	// jenkins
	"JENKINS_URL", "JENKINS_HOME", "BRANCH_NAME", "GIT_BRANCH", "CHANGE_ID",
	"GIT_COMMIT", "BUILD_URL",
	// railway / render / travis
	"RAILWAY_ENVIRONMENT", "RENDER", "RENDER_GIT_BRANCH", "RENDER_GIT_COMMIT",
	"RENDER_GIT_REPO_SLUG", "TRAVIS", "TRAVIS_PULL_REQUEST_BRANCH",
	"TRAVIS_BRANCH", "TRAVIS_PULL_REQUEST", "TRAVIS_COMMIT",
	"TRAVIS_BUILD_WEB_URL", "TRAVIS_REPO_SLUG",
	// cloud run / deno deploy / fly
	"K_SERVICE", "DENO_DEPLOYMENT_ID", "FLY_APP_NAME",
	// dev sandboxes
	"CODESPACES", "GITPOD_WORKSPACE_ID", "REPL_ID", "CODESANDBOX_SSE",
}

// DetectionEnvs returns every environment variable name the detection
// consults: the platform/sandbox markers, the per-platform metadata
// variables, the env-mapping variables and GOLOCK_ENV itself (the
// explicit top layer). Tests use it to isolate detection from the host
// environment (t.Setenv each name to "").
func DetectionEnvs() []string {
	return slices.Clone(detectionEnvs)
}

// env returns the trimmed value of name (empty when unset or blank).
func env(l EnvLookup, name string) string {
	v, _ := l(name)
	return strings.TrimSpace(v)
}

// anyMarkerSet reports whether any of the marker variables is set to a
// non-empty value.
func anyMarkerSet(l EnvLookup, markers []string) bool {
	for _, m := range markers {
		if env(l, m) != "" {
			return true
		}
	}
	return false
}

// trimRefPrefix strips the git ref prefix ("refs/heads/") that CI
// vendors use for branch references.
func trimRefPrefix(ref string) string {
	return strings.TrimPrefix(ref, "refs/heads/")
}

// prNumberFromRef extracts the PR number from a GitHub-style pull
// request ref ("refs/pull/<n>/merge" or "refs/pull/<n>/head"); empty
// when the ref is not a PR ref.
func prNumberFromRef(ref string) string {
	rest, ok := strings.CutPrefix(ref, "refs/pull/")
	if !ok {
		return ""
	}
	num, _, _ := strings.Cut(rest, "/")
	if n, err := strconv.Atoi(num); err == nil && n > 0 {
		return num
	}
	return ""
}

// githubBuildURL assembles the GitHub Actions run URL from the
// documented run variables (GITHUB_SERVER_URL + GITHUB_REPOSITORY +
// GITHUB_RUN_ID); empty when any part is missing.
func githubBuildURL(l EnvLookup) string {
	server := env(l, "GITHUB_SERVER_URL")
	repo := env(l, "GITHUB_REPOSITORY")
	runID := env(l, "GITHUB_RUN_ID")
	if server == "" || repo == "" || runID == "" {
		return ""
	}
	return fmt.Sprintf("%s/%s/actions/runs/%s", server, repo, runID)
}
