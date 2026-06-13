// Copyright 2026 Tyler Pate (TGPSKI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func setupRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for path, content := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func boolVal(bd BoolDetection) (bool, bool) {
	if bd.Value == nil {
		return false, false
	}
	return *bd.Value, true
}

// --- gitURLToRepo ---

func TestGitURLToRepo(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://github.com/org/repo.git", "org/repo"},
		{"https://github.com/org/repo", "org/repo"},
		{"git@github.com:org/repo.git", "org/repo"},
		{"git@github.com:org/repo", "org/repo"},
		{"https://gitlab.example.com/group/subgroup/repo.git", "group/subgroup/repo"},
		{"ssh://git@gitlab.example.com:2222/org/repo.git", "org/repo"},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			got := gitURLToRepo(tt.url)
			if got != tt.want {
				t.Errorf("gitURLToRepo(%q) = %q, want %q", tt.url, got, tt.want)
			}
		})
	}
}

// --- Platform detection ---

func TestPlatformNotDeployed(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"main.go": "package main",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "not-deployed" {
		t.Errorf("expected not-deployed, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

func TestPlatformKubernetesFromDockerfile(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM golang:1.22\nRUN go build\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "kubernetes" {
		t.Errorf("expected kubernetes, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

func TestPlatformKubernetesFromManifests(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/app.yaml": "apiVersion: apps/v1\nkind: Deployment\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "kubernetes" {
		t.Errorf("expected kubernetes, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

func TestPlatformKubernetesFromHelm(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: myapp\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "kubernetes" {
		t.Errorf("expected kubernetes, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

func TestPlatformOpenShiftFromRoute(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/route.yaml": "apiVersion: route.openshift.io/v1\nkind: Route\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "openshift" {
		t.Errorf("expected openshift, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

func TestPlatformLambdaFromServerless(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"serverless.yml": "service: my-func\nprovider:\n  name: aws\n",
	})
	r := scan(dir)
	sp := r.Detected.SecurityProperties
	if sp.Platform.Value != "lambda" {
		t.Errorf("expected lambda, got %q", sp.Platform.Value)
	}
	val, ok := boolVal(sp.Ephemeral)
	if !ok || !val {
		t.Errorf("expected ephemeral=true for lambda, got detected=%v val=%v", ok, val)
	}
}

func TestPlatformLambdaFromSAM(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"template.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nTransform: AWS::Serverless-2016-10-31\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "lambda" {
		t.Errorf("expected lambda, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

func TestPlatformECS(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"task-definition.json": `{"family": "myapp"}`,
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "ecs" {
		t.Errorf("expected ecs, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

// --- Exposure ---

func TestExposurePublicFromIngress(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/ingress.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Exposure.Value != "public" {
		t.Errorf("expected public, got %q", r.Detected.SecurityProperties.Exposure.Value)
	}
}

func TestExposureNotDetected(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/svc.yaml": "apiVersion: v1\nkind: Service\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Exposure.Value != "" {
		t.Errorf("expected empty (not detected), got %q", r.Detected.SecurityProperties.Exposure.Value)
	}
}

// --- RunsAsRoot ---

func TestRunsAsRootFromDockerfileUSER(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM golang:1.22\nRUN go build\nUSER appuser\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.RunsAsRoot)
	if !ok {
		t.Fatal("expected runs_as_root to be detected")
	}
	if val {
		t.Error("expected runs_as_root=false with USER appuser")
	}
}

func TestRunsAsRootFromDockerfileNoUSER(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM golang:1.22\nRUN go build\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.RunsAsRoot)
	if !ok {
		t.Fatal("expected runs_as_root to be detected")
	}
	if !val {
		t.Error("expected runs_as_root=true when no USER directive")
	}
}

func TestRunsAsRootFromDockerfileUSERRoot(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM golang:1.22\nUSER nonroot\nRUN something\nUSER root\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.RunsAsRoot)
	if !ok {
		t.Fatal("expected runs_as_root to be detected")
	}
	if !val {
		t.Error("expected runs_as_root=true when last USER is root")
	}
}

func TestRunsAsRootFromK8sRunAsNonRoot(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.RunsAsRoot)
	if !ok {
		t.Fatal("expected runs_as_root to be detected")
	}
	if val {
		t.Error("expected runs_as_root=false with runAsNonRoot: true")
	}
}

func TestRunsAsRootFromK8sRunAsUser(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsUser: 1000\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.RunsAsRoot)
	if !ok {
		t.Fatal("expected runs_as_root to be detected")
	}
	if val {
		t.Error("expected runs_as_root=false with runAsUser: 1000")
	}
}

func TestRunsAsRootFromK8sRunAsUserZero(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsUser: 0\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.RunsAsRoot)
	if !ok {
		t.Fatal("expected runs_as_root to be detected")
	}
	if !val {
		t.Error("expected runs_as_root=true with runAsUser: 0")
	}
}

// --- Privileged ---

func TestPrivilegedTrue(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - securityContext:\n          privileged: true\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.Privileged)
	if !ok {
		t.Fatal("expected privileged to be detected")
	}
	if !val {
		t.Error("expected privileged=true")
	}
}

func TestPrivilegedFalse(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - securityContext:\n          privileged: false\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.Privileged)
	if !ok {
		t.Fatal("expected privileged to be detected")
	}
	if val {
		t.Error("expected privileged=false")
	}
}

// --- ReadOnlyRoot ---

func TestReadOnlyRootTrue(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - securityContext:\n          readOnlyRootFilesystem: true\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.ReadOnlyRoot)
	if !ok {
		t.Fatal("expected read_only_root to be detected")
	}
	if !val {
		t.Error("expected read_only_root=true")
	}
}

// --- NetworkIsolated ---

func TestNetworkIsolatedFromPolicy(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/netpol.yaml": "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.NetworkIsolated)
	if !ok {
		t.Fatal("expected network_isolated to be detected")
	}
	if !val {
		t.Error("expected network_isolated=true")
	}
}

// --- Base Images ---

func TestBaseImagesExtraction(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM golang:1.22-alpine AS builder\nRUN go build\nFROM scratch\nCOPY --from=builder /app /app\n",
	})
	r := scan(dir)
	if len(r.Detected.Dependencies.BaseImages) != 1 {
		t.Fatalf("expected 1 base image (scratch filtered), got %d", len(r.Detected.Dependencies.BaseImages))
	}
	img := r.Detected.Dependencies.BaseImages[0]
	if img.Image != "golang:1.22-alpine" {
		t.Errorf("expected golang:1.22-alpine, got %q", img.Image)
	}
	if img.Pinned {
		t.Error("expected pinned=false for tag-only image")
	}
}

func TestBaseImagePinnedBySHA(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM gcr.io/distroless/static@sha256:abc123\n",
	})
	r := scan(dir)
	if len(r.Detected.Dependencies.BaseImages) != 1 {
		t.Fatalf("expected 1 base image, got %d", len(r.Detected.Dependencies.BaseImages))
	}
	if !r.Detected.Dependencies.BaseImages[0].Pinned {
		t.Error("expected pinned=true for sha256-pinned image")
	}
}

func TestBaseImageEOL(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile": "FROM ubuntu:16.04\n",
	})
	r := scan(dir)
	if len(r.Detected.Dependencies.BaseImages) != 1 {
		t.Fatalf("expected 1 base image, got %d", len(r.Detected.Dependencies.BaseImages))
	}
	if !r.Detected.Dependencies.BaseImages[0].EOL {
		t.Error("expected EOL=true for ubuntu:16.04")
	}
}

func TestBaseImageSubdirectoryDockerfile(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"services/api/Dockerfile":    "FROM node:20-alpine\nUSER node\n",
		"services/worker/Dockerfile": "FROM python:3.12-slim\nUSER app\n",
	})
	r := scan(dir)
	if len(r.Detected.Dependencies.BaseImages) != 2 {
		t.Fatalf("expected 2 base images from subdirs, got %d", len(r.Detected.Dependencies.BaseImages))
	}
}

// --- CODEOWNERS ---

func TestCodeownersDetection(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"CODEOWNERS": "* @platform-team\n",
	})
	r := scan(dir)
	if r.Detected.Metadata.OwnerTeam.Value != "platform-team" {
		t.Errorf("expected platform-team, got %q", r.Detected.Metadata.OwnerTeam.Value)
	}
}

func TestCodeownersGitHubLocation(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		".github/CODEOWNERS": "# owners\n* @infra-team\n",
	})
	r := scan(dir)
	if r.Detected.Metadata.OwnerTeam.Value != "infra-team" {
		t.Errorf("expected infra-team, got %q", r.Detected.Metadata.OwnerTeam.Value)
	}
}

func TestCodeownersSkipsComments(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"CODEOWNERS": "# Global owners\n\n* @backend-team\n/docs/ @docs-team\n",
	})
	r := scan(dir)
	if r.Detected.Metadata.OwnerTeam.Value != "backend-team" {
		t.Errorf("expected backend-team, got %q", r.Detected.Metadata.OwnerTeam.Value)
	}
}

// --- Existing context files ---

func TestExistingSecurityContext(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		".security-context.yaml": "metadata:\n  schema_version: '1.0'\n",
	})
	r := scan(dir)
	if !r.ExistingContext.HasSecurityContext {
		t.Error("expected HasSecurityContext=true")
	}
}

func TestExistingScannerIgnoreFiles(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		".trivyignore":   "CVE-2024-1234\n",
		".semgrepignore": "tests/\n",
	})
	r := scan(dir)
	if len(r.ExistingContext.ScannerIgnoreFiles) != 2 {
		t.Errorf("expected 2 scanner ignore files, got %d", len(r.ExistingContext.ScannerIgnoreFiles))
	}
}

func TestExistingSecurityInsights(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"SECURITY-INSIGHTS.yml": "header:\n  schema-version: 1.0.0\n",
	})
	r := scan(dir)
	if r.ExistingContext.SecurityInsightsPath != "SECURITY-INSIGHTS.yml" {
		t.Errorf("expected SECURITY-INSIGHTS.yml, got %q", r.ExistingContext.SecurityInsightsPath)
	}
}

// --- Empty repo ---

func TestEmptyRepo(t *testing.T) {
	dir := t.TempDir()
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "not-deployed" {
		t.Errorf("expected not-deployed for empty repo, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
	if r.ExistingContext.HasSecurityContext {
		t.Error("expected HasSecurityContext=false for empty repo")
	}
	if r.Detected.SecurityProperties.RunsAsRoot.Detected {
		t.Error("expected runs_as_root not detected for empty repo")
	}
}

// --- Combined scenario ---

func TestFullKubernetesRepo(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"Dockerfile":             "FROM gcr.io/distroless/static:nonroot@sha256:abc123\nUSER nonroot\n",
		"deploy/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n      containers:\n      - securityContext:\n          privileged: false\n          readOnlyRootFilesystem: true\n",
		"deploy/netpol.yaml":     "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n",
		"deploy/ingress.yaml":    "apiVersion: networking.k8s.io/v1\nkind: Ingress\n",
		"CODEOWNERS":             "* @security-team\n",
		".trivyignore":           "CVE-2024-0001\n",
		".security-context.yaml": "metadata:\n  schema_version: '1.0'\n",
	})
	r := scan(dir)

	sp := r.Detected.SecurityProperties
	if sp.Platform.Value != "kubernetes" {
		t.Errorf("platform: expected kubernetes, got %q", sp.Platform.Value)
	}
	if sp.Exposure.Value != "public" {
		t.Errorf("exposure: expected public, got %q", sp.Exposure.Value)
	}

	runsAsRoot, ok := boolVal(sp.RunsAsRoot)
	if !ok || runsAsRoot {
		t.Errorf("runs_as_root: expected false, got detected=%v val=%v", ok, runsAsRoot)
	}
	priv, ok := boolVal(sp.Privileged)
	if !ok || priv {
		t.Errorf("privileged: expected false, got detected=%v val=%v", ok, priv)
	}
	ro, ok := boolVal(sp.ReadOnlyRoot)
	if !ok || !ro {
		t.Errorf("read_only_root: expected true, got detected=%v val=%v", ok, ro)
	}
	netIso, ok := boolVal(sp.NetworkIsolated)
	if !ok || !netIso {
		t.Errorf("network_isolated: expected true, got detected=%v val=%v", ok, netIso)
	}

	if r.Detected.Metadata.OwnerTeam.Value != "security-team" {
		t.Errorf("owner: expected security-team, got %q", r.Detected.Metadata.OwnerTeam.Value)
	}
	if len(r.Detected.Dependencies.BaseImages) != 1 {
		t.Fatalf("expected 1 base image, got %d", len(r.Detected.Dependencies.BaseImages))
	}
	if !r.Detected.Dependencies.BaseImages[0].Pinned {
		t.Error("expected base image to be pinned")
	}

	if !r.ExistingContext.HasSecurityContext {
		t.Error("expected HasSecurityContext=true")
	}
	if len(r.ExistingContext.ScannerIgnoreFiles) != 1 {
		t.Errorf("expected 1 scanner ignore file, got %d", len(r.ExistingContext.ScannerIgnoreFiles))
	}
}

// --- Kustomize ---

func TestPlatformKubernetesFromKustomize(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n",
	})
	r := scan(dir)
	if r.Detected.SecurityProperties.Platform.Value != "kubernetes" {
		t.Errorf("expected kubernetes, got %q", r.Detected.SecurityProperties.Platform.Value)
	}
}

// --- WAF / mTLS detection ---

func TestHasWAFFromMTLS(t *testing.T) {
	dir := setupRepo(t, map[string]string{
		"deploy/peer-auth.yaml": "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT\n",
	})
	r := scan(dir)
	val, ok := boolVal(r.Detected.SecurityProperties.HasWAF)
	if !ok || !val {
		t.Errorf("expected has_waf=true from mTLS STRICT, got detected=%v val=%v", ok, val)
	}
}
