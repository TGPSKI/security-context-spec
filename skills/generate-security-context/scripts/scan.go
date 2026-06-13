// Copyright 2026 Tyler Pate (TGPSKI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type ScanResult struct {
	Detected        DetectedContext `yaml:"detected"`
	ExistingContext ExistingContext `yaml:"existing_context"`
}

type DetectedContext struct {
	Metadata           DetectedMetadata           `yaml:"metadata"`
	SecurityProperties DetectedSecurityProperties `yaml:"security_properties"`
	Dependencies       DetectedDependencies       `yaml:"dependencies"`
}

type DetectedMetadata struct {
	Repo      StringDetection `yaml:"repo"`
	OwnerTeam StringDetection `yaml:"owner_team"`
}

type DetectedSecurityProperties struct {
	Platform        StringDetection `yaml:"platform"`
	Exposure        StringDetection `yaml:"exposure"`
	Ephemeral       BoolDetection   `yaml:"ephemeral"`
	RunsAsRoot      BoolDetection   `yaml:"runs_as_root"`
	Privileged      BoolDetection   `yaml:"privileged"`
	ReadOnlyRoot    BoolDetection   `yaml:"read_only_root"`
	HasWAF          BoolDetection   `yaml:"has_waf"`
	NetworkIsolated BoolDetection   `yaml:"network_isolated"`
}

type DetectedDependencies struct {
	BaseImages []DetectedBaseImage `yaml:"base_images,omitempty"`
}

type DetectedBaseImage struct {
	Image  string `yaml:"image"`
	Pinned bool   `yaml:"pinned"`
	EOL    bool   `yaml:"eol"`
	Source string `yaml:"source"`
}

type ExistingContext struct {
	HasSecurityContext   bool     `yaml:"has_security_context"`
	SecurityContextPath  string   `yaml:"security_context_path,omitempty"`
	CodeownersPath       string   `yaml:"codeowners_path,omitempty"`
	VEXFiles             []string `yaml:"vex_files,omitempty"`
	ScannerIgnoreFiles   []string `yaml:"scanner_ignore_files,omitempty"`
	SecurityInsightsPath string   `yaml:"security_insights_path,omitempty"`
}

type StringDetection struct {
	Value  string `yaml:"value"`
	Source string `yaml:"source"`
}

type BoolDetection struct {
	Value    *bool  `yaml:"value"`
	Source   string `yaml:"source,omitempty"`
	Detected bool   `yaml:"detected"`
}

func boolDetected(val bool, source string) BoolDetection {
	return BoolDetection{Value: &val, Source: source, Detected: true}
}

func boolUnknown() BoolDetection {
	return BoolDetection{Detected: false}
}

var (
	eolImages = map[string]bool{
		"centos:6": true, "centos:7": true, "centos:8": true,
		"ubuntu:14.04": true, "ubuntu:16.04": true, "ubuntu:18.04": true,
		"debian:9": true, "debian:10": true,
		"alpine:3.12": true, "alpine:3.13": true, "alpine:3.14": true, "alpine:3.15": true,
		"python:3.7": true, "python:3.8": true,
		"node:14": true, "node:16": true,
	}

	reFrom         = regexp.MustCompile(`(?i)^FROM\s+(\S+)`)
	reUser         = regexp.MustCompile(`(?i)^USER\s+(\S+)`)
	reKind         = regexp.MustCompile(`(?i)^kind:\s*(\S+)`)
	rePrivileged   = regexp.MustCompile(`(?i)privileged:\s*(true|false)`)
	reRunAsNonRoot = regexp.MustCompile(`(?i)runAsNonRoot:\s*(true|false)`)
	reReadOnlyRoot = regexp.MustCompile(`(?i)readOnlyRootFilesystem:\s*(true|false)`)
	reRunAsUser    = regexp.MustCompile(`(?i)runAsUser:\s*(\d+)`)
	reMTLS         = regexp.MustCompile(`(?i)\bmtls\b`)
	reStrict       = regexp.MustCompile(`(?i)\bmode:\s*STRICT\b`)
	reWAF          = regexp.MustCompile(`(?i)(cloudflare|aws.?waf|akamai|cloudfront|fastly)`)
)

func main() {
	dir := "."
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}

	result := scan(dir)

	enc := yaml.NewEncoder(os.Stdout)
	enc.SetIndent(2)
	if err := enc.Encode(result); err != nil {
		fmt.Fprintf(os.Stderr, "error encoding output: %v\n", err)
		os.Exit(1)
	}
}

func scan(root string) ScanResult {
	var r ScanResult

	r.Detected.Metadata.Repo = detectRepo(root)
	r.Detected.Metadata.OwnerTeam = detectOwner(root)

	r.ExistingContext = detectExistingContext(root)

	dockerfiles := findFiles(root, "Dockerfile", "Containerfile")
	k8sManifests := findK8sManifests(root)
	serverlessFiles := findFiles(root, "serverless.yml", "serverless.ts", "serverless.yaml")
	samFiles := findSAMTemplates(root)
	ecsFiles := findFiles(root, "task-definition.json")
	helmCharts := findFiles(root, "Chart.yaml")
	kustomize := findFiles(root, "kustomization.yaml", "kustomization.yml")

	r.Detected.SecurityProperties = detectSecurityProperties(
		root, dockerfiles, k8sManifests, serverlessFiles, samFiles, ecsFiles, helmCharts, kustomize,
	)
	r.Detected.Dependencies.BaseImages = detectBaseImages(root, dockerfiles)

	return r
}

func detectRepo(root string) StringDetection {
	cmd := exec.Command("git", "-C", root, "remote", "get-url", "origin")
	out, err := cmd.Output()
	if err != nil {
		return StringDetection{Source: "not detected — no git remote"}
	}
	url := strings.TrimSpace(string(out))
	repo := gitURLToRepo(url)
	return StringDetection{Value: repo, Source: "git remote origin"}
}

func gitURLToRepo(url string) string {
	url = strings.TrimSuffix(url, ".git")
	if strings.Contains(url, "://") {
		parts := strings.SplitN(url, "://", 2)
		if len(parts) == 2 {
			path := strings.SplitN(parts[1], "/", 2)
			if len(path) == 2 {
				return path[1]
			}
		}
	}
	if strings.Contains(url, "@") {
		parts := strings.SplitN(url, ":", 2)
		if len(parts) == 2 {
			return parts[1]
		}
	}
	return url
}

func detectOwner(root string) StringDetection {
	candidates := []string{
		filepath.Join(root, "CODEOWNERS"),
		filepath.Join(root, ".github", "CODEOWNERS"),
		filepath.Join(root, "docs", "CODEOWNERS"),
	}
	for _, path := range candidates {
		if team := parseCodeowners(path); team != "" {
			rel, _ := filepath.Rel(root, path)
			return StringDetection{Value: team, Source: rel}
		}
	}
	return StringDetection{Source: "not detected — no CODEOWNERS"}
}

func parseCodeowners(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			owner := fields[1]
			owner = strings.TrimPrefix(owner, "@")
			return owner
		}
	}
	return ""
}

func detectExistingContext(root string) ExistingContext {
	var ctx ExistingContext

	scPath := filepath.Join(root, ".security-context.yaml")
	if _, err := os.Stat(scPath); err == nil {
		ctx.HasSecurityContext = true
		ctx.SecurityContextPath = ".security-context.yaml"
	}

	for _, p := range []string{"CODEOWNERS", ".github/CODEOWNERS"} {
		full := filepath.Join(root, p)
		if _, err := os.Stat(full); err == nil {
			ctx.CodeownersPath = p
			break
		}
	}

	siPath := filepath.Join(root, "SECURITY-INSIGHTS.yml")
	if _, err := os.Stat(siPath); err == nil {
		ctx.SecurityInsightsPath = "SECURITY-INSIGHTS.yml"
	}

	for _, pattern := range []string{"*.vex.json", ".vex.json", "vex/*.json", "*.cdx.json"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		for _, m := range matches {
			rel, _ := filepath.Rel(root, m)
			ctx.VEXFiles = append(ctx.VEXFiles, rel)
		}
	}

	for _, name := range []string{".trivyignore", ".snyk", ".semgrepignore", ".checkov.yaml"} {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			ctx.ScannerIgnoreFiles = append(ctx.ScannerIgnoreFiles, name)
		}
	}

	return ctx
}

func detectSecurityProperties(
	root string,
	dockerfiles, k8sManifests, serverlessFiles, samFiles, ecsFiles, helmCharts, kustomize []string,
) DetectedSecurityProperties {
	var sp DetectedSecurityProperties

	sp.Platform = detectPlatform(root, dockerfiles, k8sManifests, serverlessFiles, samFiles, ecsFiles, helmCharts, kustomize)
	sp.Exposure = detectExposure(root, k8sManifests)
	sp.Ephemeral = detectEphemeral(sp.Platform.Value, serverlessFiles, samFiles)
	sp.RunsAsRoot = detectRunsAsRoot(root, dockerfiles, k8sManifests)
	sp.Privileged = detectPrivileged(root, k8sManifests)
	sp.ReadOnlyRoot = detectReadOnlyRoot(root, k8sManifests)
	sp.HasWAF = detectHasWAF(root, k8sManifests)
	sp.NetworkIsolated = detectNetworkIsolated(root, k8sManifests)

	return sp
}

func relPath(root, path string) string {
	r, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return r
}

func detectPlatform(root string, dockerfiles, k8s, serverless, sam, ecs, helm, kustomize []string) StringDetection {
	if len(serverless) > 0 {
		rel, _ := filepath.Rel(root, serverless[0])
		return StringDetection{Value: "lambda", Source: rel}
	}
	if len(sam) > 0 {
		rel, _ := filepath.Rel(root, sam[0])
		return StringDetection{Value: "lambda", Source: rel + " (SAM template)"}
	}
	if len(ecs) > 0 {
		rel, _ := filepath.Rel(root, ecs[0])
		return StringDetection{Value: "ecs", Source: rel}
	}
	if len(k8s) > 0 || len(helm) > 0 || len(kustomize) > 0 {
		source := "kubernetes manifests"
		if len(helm) > 0 {
			source = "Chart.yaml (Helm)"
		}
		if len(kustomize) > 0 {
			source = "kustomization.yaml"
		}
		for _, f := range k8s {
			if containsKind(f, "Route") {
				return StringDetection{Value: "openshift", Source: source + " + Route resource"}
			}
			if containsKind(f, "DeploymentConfig") {
				return StringDetection{Value: "openshift", Source: source + " + DeploymentConfig"}
			}
		}
		return StringDetection{Value: "kubernetes", Source: source}
	}
	if len(dockerfiles) > 0 {
		rel, _ := filepath.Rel(root, dockerfiles[0])
		return StringDetection{Value: "kubernetes", Source: rel + " (containerized, platform assumed)"}
	}
	return StringDetection{Value: "not-deployed", Source: "no deployment files found"}
}

func detectExposure(root string, k8sManifests []string) StringDetection {
	for _, f := range k8sManifests {
		if containsKind(f, "Ingress") || containsKind(f, "Route") || containsKind(f, "VirtualService") {
			return StringDetection{Value: "public", Source: relPath(root, f) + " (Ingress/Route/VirtualService found)"}
		}
	}
	return StringDetection{Source: "not detected — no Ingress/Route found"}
}

func detectEphemeral(platform string, serverless, sam []string) BoolDetection {
	if platform == "lambda" {
		source := "serverless platform"
		if len(serverless) > 0 {
			source = serverless[0]
		} else if len(sam) > 0 {
			source = sam[0]
		}
		return boolDetected(true, source)
	}
	return boolUnknown()
}

func detectRunsAsRoot(root string, dockerfiles, k8sManifests []string) BoolDetection {
	for _, f := range k8sManifests {
		if val, line := searchFile(f, reRunAsNonRoot); val != "" {
			if strings.Contains(val, "true") {
				return boolDetected(false, fmt.Sprintf("%s L%d: runAsNonRoot: true", relPath(root, f), line))
			}
		}
		if val, line := searchFile(f, reRunAsUser); val != "" {
			uid := reRunAsUser.FindStringSubmatch(val)
			if len(uid) > 1 && uid[1] != "0" {
				return boolDetected(false, fmt.Sprintf("%s L%d: runAsUser: %s", relPath(root, f), line, uid[1]))
			}
			if len(uid) > 1 && uid[1] == "0" {
				return boolDetected(true, fmt.Sprintf("%s L%d: runAsUser: 0", relPath(root, f), line))
			}
		}
	}
	for _, f := range dockerfiles {
		lastUser := ""
		lastLine := 0
		forEachLine(f, func(line string, n int) {
			if m := reUser.FindStringSubmatch(line); len(m) > 1 {
				lastUser = m[1]
				lastLine = n
			}
		})
		if lastUser != "" {
			isRoot := lastUser == "root" || lastUser == "0"
			return boolDetected(isRoot, fmt.Sprintf("%s L%d: USER %s", relPath(root, f), lastLine, lastUser))
		}
		return boolDetected(true, fmt.Sprintf("%s: no USER directive (defaults to root)", relPath(root, f)))
	}
	return boolUnknown()
}

func detectPrivileged(root string, k8sManifests []string) BoolDetection {
	for _, f := range k8sManifests {
		if val, line := searchFile(f, rePrivileged); val != "" {
			isPriv := strings.Contains(val, "true")
			return boolDetected(isPriv, fmt.Sprintf("%s L%d", relPath(root, f), line))
		}
	}
	return boolUnknown()
}

func detectReadOnlyRoot(root string, k8sManifests []string) BoolDetection {
	for _, f := range k8sManifests {
		if val, line := searchFile(f, reReadOnlyRoot); val != "" {
			isRO := strings.Contains(val, "true")
			return boolDetected(isRO, fmt.Sprintf("%s L%d", relPath(root, f), line))
		}
	}
	return boolUnknown()
}

func detectHasWAF(root string, k8sManifests []string) BoolDetection {
	for _, f := range k8sManifests {
		_, mtlsLine := searchFile(f, reMTLS)
		_, strictLine := searchFile(f, reStrict)
		if mtlsLine > 0 && strictLine > 0 {
			return boolDetected(true, fmt.Sprintf("%s: mTLS STRICT", relPath(root, f)))
		}
	}
	ciFiles := findFiles(root, ".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml", "Jenkinsfile")
	for _, f := range ciFiles {
		if _, line := searchFile(f, reWAF); line > 0 {
			return boolDetected(true, fmt.Sprintf("%s L%d: WAF reference", relPath(root, f), line))
		}
	}
	return boolUnknown()
}

func detectNetworkIsolated(root string, k8sManifests []string) BoolDetection {
	for _, f := range k8sManifests {
		if containsKind(f, "NetworkPolicy") {
			return boolDetected(true, fmt.Sprintf("%s: NetworkPolicy resource", relPath(root, f)))
		}
	}
	return boolUnknown()
}

func detectBaseImages(root string, dockerfiles []string) []DetectedBaseImage {
	var images []DetectedBaseImage
	for _, f := range dockerfiles {
		forEachLine(f, func(line string, n int) {
			if m := reFrom.FindStringSubmatch(line); len(m) > 1 {
				img := m[1]
				if strings.ToLower(img) == "scratch" {
					return
				}
				bi := DetectedBaseImage{
					Image:  img,
					Pinned: strings.Contains(img, "@sha256:"),
					Source: fmt.Sprintf("%s L%d", relPath(root, f), n),
				}
				base := strings.Split(img, ":")[0]
				base = strings.Split(base, "@")[0]
				tag := ""
				if parts := strings.SplitN(img, ":", 2); len(parts) == 2 {
					tag = strings.Split(parts[1], "@")[0]
				}
				check := filepath.Base(base) + ":" + tag
				if eolImages[check] {
					bi.EOL = true
				}
				images = append(images, bi)
			}
		})
	}
	return images
}

// --- File helpers ---

func findFiles(root string, patterns ...string) []string {
	var results []string
	for _, pattern := range patterns {
		if strings.Contains(pattern, "*") {
			matches, _ := filepath.Glob(filepath.Join(root, pattern))
			results = append(results, matches...)
			continue
		}
		// Check root-level first
		path := filepath.Join(root, pattern)
		if _, err := os.Stat(path); err == nil {
			results = append(results, path)
		}
	}
	// Walk for Dockerfiles and Containerfiles in subdirectories
	for _, name := range patterns {
		if name == "Dockerfile" || name == "Containerfile" {
			filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
				if err != nil || info == nil || info.IsDir() {
					if info != nil && (info.Name() == ".git" || info.Name() == "node_modules" || info.Name() == "vendor") {
						return filepath.SkipDir
					}
					return nil
				}
				if info.Name() == name {
					already := false
					for _, r := range results {
						if r == path {
							already = true
							break
						}
					}
					if !already {
						results = append(results, path)
					}
				}
				return nil
			})
		}
	}
	return results
}

func findK8sManifests(root string) []string {
	var manifests []string
	dirs := []string{"deploy", "k8s", "manifests", "kubernetes", "helm", "charts", "base", "overlays"}
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			if info != nil && info.Name() == ".git" {
				return filepath.SkipDir
			}
			if info != nil && info.Name() == "node_modules" {
				return filepath.SkipDir
			}
			if info != nil && info.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		inDeployDir := false
		for _, d := range dirs {
			if strings.HasPrefix(rel, d+"/") || strings.HasPrefix(rel, "."+d+"/") {
				inDeployDir = true
				break
			}
		}
		if !inDeployDir {
			return nil
		}
		if hasK8sKind(path) {
			manifests = append(manifests, path)
		}
		return nil
	})
	return manifests
}

func findSAMTemplates(root string) []string {
	candidates := findFiles(root, "template.yaml", "template.yml")
	var sam []string
	for _, f := range candidates {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if strings.Contains(string(data), "AWSTemplateFormatVersion") ||
			strings.Contains(string(data), "AWS::Serverless") {
			sam = append(sam, f)
		}
	}
	return sam
}

func hasK8sKind(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if reKind.MatchString(scanner.Text()) {
			return true
		}
	}
	return false
}

func containsKind(path, kind string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if m := reKind.FindStringSubmatch(line); len(m) > 1 {
			if strings.EqualFold(m[1], kind) {
				return true
			}
		}
	}
	return false
}

func searchFile(path string, re *regexp.Regexp) (string, int) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	n := 0
	for scanner.Scan() {
		n++
		line := scanner.Text()
		if re.MatchString(line) {
			return line, n
		}
	}
	return "", 0
}

func forEachLine(path string, fn func(string, int)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	n := 0
	for scanner.Scan() {
		n++
		fn(scanner.Text(), n)
	}
}
