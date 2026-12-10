// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025-present Datadog, Inc.

package ddtrivy

import (
	"context"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	trivycache "github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fswalker "github.com/DataDog/ddtrivy/walker"
)

// getTrivyDisabledAnalyzers returns trivyAnalyzersAll minus the allowed
// analyzers, so an analyzer that Trivy registers outside that list runs in
// every scan.
func TestDisablesAnalyzersIsComplete(t *testing.T) {
	ag, err := analyzer.NewAnalyzerGroup(analyzer.AnalyzerOptions{})
	require.NoError(t, err)
	versions := ag.AnalyzerVersions()
	require.NotEmpty(t, versions.Analyzers, "Trivy registers no analyzers")
	disabled := getTrivyDisabledAnalyzers(nil)
	for _, registered := range []map[string]int{versions.Analyzers, versions.PostAnalyzers} {
		for _, name := range slices.Sorted(maps.Keys(registered)) {
			// TestScanRootFSPartialReport registers deadline for itself.
			if analyzer.Type(name) == (deadlineAnalyzer{}).Type() {
				continue
			}
			assert.Contains(t, disabled, analyzer.Type(name), "getTrivyDisabledAnalyzers(nil) is missing %s, which Trivy registers", name)
		}
	}
}

func TestFastOSScan(t *testing.T) {
	options := TrivyOptionsOS(1)
	assert.Nil(t, options.WalkerOption.OnlyDirs)
}

// osDirs holds the directories that a walk keeps on a remote mount: clean
// paths, free of glob patterns, the package databases among them.
func TestOSDirs(t *testing.T) {
	dirs := osDirs()
	assert.Subset(t, dirs, []string{"lib/apk/db", "usr/lib/sysimage/rpm", "var/lib/dpkg", "var/lib/rpm"})
	for _, d := range dirs {
		assert.Equal(t, path.Clean(d), d)
		assert.False(t, strings.ContainsAny(d, "*?[{"), d)
	}
}

func TestLooselyCompareAnalyzers(t *testing.T) {
	entries := []struct {
		name     string
		given    []analyzer.Type
		against  []analyzer.Type
		expected bool
	}{
		{
			name:     "empty lists",
			expected: true,
		},
		{
			name:     "os simple",
			given:    []analyzer.Type{"os"},
			against:  []analyzer.Type{"os"},
			expected: true,
		},
		{
			name:     "os duplicated",
			given:    []analyzer.Type{"os", "os"},
			against:  []analyzer.Type{"os"},
			expected: true,
		},
		{
			name:     "os wrong",
			given:    []analyzer.Type{"languages"},
			against:  []analyzer.Type{"os"},
			expected: false,
		},
		{
			name:     "languages and os",
			given:    []analyzer.Type{"os", "languages"},
			against:  []analyzer.Type{"os", "languages"},
			expected: true,
		},
		{
			name:     "languages and os 2",
			given:    []analyzer.Type{"languages", "os"},
			against:  []analyzer.Type{"os", "languages"},
			expected: true,
		},
	}

	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			assert.Equal(t, entry.expected, looselyCompareAnalyzers(entry.given, entry.against))
		})
	}
}

// The kubelet stages raw block volumes under volumeDevices, as device
// nodes or as files a device is bind mounted on, which go away when the
// volume detaches.
func TestTrivyOptionsAllSkipsVolumeDevices(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"opt/app/package.json",
		"var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/pvc-1/dev/7ab689dc",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("{}"), 0o755))
	}

	wo := TrivyOptionsAll(1).WalkerOption
	wo.OnlyDirs = rootFiles(root, wo.OnlyDirs)
	wo.SkipDirs = rootFiles(root, wo.SkipDirs)
	wo.SkipFiles = rootFiles(root, wo.SkipFiles)
	var got []string
	err := fswalker.NewFSWalker(root).Walk(context.Background(), root, wo, func(_ context.Context, p string, _ os.FileInfo, _ analyzer.Opener) error {
		got = append(got, p)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"opt/app/package.json"}, got)
}

// A vendor package such as splunkforwarder bundles Python packages under
// /opt, and its md5sums list their files. A host application scan reads the
// dpkg status alone, so those packages stay in the report.
func TestTrivyOptionsAllForHostsVendorPackages(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"etc/os-release":                            "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		"var/lib/dpkg/status":                       "Package: splunkforwarder\nStatus: install ok installed\nMaintainer: Splunk Inc. <releases@splunk.com>\nArchitecture: amd64\nVersion: 9.1.2\nDescription: Splunk Universal Forwarder\n",
		"var/lib/dpkg/info/splunkforwarder.md5sums": "d41d8cd98f00b204e9800998ecf8427e  opt/splunkforwarder/lib/python3.9/site-packages/requests-2.31.0.dist-info/METADATA\n",
		"opt/splunkforwarder/lib/python3.9/site-packages/requests-2.31.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}

	report, err := ScanRootFS(t.Context(), TrivyOptionsAllForHosts(1), trivycache.NewMemoryCache(), root, ftypes.TypeFilesystem)
	require.NoError(t, err)

	var pkgs []string
	for _, r := range report.Results {
		for _, p := range r.Packages {
			pkgs = append(pkgs, p.Name+"@"+p.Version)
		}
	}
	assert.Contains(t, pkgs, "splunkforwarder@9.1.2")
	assert.Contains(t, pkgs, "requests@2.31.0")
}

// deadlineAnalyzer fails as a post analyzer does when its
// PostAnalyzerTimeout ends it.
type deadlineAnalyzer struct{}

func (deadlineAnalyzer) Type() analyzer.Type                      { return "deadline" }
func (deadlineAnalyzer) Version() int                             { return 1 }
func (deadlineAnalyzer) Required(path string, _ os.FileInfo) bool { return path == "deadline" }
func (deadlineAnalyzer) StaticPaths() []string                    { return []string{"deadline"} }

func (deadlineAnalyzer) PostAnalyze(context.Context, analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	return nil, context.DeadlineExceeded
}

func init() {
	analyzer.RegisterPostAnalyzer("deadline", func(analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
		return deadlineAnalyzer{}, nil
	})
}

// A scan that runs out of time after its walk keeps the packages it found.
func TestScanRootFSPartialReport(t *testing.T) {
	root := t.TempDir()
	for name, data := range map[string]string{
		"etc/alpine-release":   "3.20.3\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r0\nA:x86_64\n\n",
		"deadline":             "\n",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(data), 0o644))
	}

	report, err := ScanRootFS(context.Background(), TrivyOptionsAll(1), trivycache.NewMemoryCache(), root, ftypes.TypeFilesystem)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotNil(t, report)
	var pkgs []string
	for _, r := range report.Results {
		for _, p := range r.Packages {
			pkgs = append(pkgs, p.Name+"@"+p.Version)
		}
	}
	assert.Equal(t, []string{"musl@1.2.5-r0"}, pkgs)
}

// A link at a static path resolves inside the scanned root, so an absolute
// one names nothing there.
func TestScanRootFSStaticPathLinks(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	outside := filepath.Join(dir, "outside")
	for name, data := range map[string]string{
		"root/etc/debian_version": "12.5\n",
		"outside/status":          "Package: outside\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n",
	} {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(data), 0o644))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(outside, "status"), filepath.Join(root, "var/lib/dpkg/status")))

	report, err := ScanRootFS(t.Context(), TrivyOptionsOS(1), trivycache.NewMemoryCache(), root, ftypes.TypeFilesystem)
	require.NoError(t, err)
	require.NotNil(t, report.Metadata.OS)
	assert.Equal(t, ftypes.Debian, report.Metadata.OS.Family)
	for _, r := range report.Results {
		for _, p := range r.Packages {
			assert.NotEqual(t, "outside", p.Name, "the scan read %s", outside)
		}
	}
}

// A Go binary in a bin directory is an application of its own, unless a
// package lists it in its md5sums.
func TestScanRootFSBinDirs(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	bin, err := os.ReadFile(exe)
	require.NoError(t, err)

	for _, tt := range []struct {
		name  string
		files map[string]string
		app   string
		want  bool
	}{
		{name: "outside any package in bin", app: "bin/app", want: true},
		{name: "outside any package in sbin", app: "sbin/app", want: true},
		{name: "outside any package in usr/bin", app: "usr/bin/app", want: true},
		{name: "outside any package in usr/sbin", app: "usr/sbin/app", want: true},
		{
			name: "in a Debian package",
			files: map[string]string{
				"etc/debian_version":            "12.5\n",
				"var/lib/dpkg/status":           "Package: app\nStatus: install ok installed\nMaintainer: Debian Go Packaging Team <team+pkg-go@tracker.debian.org>\nArchitecture: amd64\nVersion: 1.0\n",
				"var/lib/dpkg/info/app.md5sums": "d41d8cd98f00b204e9800998ecf8427e  usr/bin/app\n",
			},
			app:  "usr/bin/app",
			want: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range tt.files {
				p := filepath.Join(root, name)
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
				require.NoError(t, os.WriteFile(p, []byte(data), 0o644))
			}
			p := filepath.Join(root, tt.app)
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			require.NoError(t, os.WriteFile(p, bin, 0o755))

			report, err := ScanRootFS(t.Context(), TrivyOptionsAll(1), trivycache.NewMemoryCache(), root, ftypes.TypeFilesystem)
			require.NoError(t, err)
			var found bool
			for _, r := range report.Results {
				for _, pkg := range r.Packages {
					if r.Target == tt.app && pkg.Name == "github.com/stretchr/testify" {
						found = true
					}
				}
			}
			assert.Equal(t, tt.want, found, "testify from %s", tt.app)
		})
	}
}
