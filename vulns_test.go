// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025-present Datadog, Inc.

package ddtrivy

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	trivycache "github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	trivyartifact "github.com/aquasecurity/trivy/pkg/fanal/artifact"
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

// An OS-only scan walks the static paths of its analyzers. One enabled
// analyzer without static paths makes it walk the whole root.
func TestTrivyOptionsOSUsesStaticPaths(t *testing.T) {
	disabled := TrivyOptionsOS(1).DisabledAnalyzers
	ag, err := analyzer.NewAnalyzerGroup(analyzer.AnalyzerOptions{DisabledAnalyzers: disabled})
	require.NoError(t, err)
	_, ok := ag.StaticPaths(disabled)
	assert.True(t, ok, "an analyzer that TrivyOptionsOS enables has no static paths")
}

// The product analyzers run in application scans of host root filesystems
// alone.
func TestProductAnalyzers(t *testing.T) {
	// The test checks productAnalyzers against a list of its own.
	products := []analyzer.Type{"splunk", "weblogic"}
	all := TrivyOptionsAll(1)
	disabled := slices.Clone(all.DisabledAnalyzers)
	for _, tt := range []struct {
		name    string
		opt     trivyartifact.Option
		enabled bool
	}{
		{"TrivyOptionsOS", TrivyOptionsOS(1), false},
		{"TrivyOptionsAll", all, false},
		{"TrivyOptionsAllForHosts", TrivyOptionsAllForHosts(1), true},
		{"WithProductAnalyzers", WithProductAnalyzers(all), true},
		{"every analyzer disabled", trivyartifact.Option{DisabledAnalyzers: getTrivyDisabledAnalyzers(nil)}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, a := range products {
				assert.Equal(t, !tt.enabled, slices.Contains(tt.opt.DisabledAnalyzers, a), "%s disabled", a)
			}

			// WithProductAnalyzers enables the product analyzers and
			// leaves the other analyzers as they were.
			want := slices.DeleteFunc(slices.Clone(tt.opt.DisabledAnalyzers), func(a analyzer.Type) bool {
				return slices.Contains(products, a)
			})
			assert.ElementsMatch(t, want, WithProductAnalyzers(tt.opt).DisabledAnalyzers, "disabled after WithProductAnalyzers")
		})
	}
	assert.Equal(t, disabled, all.DisabledAnalyzers, "WithProductAnalyzers changed its argument")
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

// refusal is the error of a file that the opener refuses. It holds the cause
// of the refusal, and matches fs.ErrNotExist by its Is method alone.
type refusal struct{ error }

func (e refusal) Unwrap() error      { return e.error }
func (refusal) Is(target error) bool { return target == fs.ErrNotExist }

// errorCallback passes over a file that is gone, closed to the user, refused by
// the opener or past PATH_MAX, and lets the other errors fail the scan.
func TestErrorCallback(t *testing.T) {
	for _, cause := range []error{refusal{fs.ErrInvalid}, refusal{syscall.EIO}, syscall.EACCES, syscall.EPERM, syscall.ENOENT, syscall.ESRCH, syscall.ENAMETOOLONG} {
		assert.NoError(t, errorCallback("x", &fs.PathError{Op: "open", Path: "x", Err: cause}))
	}
	for _, errno := range []syscall.Errno{syscall.EIO, syscall.EMFILE, syscall.ENOMEM} {
		assert.ErrorIs(t, errorCallback("x", &fs.PathError{Op: "open", Path: "x", Err: errno}), errno)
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

// TestTrivyOptionsAllSkipsRuntimeDirs walks a root holding the storage of
// container runtimes, which an application scan passes over: their images,
// containers and pod volumes, and the raw block volumes that the kubelet
// stages under volumeDevices, as device nodes or as files a device is bind
// mounted on, which go away when the volume detaches.
func TestTrivyOptionsAllSkipsRuntimeDirs(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"opt/app/package.json",
		"var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/pvc-1/dev/7ab689dc",
		"var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/app/package.json",
		"var/lib/rancher/rke2/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/app/package.json",
		"var/snap/microk8s/common/run/containerd/io.containerd.runtime.v2.task/k8s.io/1/rootfs/app/package.json",
		"var/snap/microk8s/common/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/app/package.json",
		"var/snap/microk8s/common/var/lib/kubelet/pods/1/volumes/app/package.json",
		"var/snap/microk8s/common/var/lib/kubelet/plugins/kubernetes.io/csi/pv/1/globalmount/app/package.json",
		"var/snap/microk8s/common/default-storage/pvc-1/app/package.json",
		"var/lib/rancher/k3s/storage/pvc-1/app/package.json",
		"var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/app/package.json",
		"var/lib/k0s/kubelet/pods/1/volumes/app/package.json",
		"var/snap/docker/common/var-lib-docker/overlay2/1/diff/app/package.json",
		"home/alice/.local/share/containers/storage/overlay/1/diff/app/package.json",
		"home/alice/.local/share/docker/overlay2/1/diff/app/package.json",
		"home/alice/.local/share/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/app/package.json",
		"home/alice/.local/share/buildkit/runc-overlayfs/snapshots/snapshots/1/fs/app/package.json",
		"home/bob/.local/share/lxc/c1/rootfs/app/package.json",
		"home/bob/.local/share/nerdctl/1935db59/volumes/default/v1/_data/app/package.json",
		"var/lib/nerdctl/1935db59/volumes/default/v1/_data/app/package.json",
		"var/lib/containerd-stargz-grpc/snapshotter/snapshots/1/fs/app/package.json",
		"var/lib/containerd-nydus/snapshots/1/fs/app/package.json",
		"var/lib/soci-snapshotter-grpc/snapshotter/snapshots/1/fs/app/package.json",
		"root/.local/share/containers/storage/overlay/1/diff/app/package.json",
		"var/home/core/.local/share/containers/storage/overlay/1/diff/app/package.json",
		"var/lib/jenkins/.local/share/containers/storage/overlay/1/diff/app/package.json",
		"var/mnt/data/app/package.json",
		"var/lib/k0s/kubelet/plugins/kubernetes.io/csi/pv/1/globalmount/app/package.json",
		"var/lib/k0s/kubelet/plugins/kubernetes.io/csi/volumeDevices/pvc-1/dev/7ab689dc",
		"var/snap/microk8s/common/var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/pvc-1/dev/7ab689dc",
		"var/lib/buildkit/runc-overlayfs/snapshots/snapshots/1/fs/app/package.json",
		"var/lib/lxc/c1/rootfs/app/package.json",
		"var/lib/lxd/containers/c1/rootfs/app/package.json",
		"var/lib/incus/storage-pools/default/containers/c1/rootfs/app/package.json",
		"var/snap/lxd/common/lxd/storage-pools/default/containers/c1/rootfs/app/package.json",
		"var/lib/machines/m1/app/package.json",
		"home/alice/app/package.json",
		"var/home/core/app/package.json",
		"home/alice/.local/share/containers/podman-desktop/extensions/ext/package.json",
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
	assert.ElementsMatch(t, []string{
		"home/alice/app/package.json",
		"home/alice/.local/share/containers/podman-desktop/extensions/ext/package.json",
		"opt/app/package.json",
		"var/home/core/app/package.json",
	}, got)
}

// salt-common from the Salt Project names the Debian Salt Team as its
// maintainer, so Trivy classes it as official. It bundles Python packages
// under /opt, and its md5sums list their files. A host application scan
// skips the md5sums, so those packages stay in the report.
func TestTrivyOptionsAllForHostsVendorPackages(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"etc/os-release":                        "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		"var/lib/dpkg/status":                   "Package: salt-common\nStatus: install ok installed\nMaintainer: Debian Salt Team <pkg-salt-team@lists.alioth.debian.org>\nArchitecture: amd64\nVersion: 3006.9\nDescription: shared libraries that salt requires for all packages\n",
		"var/lib/dpkg/info/salt-common.md5sums": "d41d8cd98f00b204e9800998ecf8427e  opt/saltstack/salt/lib/python3.10/site-packages/requests-2.32.3.dist-info/METADATA\n",
		"opt/saltstack/salt/lib/python3.10/site-packages/requests-2.32.3.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n",
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}

	scan := func(opt trivyartifact.Option) []string {
		report, err := ScanRootFS(t.Context(), opt, trivycache.NewMemoryCache(), root, ftypes.TypeFilesystem)
		require.NoError(t, err)
		var pkgs []string
		for _, r := range report.Results {
			for _, p := range r.Packages {
				pkgs = append(pkgs, p.Name+"@"+p.Version)
			}
		}
		return pkgs
	}
	pkgs := scan(TrivyOptionsAllForHosts(1))
	assert.Contains(t, pkgs, "salt-common@3006.9")
	assert.Contains(t, pkgs, "requests@2.32.3")

	// TrivyOptionsAll reads the md5sums, which hide the files of an official
	// deb. It reports requests once the md5sums are gone.
	pkgs = scan(TrivyOptionsAll(1))
	assert.Contains(t, pkgs, "salt-common@3006.9")
	assert.NotContains(t, pkgs, "requests@2.32.3")
	require.NoError(t, os.Remove(filepath.Join(root, "var/lib/dpkg/info/salt-common.md5sums")))
	assert.Contains(t, scan(TrivyOptionsAll(1)), "requests@2.32.3")
}

// dpkg writes md5sums for the splunkforwarder deb at install.
// TrivyOptionsAll skips the files of official debs, so WithProductAnalyzers
// finds the forwarder only while Splunk's debs count as third-party.
func TestScanRootFSProducts(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"etc/os-release":      "ID=ubuntu\nVERSION_ID=\"22.04\"\n",
		"var/lib/dpkg/status": "Package: splunkforwarder\nStatus: install ok installed\nMaintainer: Splunk Inc. <info@splunk.com>\nArchitecture: amd64\nVersion: 9.4.14\nDescription: Splunk\n",
		"var/lib/dpkg/info/splunkforwarder.md5sums": "2bb6ddbd47cefa349749ef7e9e7a38c6  opt/splunkforwarder/etc/splunk.version\n" +
			"d41d8cd98f00b204e9800998ecf8427e  opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest\n",
		"opt/splunkforwarder/etc/splunk.version":                                       "VERSION=9.4.14\nBUILD=ef36026efe9c\nPRODUCT=splunk\nPLATFORM=Linux-x86_64\n",
		"opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest": "",
		"opt/oracle/products/inventory/registry.xml": `<registry xmlns="http://xmlns.oracle.com/cie/gdr/rgy"><distributions>
<distribution status="installed" name="Infrastructure" version="14.1.2.0.0"><features>
<feature status="installed" name="wls_coreServerComp" version="14.1.2.0.0"><components>
<component status="installed" name="oracle.wls.core.app.server" version="14.1.2.0.0"><patches>
<patch install-date="2026-07-02T10:00:00.000Z" patch-id="38312345" status="installed"/>
</patches></component></components></feature></features></distribution></distributions></registry>`,
		"opt/oracle/products/inventory/patches/38312345.xml": `<patch-def patch-id="38312345" description="WLS PATCH SET UPDATE 14.1.2.0.260622" xmlns="http://xmlns.oracle.com/cie/gdr/pch">
<components><component name="oracle.wls.core.app.server" version="14.1.2.0.0"/></components></patch-def>`,
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}

	products := []string{
		"pkg:generic/oracle/weblogic-server@14.1.2.0.260622 Oracle Corporation opt/oracle/products",
		"pkg:generic/splunk/universal-forwarder@9.4.14 Splunk Inc. opt/splunkforwarder",
	}
	for _, tt := range []struct {
		name string
		opt  trivyartifact.Option
		want []string
	}{
		{"TrivyOptionsAllForHosts", TrivyOptionsAllForHosts(1), products},
		{"WithProductAnalyzers", WithProductAnalyzers(TrivyOptionsAll(1)), products},
		{"TrivyOptionsAll", TrivyOptionsAll(1), nil},
		{"TrivyOptionsOS", TrivyOptionsOS(1), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report, err := ScanRootFS(t.Context(), tt.opt, trivycache.NewMemoryCache(), root, ftypes.TypeFilesystem)
			require.NoError(t, err)
			var got []string
			for _, r := range report.Results {
				for _, p := range r.Packages {
					if r.Type == ftypes.Splunk || r.Type == ftypes.WebLogic {
						got = append(got, p.Identifier.PURL.String()+" "+p.Maintainer+" "+p.FilePath)
					}
				}
			}
			slices.Sort(got)
			assert.Equal(t, tt.want, got)
		})
	}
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
					if r.Target == tt.app && pkg.Name == "stdlib" {
						found = true
					}
				}
			}
			assert.Equal(t, tt.want, found, "stdlib from %s", tt.app)
		})
	}
}
