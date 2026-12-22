// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025-present Datadog, Inc.

package ddtrivy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"syscall"

	"github.com/aquasecurity/trivy-db/pkg/db"
	trivycache "github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact"
	trivyartifact "github.com/aquasecurity/trivy/pkg/fanal/artifact"
	trivyartifactcontainer "github.com/aquasecurity/trivy/pkg/fanal/artifact/container"
	trivyartifactlocal "github.com/aquasecurity/trivy/pkg/fanal/artifact/local"
	trivyhandler "github.com/aquasecurity/trivy/pkg/fanal/handler"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
	trivyscanner "github.com/aquasecurity/trivy/pkg/scan"
	"github.com/aquasecurity/trivy/pkg/scan/langpkg"
	"github.com/aquasecurity/trivy/pkg/scan/local"
	"github.com/aquasecurity/trivy/pkg/scan/ospkg"
	trivytypes "github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vulnerability"

	fswalker "github.com/DataDog/ddtrivy/walker"

	"golang.org/x/exp/slices"
)

var trivyInitOnce sync.Once

var trivyDefaultSkipDirs = []string{
	// already included in Trivy's defaultSkipDirs
	// "**/.git",
	// "proc",
	// "sys",
	// "dev",

	"**/.cargo/git/**",
}

var osPkgDirs = []string{
	"etc/*",
	"lib/apk/db/*",
	"usr/lib/*",
	"usr/lib/sysimage/rpm/*",
	"var/lib/dpkg/*",
	"var/lib/rpm/*",
	"usr/share/rpm/*", // RHEL 9 for Edge
	"aarch64-bottlerocket-linux-gnu/sys-root/usr/lib/*",
	"aarch64-bottlerocket-linux-gnu/sys-root/usr/share/bottlerocket/*",
	"x86_64-bottlerocket-linux-gnu/sys-root/usr/lib/*",
	"x86_64-bottlerocket-linux-gnu/sys-root/usr/share/bottlerocket/*",
	"root/buildinfo/content_manifests/*",
	"usr/share/buildinfo/*",
}

var trivyAnalyzersAll = []analyzer.Type{
	// TypeOSes
	analyzer.TypeOSRelease,
	analyzer.TypeAlpine,
	analyzer.TypeAmazon,
	analyzer.TypeAzure,
	analyzer.TypeCBLMariner,
	analyzer.TypeDebian,
	analyzer.TypePhoton,
	analyzer.TypeCentOS,
	analyzer.TypeRocky,
	analyzer.TypeAlma,
	analyzer.TypeFedora,
	analyzer.TypeOracle,
	analyzer.TypeRedHatBase,
	analyzer.TypeCoreOS,
	// TypeOSes
	analyzer.TypeSUSE,
	analyzer.TypeUbuntu,
	analyzer.TypeUbuntuESM,
	analyzer.TypeApk,
	analyzer.TypeBottlerocketInventory,
	analyzer.TypeDpkg,
	analyzer.TypeDpkgLicense,
	analyzer.TypeRpm,
	analyzer.TypeRpmArchive,
	analyzer.TypeRpmqa,
	analyzer.TypeApkRepo,
	analyzer.TypeRapidFortCurated,
	// TypeLanguages
	analyzer.TypeBundler,
	analyzer.TypeGemSpec,
	analyzer.TypeCargo,
	analyzer.TypeComposer,
	analyzer.TypeJar,
	analyzer.TypePom,
	analyzer.TypeGradleLock,
	analyzer.TypeSbtLock,
	analyzer.TypeNpmPkgLock,
	analyzer.TypeNodePkg,
	analyzer.TypeYarn,
	analyzer.TypePnpm,
	analyzer.TypeBun,
	analyzer.TypeNuget,
	analyzer.TypeDotNetCore,
	analyzer.TypePackagesProps,
	analyzer.TypeCondaPkg,
	analyzer.TypeCondaEnv,
	analyzer.TypePythonPkg,
	analyzer.TypePythonPkgEgg,
	analyzer.TypePip,
	analyzer.TypePipenv,
	analyzer.TypePoetry,
	analyzer.TypeUv,
	analyzer.TypePyLock,
	analyzer.TypeGoBinary,
	analyzer.TypeGoMod,
	analyzer.TypeRustBinary,
	analyzer.TypeConanLock,
	analyzer.TypeCocoaPods,
	analyzer.TypeSwift,
	analyzer.TypePubSpecLock,
	analyzer.TypeMixLock,
	analyzer.TypeJulia,
	// TypeIndividualPkgs
	analyzer.TypeComposerVendor,
	// TypeConfigFiles
	analyzer.TypeAzureARM,
	analyzer.TypeCloudFormation,
	analyzer.TypeDockerfile,
	analyzer.TypeHelm,
	analyzer.TypeKubernetes,
	analyzer.TypeTerraform,
	analyzer.TypeTerraformPlanJSON,
	analyzer.TypeTerraformPlanSnapshot,
	analyzer.TypeYAML,
	analyzer.TypeJSON,
	analyzer.TypeAnsible,
	// Non-packaged
	analyzer.TypeExecutable,
	analyzer.TypeJavaRuntime,
	analyzer.TypeSBOM,
	// Image Config
	analyzer.TypeApkCommand,
	analyzer.TypeHistoryDockerfile,
	analyzer.TypeImageConfigSecret,
	// License
	analyzer.TypeLicenseFile,
	// Secrets
	analyzer.TypeSecret,
	// Cryptographic Assets
	analyzer.TypeCrypto,
	// Red Hat
	analyzer.TypeRedHatContentManifestType,
	analyzer.TypeRedHatDockerfileType,
	// Products
	typeSplunk,
	typeWebLogic,
}

// The product analyzers read software installed outside package managers.
// The Trivy fork defines their types, so they are spelled here as values:
// Trivy ignores a disabled type it does not register.
const (
	typeSplunk   = analyzer.Type("splunk")
	typeWebLogic = analyzer.Type("weblogic")
)

var productAnalyzers = []analyzer.Type{typeSplunk, typeWebLogic}

var osAnalyzers []analyzer.Type
var osAnalyzersOnce sync.Once

func getTrivyDisabledAnalyzers(allowedAnalyzers []analyzer.Type) []analyzer.Type {
	var disabledAnalyzers []analyzer.Type

	for _, a := range trivyAnalyzersAll {
		if !slices.Contains(allowedAnalyzers, a) {
			disabledAnalyzers = append(disabledAnalyzers, a)
		}
	}

	unique := make(map[analyzer.Type]struct{})
	for _, a := range disabledAnalyzers {
		unique[a] = struct{}{}
	}

	disabledAnalyzers = disabledAnalyzers[:0]
	for a := range unique {
		disabledAnalyzers = append(disabledAnalyzers, a)
	}

	return disabledAnalyzers
}

func excludeTrivyAnalyzer(allowedAnalyzers []analyzer.Type, filtered analyzer.Type) []analyzer.Type {
	analyzers := make([]analyzer.Type, 0, len(allowedAnalyzers))
	for _, a := range allowedAnalyzers {
		if a != filtered {
			analyzers = append(analyzers, a)
		}
	}
	return analyzers
}

func errorCallback(_ string, err error) error {
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if errors.Is(err, syscall.ESRCH) {
		// ignore "no such process" errors when walking /proc/<pid>
		return nil
	}
	if errors.Is(err, syscall.ENAMETOOLONG) {
		// A path that fits in PATH_MAX inside an image can exceed it below
		// the directory of its layer.
		return nil
	}
	return err
}

func looselyCompareAnalyzers(given []analyzer.Type, against []analyzer.Type) bool {
	target := make(map[analyzer.Type]struct{}, len(against))
	for _, val := range against {
		target[val] = struct{}{}
	}

	validated := make(map[analyzer.Type]struct{})

	for _, val := range given {
		// if already validated, skip
		// this allows to support duplicated entries
		if _, ok := validated[val]; ok {
			continue
		}

		// if this value is not in
		if _, ok := target[val]; !ok {
			return false
		}
		delete(target, val)
		validated[val] = struct{}{}
	}

	return len(target) == 0
}

func getArtifactOption(analyzers []analyzer.Type, parallel int) artifact.Option {
	option := trivyartifact.Option{
		Offline:           true,
		NoProgress:        true,
		DisabledAnalyzers: getTrivyDisabledAnalyzers(analyzers),
		Parallel:          parallel,
		SBOMSources:       []string{},
		DisabledHandlers:  []ftypes.HandlerType{ftypes.UnpackagedPostHandler},
		FileChecksumJar:   true,
		WalkerOption: walker.Option{
			ErrorCallback: errorCallback,
			SkipDirs:      trivyDefaultSkipDirs,
		},
		AnalyzerTimeout:     time.Duration(4 * time.Minute),
		PostAnalyzerTimeout: time.Duration(4 * time.Minute),
	}

	option.WalkerOption.SkipDirs = trivyDefaultSkipDirs

	if looselyCompareAnalyzers(analyzers, getOSAnalyzers()) {
		// Don't set option.WalkerOption.OnlyDirs since it's redundant with StaticPaths.
		// OS-only: all OS analyzers implement StaticPathAnalyzer, so Trivy
		// uses the StaticPaths code path. Each analyzer declares exactly
		// which directories to walk, making OnlyDirs redundant. OnlyDirs
		// must NOT be set here because it is incompatible with StaticPaths:
		// the walker resolves OnlyDirs patterns relative to each static
		// path subdirectory, producing invalid patterns that cause files
		// to be skipped.
	} else {
		option.WalkerOption.SkipDirs = append(
			option.WalkerOption.SkipDirs,
			"boot/**",
			"dev/**",
			"**/.local/share/{buildkit,containerd,docker,lxc,nerdctl}/**",
			"**/.local/share/containers/storage/**",
			"media/**",
			"mnt/**",
			"proc/**",
			"run/**",
			"sys/**",
			"sysroot/**",
			"tmp/**",
			"var/cache/**",
			"var/lib/buildkit/**",
			"var/lib/containerd/**",
			"var/lib/containerd-nydus/**",
			"var/lib/containerd-stargz-grpc/**",
			"var/lib/containers/**",
			"var/lib/docker/**",
			"var/lib/incus/**",
			"var/lib/k0s/containerd/**",
			"var/lib/k0s/kubelet/pods/**",
			"var/lib/k0s/kubelet/plugins/**/globalmount/**",
			"var/lib/k0s/kubelet/plugins/kubernetes.io/csi/volumeDevices/**",
			"var/lib/kubelet/pods/**",
			"var/lib/kubelet/plugins/**/globalmount/**",
			"var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/**",
			"var/lib/libvirt/**",
			"var/lib/lxc/**",
			"var/lib/lxd/**",
			"var/lib/machines/**",
			"var/lib/nerdctl/**",
			"var/lib/rancher/k3s/agent/containerd/**",
			"var/lib/rancher/k3s/storage/**",
			"var/lib/rancher/rke2/agent/containerd/**",
			"var/lib/snapd/**",
			"var/lib/soci-snapshotter-grpc/**",
			"var/log/**",
			"var/mnt/**",
			"var/run/**",
			"var/snap/docker/common/var-lib-docker/**",
			"var/snap/lxd/common/lxd/**",
			"var/snap/microk8s/common/default-storage/**",
			"var/snap/microk8s/common/run/**",
			"var/snap/microk8s/common/var/lib/containerd/**",
			"var/snap/microk8s/common/var/lib/kubelet/pods/**",
			"var/snap/microk8s/common/var/lib/kubelet/plugins/**/globalmount/**",
			"var/snap/microk8s/common/var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/**",
			"var/tmp/**",
		)
	}

	return option
}

func getOSAnalyzers() []analyzer.Type {
	osAnalyzersOnce.Do(func() {
		osAnalyzers = excludeTrivyAnalyzer(analyzer.TypeOSes, analyzer.TypeDpkgLicense)
		osAnalyzers = append(osAnalyzers, analyzer.TypeRedHatContentManifestType)
	})
	return osAnalyzers
}

// TrivyOptionsOS returns the default options for trivy to scan OS packages.
// See the comment in getArtifactOption for why OnlyDirs is not set.
func TrivyOptionsOS(parallel int) trivyartifact.Option {
	return getArtifactOption(getOSAnalyzers(), parallel)
}

// TrivyOptionsAllForHosts returns the default options for trivy to scan
// applications on possibly big hosts root filesystems.
// Because TypeIndividualPkgs and TypeExecutable do not implement
// StaticPathAnalyzer, Trivy falls back to full filesystem traversal.
// OnlyDirs is required here to restrict the walker's scope: without it the
// walker would traverse the entire filesystem. osPkgDirs must be included
// so that the OS analyzers' directories are visited during the full traversal.
func TrivyOptionsAllForHosts(parallel int) trivyartifact.Option {
	var allowedAnalyzers []analyzer.Type
	allowedAnalyzers = append(allowedAnalyzers, getOSAnalyzers()...)
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeIndividualPkgs...)
	// Enables the executable analyzer to retrieve version for nodejs, php and python interpreters.
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeExecutable)
	// Enables the java-runtime analyzer to retrieve version and vendor of Java runtimes.
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeJavaRuntime)
	allowedAnalyzers = append(allowedAnalyzers, productAnalyzers...)

	artifactOption := getArtifactOption(allowedAnalyzers, parallel)
	artifactOption.WalkerOption.OnlyDirs = append(osPkgDirs,
		"opt/**",
		"usr/local/**",
	)
	return artifactOption
}

// TrivyOptionsAll returns the default options for trivy to scan application and
// OS packages.
func TrivyOptionsAll(parallel int) trivyartifact.Option {
	var allowedAnalyzers []analyzer.Type
	// Enable the OS packages analyzers to fill the SystemInstalledFiles list with the list of files
	// installed by the package managers, so they are excluded from the other analyzers.
	// This requires access to the /lib/apk/db, /usr/lib/sysimage/rpm and /var/lib/dpkg directories.
	//
	// We remove specifically analyzer.TypeDpkgLicense included in TypeOSes from the list of
	// allowed analyzers to avoid license scanning.
	allowedAnalyzers = append(allowedAnalyzers, getOSAnalyzers()...)
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeLanguages...)
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeLockfiles...)
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeIndividualPkgs...)
	// Enables the executable analyzer to retrieve version for nodejs, php and python interpreters.
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeExecutable)
	// Enables the java-runtime analyzer to retrieve version and vendor of Java runtimes.
	allowedAnalyzers = append(allowedAnalyzers, analyzer.TypeJavaRuntime)

	return getArtifactOption(allowedAnalyzers, parallel)
}

// WithProductAnalyzers returns opt with the product analyzers enabled. They
// report Splunk and WebLogic installs, and belong in application scans of
// host root filesystems: an image scan analyzes each layer alone, which
// splits the WebLogic inventory.
func WithProductAnalyzers(opt trivyartifact.Option) trivyartifact.Option {
	opt.DisabledAnalyzers = slices.DeleteFunc(slices.Clone(opt.DisabledAnalyzers), func(a analyzer.Type) bool {
		return slices.Contains(productAnalyzers, a)
	})
	return opt
}

type artifactWithType struct {
	inner     artifact.Artifact
	forceType ftypes.ArtifactType
}

func (fa *artifactWithType) Inspect(ctx context.Context) (artifact.Reference, error) {
	ref, err := fa.inner.Inspect(ctx)
	ref.Type = fa.forceType
	return ref, err
}

func (fa *artifactWithType) Clean(ref artifact.Reference) error {
	return fa.inner.Clean(ref)
}

// ScanRootFS launches a trivy scan on a root filesystems. When the scan runs
// out of time after its walk, ScanRootFS returns the partial report with an
// error wrapping context.DeadlineExceeded.
func ScanRootFS(ctx context.Context, artifactOpts artifact.Option, trivyCache trivycache.Cache, rootFS string, artifactType ftypes.ArtifactType) (*trivytypes.Report, error) {
	// NOTE: the trivy cache key calculated based on the artifact options will
	// always be different because of this.
	wo := &artifactOpts.WalkerOption
	wo.OnlyDirs = rootFiles(rootFS, wo.OnlyDirs)
	wo.SkipDirs = rootFiles(rootFS, wo.SkipDirs)
	wo.SkipFiles = rootFiles(rootFS, wo.SkipFiles)
	fs := fswalker.NewFSWalker(rootFS, osDirs()...)
	trivyArtifact, err := trivyartifactlocal.NewArtifact(rootFS, trivyCache, fs, artifactOpts)
	if err != nil {
		return nil, fmt.Errorf("could not create local trivy artifact: %w", err)
	}

	wrapper := &artifactWithType{
		inner:     trivyArtifact,
		forceType: artifactType,
	}

	return Scan(ctx, wrapper, trivyCache)
}

// ScanOverlays launches a trivy scan on a local filesystem represened by a set of overlays.
func ScanOverlays(ctx context.Context, artifactOpts trivyartifact.Option, trivyCache trivycache.Cache, ctr ftypes.Container) (*trivytypes.Report, error) {
	fs := walker.NewFS()
	trivyArtifact, err := trivyartifactcontainer.NewArtifact(ctr, trivyCache, fs, artifactOpts)
	if err != nil {
		return nil, fmt.Errorf("unable to create artifact from fs: %w", err)
	}

	return Scan(ctx, trivyArtifact, trivyCache)
}

// Scan scans trivyArtifact for its SBOM. When the scan runs out of time after
// it analyzed the artifact, Scan returns the partial report with an error
// wrapping context.DeadlineExceeded.
func Scan(ctx context.Context, trivyArtifact trivyartifact.Artifact, trivyCache trivycache.LocalArtifactCache) (*trivytypes.Report, error) {
	trivyInitOnce.Do(func() {
		// Making sure the Unpackaged post handler relying on external DBs is
		// deregistered
		trivyhandler.DeregisterPostHandler(ftypes.UnpackagedPostHandler)
	})

	trivyOSScanner := ospkg.NewScanner()
	trivyLangScanner := langpkg.NewScanner()
	trivyVulnClient := vulnerability.NewClient(db.Config{})
	trivyApplier := applier.NewApplier(trivyCache)
	trivyLocalScanner := local.NewService(trivyApplier, trivyOSScanner, trivyLangScanner, trivyVulnClient)
	trivyScanner := trivyscanner.NewService(trivyLocalScanner, trivyArtifact)

	trivyReport, err := trivyScanner.ScanArtifact(ctx, trivytypes.ScanOptions{
		Scanners:            trivytypes.Scanners{trivytypes.SBOMScanner},
		ScanRemovedPackages: false,
		PkgTypes:            trivytypes.PkgTypes,
		PkgRelationships:    ftypes.Relationships,
	})
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("trivy scan failed: %w", err)
	}

	return &trivyReport, err
}

func rootFiles(root string, files []string) []string {
	s := make([]string, 0, len(files))
	for _, file := range files {
		s = append(s, filepath.Join(root, file))
	}
	return s
}

// osDirs returns the directories of the OS package databases, which a walk
// keeps even on a remote mount.
func osDirs() []string {
	dirs := make([]string, 0, len(osPkgDirs))
	for _, d := range osPkgDirs {
		dirs = append(dirs, strings.TrimSuffix(d, "/*"))
	}
	return dirs
}

// HasLinuxPackageFiles returns true when the target root file system contains
// a directory supported by Trivy's operating system packages analyzers.
func HasLinuxPackageFiles(rootFS string) (string, bool) {
	for _, dir := range osPkgDirs {
		name := strings.TrimRight(dir, "*") // Remove wildcards
		_, err := os.Stat(path.Join(rootFS, name))
		if err != nil {
			continue
		}
		return name, true
	}
	return "", false
}
