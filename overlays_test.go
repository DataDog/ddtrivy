// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ddtrivy

import (
	"os"
	"path"
	"strings"
	"testing"

	trivycache "github.com/aquasecurity/trivy/pkg/cache"
	trivyartifact "github.com/aquasecurity/trivy/pkg/fanal/artifact"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testImageID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	testDiffID  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// layerContainer is a container whose single layer is the directory it names.
type layerContainer string

func (c layerContainer) Name() string { return "test" }

func (c layerContainer) ID() (string, error) { return testImageID, nil }

func (c layerContainer) ConfigFile() (*v1.ConfigFile, error) {
	h, err := v1.NewHash(testDiffID)
	if err != nil {
		return nil, err
	}
	return &v1.ConfigFile{RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{h}}}, nil
}

func (c layerContainer) Layers() []ftypes.LayerPath {
	return []ftypes.LayerPath{{DiffID: testDiffID, Path: string(c)}}
}

func (c layerContainer) LayerByDiffID(string) (ftypes.LayerPath, error) { return c.Layers()[0], nil }

func (c layerContainer) LayerByDigest(string) (ftypes.LayerPath, error) { return c.Layers()[0], nil }

func (c layerContainer) RepoTags() []string { return nil }

func (c layerContainer) RepoDigests() []string { return nil }

// TestScanOverlaysLongPaths checks that a scan of a layer passes over a file
// and a directory whose paths fit in PATH_MAX inside the image and exceed it
// below the directory of the layer.
func TestScanOverlaysLongPaths(t *testing.T) {
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer r.Close()
	deep := strings.Repeat(strings.Repeat("d", 200)+"/", 19)
	for name, data := range map[string]string{
		deep + strings.Repeat("e", 250) + "/file": "",
		deep + strings.Repeat("f", 250):           "",
		"etc/debian_version":                      "12.5\n",
		"var/lib/dpkg/status":                     "Package: app\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n",
	} {
		require.Less(t, len("/"+name), 4096)
		require.NoError(t, r.MkdirAll(path.Dir(name), 0o755))
		require.NoError(t, r.WriteFile(name, []byte(data), 0o644))
	}

	for _, tt := range []struct {
		name string
		opt  trivyartifact.Option
	}{
		{"TrivyOptionsAll", TrivyOptionsAll(1)},
		{"TrivyOptionsOS", TrivyOptionsOS(1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report, err := ScanOverlays(t.Context(), tt.opt, trivycache.NewMemoryCache(), layerContainer(dir))
			require.NoError(t, err)
			var pkgs []string
			for _, r := range report.Results {
				for _, p := range r.Packages {
					pkgs = append(pkgs, p.Name+"@"+p.Version)
				}
			}
			assert.Equal(t, []string{"app@1.0"}, pkgs)
		})
	}
}
