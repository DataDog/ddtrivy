// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

// Package walker holds the trivy walkers
package walker

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
)

func TestFS_Walk(t *testing.T) {
	tests := []struct {
		name      string
		option    walker.Option
		rootDir   string
		analyzeFn walker.WalkFunc
		wantErr   string
	}{
		{
			name:    "happy path",
			rootDir: "testdata/fs",
			analyzeFn: func(_ context.Context, filePath string, _ os.FileInfo, opener analyzer.Opener) error {
				if filePath == "bar" {
					got, err := opener()
					require.NoError(t, err)

					b, err := io.ReadAll(got)
					require.NoError(t, err)

					assert.Equal(t, "bar\n", string(b))
				}
				return nil
			},
		},
		{
			name:    "skip file",
			rootDir: "testdata/fs",
			option: walker.Option{
				SkipFiles: []string{"bar"},
			},
			analyzeFn: func(_ context.Context, filePath string, _ os.FileInfo, _ analyzer.Opener) error {
				if filePath == "bar" {
					assert.Fail(t, "skip files error", "%s should be skipped", filePath)
				}
				return nil
			},
		},
		{
			name:    "skip dir",
			rootDir: "testdata/fs/",
			option: walker.Option{
				SkipDirs: []string{"/app"},
			},
			analyzeFn: func(_ context.Context, filePath string, _ os.FileInfo, _ analyzer.Opener) error {
				if strings.Contains(filePath, "app") {
					assert.Fail(t, "skip dirs error", "%s should be skipped", filePath)
				}
				return nil
			},
		},
		{
			name:    "sad path",
			rootDir: "testdata/fs",
			analyzeFn: func(context.Context, string, os.FileInfo, analyzer.Opener) error {
				return errors.New("error")
			},
			wantErr: "failed to analyze file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewFSWalker(tt.rootDir)
			err := w.Walk(context.TODO(), tt.rootDir, tt.option, tt.analyzeFn)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestFS_WalkContextDone(t *testing.T) {
	tests := []struct {
		name       string
		rootDir    string
		option     walker.Option
		cancelled  bool
		wantVisits int
	}{
		{
			name:       "directory",
			rootDir:    "testdata/fs",
			wantVisits: 1,
		},
		{
			name:    "directory with lenient error callback",
			rootDir: "testdata/fs",
			option: walker.Option{
				ErrorCallback: func(string, error) error { return nil },
			},
			wantVisits: 1,
		},
		{
			name:      "single file",
			rootDir:   "testdata/fs/bar",
			cancelled: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancelled {
				cancel()
			}

			visits := 0
			err := NewFSWalker(tt.rootDir).Walk(ctx, tt.rootDir, tt.option, func(context.Context, string, os.FileInfo, analyzer.Opener) error {
				visits++
				cancel()
				return nil
			})
			require.ErrorIs(t, err, context.Canceled)
			assert.Equal(t, tt.wantVisits, visits)
		})
	}
}

// TestFS_WalkTree walks trees made in a test directory and checks the files
// it reports, read through the opener.
func TestFS_WalkTree(t *testing.T) {
	tests := []struct {
		name   string
		files  []string          // slash-separated, relative to the test directory
		links  map[string]string // name to target
		root   string            // walk root, relative to the test directory
		option walker.Option
		want   []string
	}{
		{
			name:  "Latin-1 directory",
			files: []string{"opt/app/caf\xe9/readme.txt", "opt/app/lib/x.txt"},
			want:  []string{"opt/app/caf\xe9/readme.txt", "opt/app/lib/x.txt"},
		},
		{
			name:  "root is a link",
			files: []string{"tree/a.txt"},
			links: map[string]string{"link": "tree"},
			root:  "link",
			want:  []string{"a.txt"},
		},
		{
			name:  "links in the tree",
			files: []string{"dir/a.txt", "file.txt"},
			links: map[string]string{"dirlink": "dir", "filelink": "file.txt"},
			want:  []string{"dir/a.txt", "file.txt"},
		},
		{
			name:   "only dirs",
			files:  []string{"opt/a/b.txt", "usr/include/c.h", "var/lib/dpkg/info/x.md5sums", "var/lib/dpkg/status"},
			option: walker.Option{OnlyDirs: []string{"var/lib/dpkg/*", "opt/**"}},
			want:   []string{"opt/a/b.txt", "var/lib/dpkg/status"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tt.files {
				p := filepath.Join(dir, filepath.FromSlash(f))
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
				require.NoError(t, os.WriteFile(p, []byte(path.Base(f)), 0o644))
			}
			for name, target := range tt.links {
				require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
			}

			var got []string
			err := NewFSWalker(filepath.Join(dir, tt.root)).Walk(t.Context(), filepath.Join(dir, tt.root), tt.option, func(_ context.Context, filePath string, _ os.FileInfo, opener analyzer.Opener) error {
				got = append(got, filePath)
				f, err := opener()
				require.NoError(t, err)
				defer f.Close()
				b, err := io.ReadAll(f)
				require.NoError(t, err)
				assert.Equal(t, path.Base(filePath), string(b))
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestFS_WalkUnreadable walks a tree with a directory the walk cannot list and
// a file the walk function cannot open, which it passes over, as Trivy's
// analyzers do. The error callback gets each once, relative to the root of the
// walker, and decides whether the walk goes on.
func TestFS_WalkUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := t.TempDir()
	for _, f := range []string{"opt/app/lib/a.jar", "opt/app/lib/c.jar", "opt/oracle/lib/b.jar"} {
		p := filepath.Join(dir, filepath.FromSlash(f))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, nil, 0o644))
	}
	require.NoError(t, os.Chmod(filepath.Join(dir, "opt", "app", "lib", "c.jar"), 0))
	oracle := filepath.Join(dir, "opt", "oracle")
	require.NoError(t, os.Chmod(oracle, 0))
	t.Cleanup(func() { os.Chmod(oracle, 0o755) })
	errStop := errors.New("stop")

	tests := []struct {
		name     string
		walker   string // root of the walker, dir when empty
		root     string // walk root, relative to dir
		callback func(pathname string, err error) error
		want     []string
		errored  []string
		wantErr  error
	}{
		{
			name:     "callback",
			callback: func(string, error) error { return nil },
			want:     []string{"opt/app/lib/a.jar"},
			errored:  []string{"opt/app/lib/c.jar", "opt/oracle"},
		},
		{
			name:     "callback stops the walk",
			callback: func(string, error) error { return errStop },
			want:     []string{"opt/app/lib/a.jar"},
			errored:  []string{"opt/app/lib/c.jar", "opt/oracle"},
			wantErr:  errStop,
		},
		{
			name:     "static path",
			root:     "opt",
			callback: func(string, error) error { return nil },
			want:     []string{"app/lib/a.jar"},
			errored:  []string{"opt/app/lib/c.jar", "opt/oracle"},
		},
		{
			name:     "unreadable static path",
			root:     "opt/oracle",
			callback: func(string, error) error { return nil },
			errored:  []string{"opt/oracle"},
		},
		{
			name:     "unreadable static path under /",
			walker:   "/",
			root:     "opt/oracle",
			callback: func(string, error) error { return nil },
			errored:  []string{strings.TrimPrefix(filepath.ToSlash(oracle), "/")},
		},
		{
			name:     "unreadable static file",
			root:     "opt/app/lib/c.jar",
			callback: func(string, error) error { return nil },
			errored:  []string{"opt/app/lib/c.jar"},
		},
		{
			name:     "unreadable file root",
			walker:   filepath.Join(dir, "opt", "app", "lib", "c.jar"),
			root:     "opt/app/lib/c.jar",
			callback: func(string, error) error { return nil },
			errored:  []string{"."},
		},
		{
			name:     "unreadable root",
			walker:   oracle,
			root:     "opt/oracle",
			callback: func(string, error) error { return nil },
			wantErr:  fs.ErrPermission,
		},
		{
			name: "no callback",
			want: []string{"opt/app/lib/a.jar"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opt walker.Option
			var errored []string
			if tt.callback != nil {
				opt.ErrorCallback = func(pathname string, err error) error {
					assert.ErrorIs(t, err, fs.ErrPermission)
					errored = append(errored, pathname)
					return tt.callback(pathname, err)
				}
			}
			root := tt.walker
			if root == "" {
				root = dir
			}
			var got []string
			err := NewFSWalker(root).Walk(t.Context(), filepath.Join(dir, tt.root), opt, func(_ context.Context, filePath string, _ os.FileInfo, opener analyzer.Opener) error {
				f, err := opener()
				if err != nil {
					return nil
				}
				f.Close()
				got = append(got, filePath)
				return nil
			})
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.errored, errored)
		})
	}
}

// TestFS_WalkDeepTree walks a tree whose deepest paths pass PATH_MAX, where
// a listing by path stops. The walk passes over them and reports the rest.
func TestFS_WalkDeepTree(t *testing.T) {
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer r.Close()
	long := strings.Repeat(strings.Repeat("d", 200)+"/", 19)
	deep := long + strings.Repeat(strings.Repeat("d", 200)+"/", 3)
	require.NoError(t, r.MkdirAll(deep, 0o755))
	require.NoError(t, r.WriteFile(deep+"deep.txt", []byte("deep.txt"), 0o644))
	require.NoError(t, r.WriteFile(long+strings.Repeat("f", 250), []byte("f"), 0o644))
	require.NoError(t, r.WriteFile("top.txt", []byte("top.txt"), 0o644))

	var got []string
	err = NewFSWalker(dir).Walk(t.Context(), dir, walker.Option{}, func(_ context.Context, filePath string, _ os.FileInfo, _ analyzer.Opener) error {
		got = append(got, filePath)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"top.txt"}, got)
}

// TestFS_WalkStaticPaths walks a static path inside a scan root, next to an
// outside directory that a link may point at.
func TestFS_WalkStaticPaths(t *testing.T) {
	const abs = "abs:" // a link target that names a path in the test directory
	tests := []struct {
		name     string
		files    []string          // relative to the test directory
		links    map[string]string // name to target
		scanRoot string            // relative to the test directory
		slash    bool              // scan / instead, with static under the scan root
		static   string            // relative to the scan root
		want     []string          // path=contents of each file visited
	}{
		{
			name:   "in-root link to a file",
			files:  []string{"root/usr/lib/os-release"},
			links:  map[string]string{"root/etc/os-release": "../usr/lib/os-release"},
			static: "etc/os-release",
			want:   []string{".=os-release"},
		},
		{
			name:   "absolute link",
			files:  []string{"outside/os-release"},
			links:  map[string]string{"root/etc/os-release": abs + "outside/os-release"},
			static: "etc/os-release",
		},
		{
			name:   "link that climbs out",
			files:  []string{"outside/os-release"},
			links:  map[string]string{"root/etc/os-release": "../../outside/os-release"},
			static: "etc/os-release",
		},
		{
			name:   "loop",
			links:  map[string]string{"root/etc/os-release": "os-release"},
			static: "etc/os-release",
		},
		{
			name:   "file in the path",
			files:  []string{"root/etc"},
			static: "etc/os-release",
		},
		{
			name:   "more steps than os.Root takes",
			files:  []string{"root/etc/x/f", "root/usr/lib/os-release"},
			links:  map[string]string{"root/etc/os-release": strings.Repeat("x/../", 86) + "../usr/lib/os-release"},
			static: "etc/os-release",
		},
		{
			name:   "missing",
			files:  []string{"root/usr/lib/os-release"},
			static: "etc/os-release",
		},
		{
			name:   "in-root link to a directory",
			files:  []string{"root/usr/lib/sysimage/rpm/rpmdb.sqlite"},
			links:  map[string]string{"root/var/lib/rpm": "../../usr/lib/sysimage/rpm"},
			static: "var/lib/rpm",
			want:   []string{"rpmdb.sqlite=rpmdb.sqlite"},
		},
		{
			name:   "absolute link to a directory",
			files:  []string{"outside/rpm/rpmdb.sqlite"},
			links:  map[string]string{"root/var/lib/rpm": abs + "outside/rpm"},
			static: "var/lib/rpm",
		},
		{
			name:     "root is a link",
			files:    []string{"root/etc/os-release"},
			links:    map[string]string{"rootlink": "root"},
			scanRoot: "rootlink",
			static:   "etc/os-release",
			want:     []string{".=os-release"},
		},
		{
			name:   "absolute link under /",
			files:  []string{"outside/os-release"},
			links:  map[string]string{"root/etc/os-release": abs + "outside/os-release"},
			slash:  true,
			static: "etc/os-release",
			want:   []string{".=os-release"},
		},
		{
			name:   "absolute link to a directory under /",
			files:  []string{"outside/rpm/rpmdb.sqlite"},
			links:  map[string]string{"root/var/lib/rpm": abs + "outside/rpm"},
			slash:  true,
			static: "var/lib/rpm",
			want:   []string{"rpmdb.sqlite=rpmdb.sqlite"},
		},
		{
			name:   "loop under /",
			links:  map[string]string{"root/etc/os-release": "os-release"},
			slash:  true,
			static: "etc/os-release",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "root"), 0o755))
			for _, f := range tt.files {
				p := filepath.Join(dir, filepath.FromSlash(f))
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
				require.NoError(t, os.WriteFile(p, []byte(path.Base(f)), 0o644))
			}
			for name, target := range tt.links {
				if p, ok := strings.CutPrefix(target, abs); ok {
					target = filepath.Join(dir, filepath.FromSlash(p))
				}
				p := filepath.Join(dir, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
				require.NoError(t, os.Symlink(target, p))
			}
			scanRoot := tt.scanRoot
			if scanRoot == "" {
				scanRoot = "root"
			}
			root := filepath.Join(dir, scanRoot)
			name := filepath.Join(root, filepath.FromSlash(tt.static))
			if tt.slash {
				root = "/"
			}

			var got []string
			err := NewFSWalker(root).Walk(t.Context(), name, walker.Option{}, func(_ context.Context, filePath string, _ os.FileInfo, opener analyzer.Opener) error {
				f, err := opener()
				require.NoError(t, err)
				defer f.Close()
				b, err := io.ReadAll(f)
				require.NoError(t, err)
				got = append(got, filePath+"="+string(b))
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReportHidden(t *testing.T) {
	errStop := errors.New("stop")
	denied := &fs.PathError{Op: "statat", Path: "x", Err: fs.ErrPermission}
	tests := []struct {
		name    string
		rels    []string
		reached []string // the directories stat reaches
		answer  error
		want    []string
		wantErr error
	}{
		{
			name:    "hidden by a directory",
			rels:    []string{"var/lib/rpm/rpmdb.sqlite"},
			reached: []string{"var", "var/lib"},
			want:    []string{"var/lib"},
		},
		{
			name:    "once a directory",
			rels:    []string{"var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages"},
			reached: []string{"var", "var/lib"},
			want:    []string{"var/lib"},
		},
		{
			name:    "home of root",
			rels:    []string{"root/buildinfo/content_manifests"},
			reached: []string{"root"},
		},
		{
			name:    "home of a user",
			rels:    []string{"home/u/app/lib/a.jar"},
			reached: []string{"home", "home/u"},
		},
		{
			name: "hidden by the root",
			rels: []string{"etc/os-release"},
			want: []string{"."},
		},
		{
			name:    "answer of the callback",
			rels:    []string{"var/lib/rpm/rpmdb.sqlite"},
			reached: []string{"var", "var/lib"},
			answer:  errStop,
			want:    []string{"var/lib"},
			wantErr: errStop,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stat := func(name string) error {
				if slices.Contains(tt.reached, name) {
					return nil
				}
				return denied
			}
			var got []string
			cb := func(pathname string, err error) error {
				assert.ErrorIs(t, err, fs.ErrPermission)
				got = append(got, pathname)
				return tt.answer
			}
			w := NewFSWalker("/scan")
			var err error
			for _, rel := range tt.rels {
				err = errors.Join(err, w.reportHidden(rel, denied, stat, cb))
			}
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("no callback", func(t *testing.T) {
		assert.NoError(t, NewFSWalker("/scan").reportHidden("var/lib/rpm/Packages", denied, func(string) error { return denied }, nil))
	})
}

// TestFS_WalkHiddenStaticPath walks static paths under directories the walk
// cannot search, as an Oracle home or the home of root.
func TestFS_WalkHiddenStaticPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	dir := t.TempDir()
	for _, f := range []string{"opt/oracle/lib/b.jar", "opt/oracle/lib/c.jar", "root/buildinfo/content_manifests/m.json"} {
		p := filepath.Join(dir, filepath.FromSlash(f))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, nil, 0o644))
	}
	for _, d := range []string{"opt/oracle", "root"} {
		p := filepath.Join(dir, filepath.FromSlash(d))
		require.NoError(t, os.Chmod(p, 0))
		t.Cleanup(func() { os.Chmod(p, 0o755) })
	}

	tests := []struct {
		name   string
		walker string // root of the walker, dir when empty
		roots  []string
		want   []string
	}{
		{
			name:  "hidden static path",
			roots: []string{"opt/oracle/lib/b.jar"},
			want:  []string{"opt/oracle"},
		},
		{
			name:  "two static paths under one directory",
			roots: []string{"opt/oracle/lib/b.jar", "opt/oracle/lib/c.jar"},
			want:  []string{"opt/oracle"},
		},
		{
			name:   "hidden static path under /",
			walker: "/",
			roots:  []string{"opt/oracle/lib/b.jar"},
			want:   []string{strings.TrimPrefix(filepath.ToSlash(filepath.Join(dir, "opt", "oracle")), "/")},
		},
		{
			name:  "home of root",
			roots: []string{"root/buildinfo/content_manifests"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			var opt walker.Option
			opt.ErrorCallback = func(pathname string, err error) error {
				assert.ErrorIs(t, err, fs.ErrPermission)
				got = append(got, pathname)
				return nil
			}
			root := tt.walker
			if root == "" {
				root = dir
			}
			w := NewFSWalker(root)
			for _, r := range tt.roots {
				err := w.Walk(t.Context(), filepath.Join(dir, filepath.FromSlash(r)), opt, func(context.Context, string, os.FileInfo, analyzer.Opener) error {
					t.Errorf("walked a file under a hidden directory")
					return nil
				})
				require.NoError(t, err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
