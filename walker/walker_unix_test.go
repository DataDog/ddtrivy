// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build unix

package walker

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
)

// TestFS_OpenerSwapped checks that the opener takes a special file, a directory
// or a bad link that replaced the listed file for one that is gone, without
// blocking, and reads the file otherwise.
func TestFS_OpenerSwapped(t *testing.T) {
	replacements := map[string]func(t *testing.T, p string){
		"": nil,
		"fifo": func(t *testing.T, p string) {
			require.NoError(t, unix.Mkfifo(p, 0o644))
		},
		"socket": func(t *testing.T, p string) {
			t.Chdir(filepath.Dir(p)) // the address of a socket holds about 100 bytes
			l, err := net.Listen("unix", filepath.Base(p))
			require.NoError(t, err)
			t.Cleanup(func() { l.Close() })
		},
		"device": func(t *testing.T, p string) {
			if err := unix.Mknod(p, unix.S_IFCHR|0o644, 0); err != nil {
				t.Skipf("mknod: %v", err)
			}
		},
		"directory": func(t *testing.T, p string) {
			require.NoError(t, os.Mkdir(p, 0o755))
		},
		"loop": func(t *testing.T, p string) {
			require.NoError(t, os.Symlink("file", p))
		},
		"escape": func(t *testing.T, p string) {
			outside := filepath.Join(t.TempDir(), "outside")
			require.NoError(t, os.WriteFile(outside, []byte("data"), 0o644))
			require.NoError(t, os.Symlink(outside, p))
		},
	}
	for _, tt := range []struct {
		name string
		root string // the root of the walker, relative to the test directory
		walk string // the path that the walk starts at
	}{
		{"tree", ".", "."},
		{"static file", ".", "file"},
		{"file root", "file", "file"},
	} {
		for kind, replace := range replacements {
			t.Run(tt.name+" "+kind, func(t *testing.T) {
				if kind == "escape" && tt.root == "file" {
					t.Skip("a walk whose root is a file follows its links")
				}
				dir := t.TempDir()
				file := filepath.Join(dir, "file")
				require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
				swap := filepath.Join(dir, "swap")
				if replace != nil {
					replace(t, swap)
				}

				var opened bool
				var openErr error
				done := make(chan error, 1)
				go func() {
					root := filepath.Join(dir, tt.root)
					done <- NewFSWalker(root).Walk(t.Context(), filepath.Join(dir, tt.walk), walker.Option{}, func(_ context.Context, filePath string, _ os.FileInfo, opener analyzer.Opener) error {
						if filePath != "file" && filePath != "." {
							return nil
						}
						if replace != nil {
							if err := errors.Join(os.Remove(file), os.Rename(swap, file)); err != nil {
								return err
							}
						}
						f, err := opener()
						if err == nil {
							b, rerr := io.ReadAll(f)
							f.Close()
							opened = rerr == nil && string(b) == "data"
						}
						openErr = err
						return nil
					})
				}()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(10 * time.Second):
					if w, err := os.OpenFile(file, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
						w.Close()
					}
					<-done
					t.Fatal("the opener blocked")
				}
				if replace != nil {
					assert.ErrorIs(t, openErr, fs.ErrNotExist)
				} else {
					require.NoError(t, openErr)
					assert.True(t, opened)
				}
			})
		}
	}
}

// TestOpenerClosedRoot checks that the opener returns the error of a closed
// root, which comes from the scan, as it is.
func TestOpenerClosedRoot(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), nil, 0o644))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	require.NoError(t, root.Close())
	_, err = opener(root, "file", "file", nil)()
	assert.ErrorIs(t, err, fs.ErrClosed)
	assert.NotErrorIs(t, err, fs.ErrNotExist)
}

// TestFS_OpenerRootSwapped checks that the opener reads the file of the root
// that the walk opened, after an empty directory took the path of that root.
func TestFS_OpenerRootSwapped(t *testing.T) {
	for _, walk := range []string{".", "file"} {
		t.Run(walk, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "root")
			require.NoError(t, os.Mkdir(root, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("data"), 0o644))
			var got string
			var openErr error
			err := NewFSWalker(root).Walk(t.Context(), filepath.Join(root, walk), walker.Option{}, func(_ context.Context, filePath string, _ os.FileInfo, opener analyzer.Opener) error {
				if filePath != "file" && filePath != "." {
					return nil
				}
				require.NoError(t, os.Rename(root, root+".old"))
				require.NoError(t, os.Mkdir(root, 0o755))
				f, err := opener()
				if openErr = err; err == nil {
					b, _ := io.ReadAll(f)
					f.Close()
					got = string(b)
				}
				return nil
			})
			require.NoError(t, err)
			require.NoError(t, openErr)
			assert.Equal(t, "data", got)
		})
	}
}

// TestRefuse checks that refuse turns the errors of the files that an opener
// refuses into errors that match fs.ErrNotExist and keep their cause, and
// returns other errors as they are.
func TestRefuse(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EWOULDBLOCK, syscall.ENXIO, syscall.ENODEV, syscall.EOPNOTSUPP, syscall.ENOTDIR, syscall.ELOOP} {
		err := refuse(&fs.PathError{Op: "open", Path: "x", Err: errno})
		assert.ErrorIs(t, err, fs.ErrNotExist, errno.Error())
		assert.ErrorIs(t, err, errno)
		assert.IsType(t, &fs.PathError{}, err, errno.Error())
	}
	err := refuse(&fs.PathError{Op: "open", Path: "x", Err: syscall.EACCES})
	assert.ErrorIs(t, err, fs.ErrPermission)
	assert.NotErrorIs(t, err, fs.ErrNotExist)
	assert.NotErrorIs(t, refuse(&fs.PathError{Op: "open", Path: "x", Err: fs.ErrClosed}), fs.ErrNotExist, "a closed root")
}

// TestOpenRegularSwapped checks that openRegular refuses and closes a FIFO that
// replaced a regular file between its stat and its open.
func TestOpenRegularSwapped(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, unix.Mkfifo(fifo, 0o644))

	var opened *os.File
	done := make(chan error, 1)
	go func() {
		f, err := openRegular(fifo, func(string) (fs.FileInfo, error) {
			return os.Stat(file)
		}, func(name string, flag int) (_ *os.File, err error) {
			opened, err = os.OpenFile(name, flag, 0)
			return opened, err
		})
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, fs.ErrNotExist)
		assert.IsType(t, &fs.PathError{}, err)
		assert.EqualError(t, err, "open "+fifo+": not a regular file")
		assert.ErrorIs(t, opened.Close(), fs.ErrClosed, "the refused FIFO stayed open")
	case <-time.After(10 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		<-done
		t.Fatal("openRegular blocked on a FIFO")
	}
}

// TestOpenRegularStatFirst checks that openRegular refuses a FIFO that its
// stat finds, without opening it.
func TestOpenRegularStatFirst(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	require.NoError(t, unix.Mkfifo(fifo, 0o644))
	_, err := openRegular(fifo, os.Stat, func(string, int) (*os.File, error) {
		t.Fatal("openRegular opened a FIFO")
		return nil, nil
	})
	assert.ErrorIs(t, refuse(err), fs.ErrNotExist)
	assert.IsType(t, &fs.PathError{}, err)
	assert.EqualError(t, err, "open "+fifo+": not a regular file")
}

// TestFileError checks the errors of an open that fileError takes for those
// of the file, and those it leaves to the scan.
func TestFileError(t *testing.T) {
	for errno, want := range map[syscall.Errno]bool{
		syscall.EIO:    true,
		syscall.EBUSY:  true,
		syscall.ENOSPC: true,
		syscall.EINVAL: true,
		syscall.EACCES: false,
		syscall.EPERM:  false,
		syscall.EMFILE: false,
		syscall.ENFILE: false,
		syscall.ENOMEM: false,
	} {
		assert.Equal(t, want, fileError(&fs.PathError{Op: "open", Path: "x", Err: errno}), errno.Error())
	}
	assert.False(t, fileError(&fs.PathError{Op: "openat", Path: "x", Err: fs.ErrClosed}), "a closed root")
}

// TestFS_WalkSwappedParent checks that the walk passes over a file whose
// parent a regular file replaced after the listing of the parent.
func TestFS_WalkSwappedParent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "a"), 0o755))
	for _, name := range []string{"a/0", "a/1"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
	}
	cb := func(_ string, err error) error {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			return nil
		}
		return err
	}
	err := NewFSWalker(dir).Walk(t.Context(), dir, walker.Option{ErrorCallback: cb}, func(_ context.Context, p string, _ os.FileInfo, _ analyzer.Opener) error {
		if p == "a/0" {
			require.NoError(t, os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "b")))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a"), nil, 0o644))
		}
		return nil
	})
	require.NoError(t, err)
}

// TestFS_WalkSwappedDir checks that the walk passes over a directory that a
// FIFO replaced after the listing of its parent.
func TestFS_WalkSwappedDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "a/b"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a/0"), nil, 0o644))
	require.NoError(t, unix.Mkfifo(filepath.Join(dir, "fifo"), 0o644))
	cb := func(_ string, err error) error {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			return nil
		}
		return err
	}
	err := NewFSWalker(dir).Walk(t.Context(), dir, walker.Option{ErrorCallback: cb}, func(_ context.Context, p string, _ os.FileInfo, _ analyzer.Opener) error {
		if p == "a/0" {
			require.NoError(t, os.Rename(filepath.Join(dir, "a/b"), filepath.Join(dir, "b")))
			require.NoError(t, os.Rename(filepath.Join(dir, "fifo"), filepath.Join(dir, "a/b")))
		}
		return nil
	})
	require.NoError(t, err)
}

// TestOpenRegularFileError checks that openRegular refuses a file whose open
// fails with an error of the file, logs the first such refusal at warn and the
// others at debug, and returns the errors of the scan as they are.
func TestOpenRegularFileError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file\nlevel=WARN")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	var records []slog.Record
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(recordHandler{&records}))
	warned.Store(false)
	for _, tt := range []struct {
		errno   syscall.Errno
		refused bool
	}{
		{syscall.EIO, true},
		{syscall.ENOSPC, true},
		{syscall.EMFILE, false},
		{syscall.EACCES, false},
		{syscall.ENOENT, true},
		{syscall.ENOTDIR, true},
		{syscall.EWOULDBLOCK, true},
	} {
		_, err := openRegular(file, os.Stat, func(name string, _ int) (*os.File, error) {
			return nil, &fs.PathError{Op: "open", Path: name, Err: tt.errno}
		})
		assert.Equal(t, tt.refused, errors.Is(refuse(err), fs.ErrNotExist), tt.errno.Error())
		assert.IsType(t, &fs.PathError{}, err, tt.errno.Error())
		assert.ErrorIs(t, err, tt.errno)
	}
	require.Len(t, records, 2, "a file gone since the stat, or under a lease, is refused without a log")
	for i, level := range []slog.Level{slog.LevelWarn, slog.LevelDebug} {
		assert.Equal(t, level, records[i].Level)
		records[i].Attrs(func(a slog.Attr) bool {
			assert.NotContains(t, a.Value.String(), "\n", "attribute %s", a.Key)
			return true
		})
	}
}

// recordHandler keeps the records that reach it, attributes as given.
type recordHandler struct{ records *[]slog.Record }

func (h recordHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h recordHandler) Handle(_ context.Context, r slog.Record) error {
	*h.records = append(*h.records, r.Clone())
	return nil
}

func (h recordHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h recordHandler) WithGroup(string) slog.Handler { return h }
