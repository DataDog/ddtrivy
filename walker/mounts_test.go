// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package walker

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
)

const testMountinfo = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
	"30 22 0:40 / /home rw,relatime shared:9 - nfs4 srv:/home rw,vers=4.2\n" +
	"31 22 0:41 / /srv/my\\040share rw,relatime shared:10 - cifs //srv/share rw\n" +
	"32 22 0:42 / /opt/remote rw,nosuid,nodev shared:11 - fuse.sshfs u@h:/ rw\n" +
	"33 22 0:43 / /data rw,relatime shared:12 - autofs systemd-1 rw,fd=50\n" +
	"34 33 8:17 / /data rw,relatime shared:13 - ext4 /dev/sdb1 rw\n" +
	"35 22 0:44 / /net rw,relatime shared:14 - autofs -hosts rw\n" +
	"36 22 0:45 / /opt/a[1] rw,relatime - nfs srv:/a rw\n" +
	"37 22 0:46 / /host/home rw,relatime - nfs4 srv:/home rw\n" +
	"38 30 0:47 / /home/alice rw,relatime - nfs4 srv:/home/alice rw\n" +
	"39 22 0:48 / /srv/my\u00a0nbsp rw,relatime - cifs //srv/nbsp rw\n" +
	"40 22 0:49 / /scratch rw,relatime - pvfs2 tcp://srv:3334/orangefs rw\n" +
	// mount --move put 41 on top of 42, which mountinfo lists after it.
	"41 42 0:50 / /moved rw,relatime - nfs4 srv:/moved rw\n" +
	"42 22 0:51 / /moved rw,relatime - tmpfs tmpfs rw\n" +
	// mount --rbind of a tree holding an NFS mount at b over /two, whose b
	// held a local disk: the bound chain hides the one listed first.
	"50 22 0:60 / /two/b rw,relatime - ext4 /dev/sdc rw\n" +
	"51 22 0:61 / /two rw,relatime - tmpfs srcfs rw\n" +
	"52 51 0:62 / /two/b rw,relatime - nfs4 srv:/b rw\n"

func TestParseRemoteMounts(t *testing.T) {
	for _, tt := range []struct {
		base string
		want []string
	}{
		{"/", []string{"home", "srv/my share", "opt/remote", "net", "opt/a[1]", "host/home", "home/alice", "srv/my\u00a0nbsp", "scratch", "moved", "two/b"}},
		{"/host", []string{"home"}},
		{"/home", []string{"alice"}},
	} {
		assert.Equal(t, tt.want, parseRemoteMounts([]byte(testMountinfo), tt.base), tt.base)
	}
}

// mountinfoOf returns the mountinfo of mounts, mount points with their
// filesystem types.
func mountinfoOf(mounts map[string]string) string {
	var b strings.Builder
	for point, fstype := range mounts {
		fmt.Fprintf(&b, "30 22 0:40 / %s rw - %s srv:/ rw\n", point, fstype)
	}
	return b.String()
}

// fakeMountinfoFiles serves files, mountinfo contents by path, to
// readMountinfo.
func fakeMountinfoFiles(t *testing.T, files map[string]string) {
	t.Helper()
	read := readMountinfo
	t.Cleanup(func() { readMountinfo = read })
	readMountinfo = func(name string) ([]byte, error) {
		b, ok := files[name]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return []byte(b), nil
	}
}

func fakeMountinfo(t *testing.T, mounts map[string]string) {
	t.Helper()
	fakeMountinfoFiles(t, map[string]string{"/proc/self/mountinfo": mountinfoOf(mounts)})
}

// TestRemoteMounts resolves the root as the kernel lists mount points, keeps
// the directories asked for, and reads the mounts of a process root from the
// mountinfo of that process.
func TestRemoteMounts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("mountinfo holds Linux paths")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(dir, link))
	fakeMountinfo(t, map[string]string{
		filepath.Join(dir, "share"): "nfs4",
		filepath.Join(dir, "var"):   "nfs4",
		"/ddtrivy-test-share":       "nfs4",
	})

	assert.ElementsMatch(t, []string{"share", "var"}, remoteMounts(dir, nil))
	assert.Equal(t, []string{"share"}, remoteMounts(link, []string{"var/lib/dpkg"}))
	t.Chdir(filepath.Dir(dir))
	assert.ElementsMatch(t, []string{"share", "var"}, remoteMounts(filepath.Base(dir), nil))

	proc := fmt.Sprintf("/proc/%d", os.Getpid())
	fakeMountinfoFiles(t, map[string]string{
		proc + "/mountinfo": mountinfoOf(map[string]string{"/data": "nfs4", "/var": "nfs4", "/app": "ext4"}),
	})
	assert.Equal(t, []string{"data"}, remoteMounts(proc+"/root", []string{"var/lib/dpkg"}))
	assert.Nil(t, remoteMounts(dir, nil))
}

// TestFS_WalkRemoteMounts walks a root holding remote mounts on directories,
// one with a glob metacharacter in its name, and on a file. The walk of the
// root and its prefetch pass over all of them, keep the remote mount that
// holds the OS package databases, and pass over a share mounted inside it.
// The walk of a static path keeps the mounts inside it.
func TestFS_WalkRemoteMounts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("mountinfo holds Linux paths")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, f := range []string{
		"local/a.txt", "share/b.txt", "share/lib/c.txt", "x[1]/d.txt",
		"app/config.json", "app/main.txt", "var/lib/dpkg/status", "var/mail/e.txt",
	} {
		p := filepath.Join(dir, filepath.FromSlash(f))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(path.Base(f)), 0o644))
	}
	fakeMountinfo(t, map[string]string{
		filepath.Join(dir, "share"):           "nfs4",
		filepath.Join(dir, "share/lib"):       "nfs4",
		filepath.Join(dir, "x[1]"):            "fuse.sshfs",
		filepath.Join(dir, "app/config.json"): "nfs4",
		filepath.Join(dir, "var"):             "nfs4",
		filepath.Join(dir, "var/mail"):        "nfs4",
	})
	var mu sync.Mutex
	prefetched := make(map[string]bool)
	pf := prefetch
	t.Cleanup(func() { prefetch = pf })
	prefetch = func(_ context.Context, fsys fs.FS, _ walker.Option, _ int) {
		_ = fs.WalkDir(fsys, ".", func(p string, _ fs.DirEntry, _ error) error {
			mu.Lock()
			prefetched[p] = true
			mu.Unlock()
			return nil
		})
	}

	walk := func(root, name string) []string {
		var got []string
		err := NewFSWalker(root, "var/lib/dpkg").Walk(t.Context(), filepath.Join(dir, name), walker.Option{}, func(_ context.Context, p string, _ os.FileInfo, _ analyzer.Opener) error {
			got = append(got, p)
			return nil
		})
		require.NoError(t, err)
		return got
	}
	assert.Equal(t, []string{"app/main.txt", "local/a.txt", "var/lib/dpkg/status"}, walk(dir, "."))
	assert.True(t, prefetched["var/lib/dpkg/status"])
	for _, m := range []string{"share", "x[1]", "app/config.json", "var/mail"} {
		assert.False(t, prefetched[m], m)
	}
	assert.Equal(t, []string{"b.txt", "lib/c.txt"}, walk(dir, "share"))
	// A root of / walks its static paths as whole roots.
	assert.Equal(t, []string{"b.txt", "lib/c.txt"}, walk("/", "share"))
}

func TestSkipFS(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
	}
	entries, err := fs.ReadDir(skipFS{FS: os.DirFS(dir), skip: map[string]bool{"b": true}}, ".")
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{"a", "c"}, names)
}
