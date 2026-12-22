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
	"os/exec"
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

// TestFS_OpenerLeased checks that the opener refuses a file under a write
// lease that another open file holds, at once and with an error that matches
// fs.ErrNotExist, in a directory of the walk and at the root of a walk.
func TestFS_OpenerLeased(t *testing.T) {
	for _, tt := range []struct {
		name string
		root func(dir, file string) string
	}{
		{"directory", func(dir, _ string) string { return dir }},
		{"file root", func(_, file string) string { return file }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "file")
			require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
			holder, err := os.OpenFile(file, os.O_WRONLY, 0)
			require.NoError(t, err)
			defer holder.Close()
			if _, err := unix.FcntlInt(holder.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
				t.Skipf("F_SETLEASE: %v", err)
			}

			root := tt.root(dir, file)
			var openErr error
			done := make(chan error, 1)
			go func() {
				done <- NewFSWalker(root).Walk(t.Context(), root, walker.Option{}, func(_ context.Context, _ string, _ os.FileInfo, opener analyzer.Opener) error {
					f, err := opener()
					if err == nil {
						f.Close()
					}
					openErr = err
					return nil
				})
			}()
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				// Releasing the lease ends an open that waits for it.
				_, _ = unix.FcntlInt(holder.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
				<-done
				t.Fatal("the opener waited for the lease to break")
			}
			require.NoError(t, err)
			assert.ErrorIs(t, openErr, fs.ErrNotExist)
		})
	}
}

// TestFS_OpenerPseudo checks that the opener refuses a regular file of a pseudo
// file system, whose read can go on without end or wait for data.
func TestFS_OpenerPseudo(t *testing.T) {
	for _, name := range []string{
		"/proc/self/status",
		"/sys/kernel/uevent_seqnum",
		"/sys/kernel/tracing/README",
		"/sys/kernel/debug/wakeup_sources",
		"/sys/kernel/security/lsm",
		"/sys/kernel/security/apparmor/revision",
		"/sys/kernel/security/apparmor/policy/revision",
		"/proc/xen/capabilities",
	} {
		t.Run(name, func(t *testing.T) {
			// AppArmor lets a container stat files whose open it denies.
			f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if err != nil {
				t.Skipf("no %s: %v", name, err)
			}
			f.Close()
			var openErr error
			err = NewFSWalker(name).Walk(t.Context(), name, walker.Option{}, func(_ context.Context, _ string, _ os.FileInfo, opener analyzer.Opener) error {
				f, err := opener()
				if err == nil {
					f.Close()
				}
				openErr = err
				return nil
			})
			require.NoError(t, err)
			assert.ErrorIs(t, openErr, fs.ErrNotExist)
			assert.IsType(t, &fs.PathError{}, openErr)
			assert.EqualError(t, openErr, "open "+name+": file of a pseudo file system")
		})
	}
}

// TestPseudoDirs checks pseudo on the directories of tracefs and debugfs, whose
// files root alone opens by default. O_PATH opens them without permission.
func TestPseudoDirs(t *testing.T) {
	for name, magic := range map[string]uint32{
		"/sys/kernel/tracing": unix.TRACEFS_MAGIC,
		"/sys/kernel/debug":   unix.DEBUGFS_MAGIC,
	} {
		t.Run(name, func(t *testing.T) {
			// A container holds an empty directory of sysfs there.
			var st unix.Statfs_t
			if err := unix.Statfs(name, &st); err != nil || uint32(st.Type) != magic {
				t.Skipf("no file system on %s: type %#x, error %v", name, st.Type, err)
			}
			f, err := os.OpenFile(name, unix.O_PATH, 0)
			require.NoError(t, err)
			defer f.Close()
			assert.True(t, pseudo(f))
		})
	}
}

// TestOpenRegularPseudoClosed checks that openRegular closes a file of a pseudo
// file system that it refuses.
func TestOpenRegularPseudoClosed(t *testing.T) {
	const name = "/proc/self/status"
	if _, err := os.Stat(name); err != nil {
		t.Skipf("no %s: %v", name, err)
	}
	var opened *os.File
	_, err := openRegular(name, os.Stat, func(name string, flag int) (_ *os.File, err error) {
		opened, err = os.OpenFile(name, flag, 0)
		return opened, err
	})
	require.ErrorIs(t, err, fs.ErrNotExist)
	assert.ErrorIs(t, opened.Close(), fs.ErrClosed, "the refused file stayed open")
}

// TestOpenRegularNoCTTY checks that openRegular, run by a session leader
// without a controlling terminal, leaves a terminal that it opens and refuses
// from becoming that terminal. It runs itself again in a new session.
func TestOpenRegularNoCTTY(t *testing.T) {
	if os.Getenv("WALKER_NOCTTY_CHILD") != "" {
		if err := openTerminal(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminals: %v", err)
	}
	ptmx.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenRegularNoCTTY$")
	cmd.Env = append(os.Environ(), "WALKER_NOCTTY_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

// openTerminal opens a new pseudo terminal through openRegular, and fails
// when the open made it the controlling terminal of the process.
func openTerminal() error {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer ptmx.Close()
	fd := int(ptmx.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return err
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return err
	}
	pts := fmt.Sprintf("/dev/pts/%d", n)
	_, err = openRegular(pts, func(string) (fs.FileInfo, error) {
		return regularInfo{}, nil
	}, func(name string, flag int) (*os.File, error) {
		return os.OpenFile(name, flag, 0)
	})
	if err == nil {
		return fmt.Errorf("open of %s succeeded", pts)
	}
	if tty, err := os.Open("/dev/tty"); err == nil {
		tty.Close()
		return fmt.Errorf("open made %s the controlling terminal", pts)
	}
	return nil
}

// regularInfo describes a regular file.
type regularInfo struct{}

func (regularInfo) Name() string       { return "" }
func (regularInfo) Size() int64        { return 0 }
func (regularInfo) Mode() fs.FileMode  { return 0 }
func (regularInfo) ModTime() time.Time { return time.Time{} }
func (regularInfo) IsDir() bool        { return false }
func (regularInfo) Sys() any           { return nil }
