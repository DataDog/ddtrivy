// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package walker

import (
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// remoteFSTypes are the network filesystems, with autofs, which mounts
// them on access. FUSE filesystems, fuse, fuseblk and fuse.*, count as
// remote too.
var remoteFSTypes = map[string]bool{
	"9p":      true,
	"afs":     true,
	"autofs":  true,
	"beegfs":  true,
	"ceph":    true,
	"cifs":    true,
	"coda":    true,
	"fuse":    true,
	"fuseblk": true,
	"gpfs":    true,
	"lustre":  true,
	"ncpfs":   true,
	"nfs":     true,
	"nfs4":    true,
	"pvfs2":   true, // OrangeFS
	"smb3":    true,
	"smbfs":   true,
}

func isRemoteFS(fstype string) bool {
	return remoteFSTypes[fstype] || strings.HasPrefix(fstype, "fuse.")
}

// readMountinfo reads a mountinfo file. Tests replace it.
var readMountinfo = os.ReadFile

// procRootRegexp matches the root directory of a process, such as
// /proc/42/root or /host/proc/42/root.
var procRootRegexp = regexp.MustCompile(`/proc/[0-9]+/root$`)

// remoteMounts returns the mount points of remote filesystems strictly inside
// root, relative to it, leaving out those at or above a directory of keep,
// relative to root. For the root of a process, such as /proc/42/root, they
// come from the mountinfo of that process, which lists the mounts it sees.
func remoteMounts(root string, keep []string) []string {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	mountinfo, base := "/proc/self/mountinfo", root
	if procRootRegexp.MatchString(root) {
		mountinfo, base = strings.TrimSuffix(root, "root")+"mountinfo", "/"
	} else if r, err := filepath.EvalSymlinks(root); err == nil {
		// Mount points are absolute paths free of links.
		base = r
	}
	b, err := readMountinfo(mountinfo)
	if err != nil {
		return nil
	}
	var mounts []string
	for _, m := range parseRemoteMounts(b, base) {
		if !aboveAny(m, keep) {
			mounts = append(mounts, m)
		}
	}
	return mounts
}

// parseRemoteMounts returns the mount points that mountinfo, in the format of
// proc_pid_mountinfo(5), lists strictly inside base with a remote filesystem
// on top, relative to base. A mount point holds a stack of mounts, each
// mounted on the one below, and the walk sees the top one: an
// x-systemd.automount of a local disk stacks its filesystem on an autofs
// mount.
func parseRemoteMounts(mountinfo []byte, base string) []string {
	var points []string
	stacks := make(map[string][]mountEntry)
	for line := range bytes.Lines(mountinfo) {
		before, after, ok := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte(" - "))
		if !ok {
			continue
		}
		// The kernel separates fields with single spaces and escapes
		// spaces inside them.
		fields, super := strings.Split(string(before), " "), strings.Split(string(after), " ")
		if len(fields) < 5 {
			continue
		}
		rel, err := filepath.Rel(base, unescapeMount(fields[4]))
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			continue
		}
		rel = filepath.ToSlash(rel)
		if _, ok := stacks[rel]; !ok {
			points = append(points, rel)
		}
		stacks[rel] = append(stacks[rel], mountEntry{id: fields[0], parent: fields[1], fstype: super[0]})
	}
	var mounts []string
	for _, p := range points {
		if remoteOnTop(stacks[p]) {
			mounts = append(mounts, p)
		}
	}
	return mounts
}

// A mountEntry is a line of mountinfo: the mount, the mount it sits on, and
// its filesystem type.
type mountEntry struct {
	id, parent, fstype string
}

// remoteOnTop reports whether a remote filesystem tops one of the chains of
// mounts at a mount point, each mount sitting on the one below. A tree bound
// over a directory brings its own chain, which hides the older one that
// mountinfo lists first, so a remote top of any chain counts.
func remoteOnTop(stack []mountEntry) bool {
	below := make(map[string]bool, len(stack))
	for _, m := range stack {
		if m.parent != m.id {
			below[m.parent] = true
		}
	}
	for _, m := range stack {
		if !below[m.id] && isRemoteFS(m.fstype) {
			return true
		}
	}
	return false
}

// aboveAny reports whether p is one of dirs or a directory above one.
func aboveAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if d == p || strings.HasPrefix(d, p+"/") {
			return true
		}
	}
	return false
}

var octalEscape = regexp.MustCompile(`\\[0-7]{3}`)

// unescapeMount decodes the octal escapes, such as \040 for a space, of a
// mountinfo path.
func unescapeMount(s string) string {
	return octalEscape.ReplaceAllStringFunc(s, func(e string) string {
		c, err := strconv.ParseUint(e[1:], 8, 8)
		if err != nil {
			return e
		}
		return string([]byte{byte(c)})
	})
}

// skipFS is an fs.FS whose directory listings leave out the paths of skip, so
// that a prefetch passes over the remote mounts without a stat of their roots.
type skipFS struct {
	fs.FS
	skip map[string]bool
}

func (s skipFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(s.FS, name)
	kept := entries[:0]
	for _, e := range entries {
		if !s.skip[path.Join(name, e.Name())] {
			kept = append(kept, e)
		}
	}
	return kept, err
}
