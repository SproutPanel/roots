// Package filesystem holds helpers for managing server files on disk.
package filesystem

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Minimum permission bits a server's own user needs on its files.
const (
	ownerFileBits fs.FileMode = 0600 // read + write
	ownerDirBits  fs.FileMode = 0700 // read + write + traverse
)

// RepairResult summarises a RepairPermissions run.
type RepairResult struct {
	Scanned    int // entries visited
	ModesFixed int // entries whose mode had to be widened
	Failed     int // entries that could not be repaired
	FirstErr   error
}

// Err returns nil when every entry was repaired, or an error describing how
// many were not.
func (r RepairResult) Err() error {
	if r.Failed == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d entries could not be repaired (first error: %w)", r.Failed, r.Scanned, r.FirstErr)
}

// RepairPermissions walks root and makes every entry usable by uid/gid:
//
//   - when chown is true, ownership (user and group) is set to uid/gid
//   - the owner is guaranteed read+write on files and read+write+traverse on
//     directories; existing extra bits (group/other, execute) are kept, and
//     setuid/setgid/sticky bits are dropped
//
// Symlinks are never followed: the link itself is re-owned and its target is
// left alone, so a link pointing outside the server directory cannot be used
// to change host files. A failure on one entry does not stop the walk.
func RepairPermissions(root string, uid, gid int, chown bool) RepairResult {
	var res RepairResult

	fail := func(err error) {
		res.Failed++
		if res.FirstErr == nil {
			res.FirstErr = err
		}
	}

	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Could not stat the entry or read the directory; note it and
			// carry on with the rest of the tree.
			fail(err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		res.Scanned++

		info, err := d.Info()
		if err != nil {
			fail(err)
			return nil
		}

		if chown {
			if err := os.Lchown(path, uid, gid); err != nil {
				fail(err)
				return nil
			}
		}

		// Only regular files and directories get their mode touched. Chmod
		// follows symlinks, and devices/sockets/pipes are not ours to change.
		var want fs.FileMode
		switch {
		case info.IsDir():
			want = info.Mode().Perm() | ownerDirBits
		case info.Mode().IsRegular():
			want = info.Mode().Perm() | ownerFileBits
		default:
			return nil
		}

		// Compare including the special bits so setuid/setgid/sticky get
		// stripped (chown clears some of them, but not on every platform).
		current := info.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
		if current != want {
			// Runs before WalkDir reads a directory, so a directory that was
			// unreadable becomes readable in time to descend into it.
			if err := os.Chmod(path, want); err != nil {
				fail(err)
				return nil
			}
			res.ModesFixed++
		}
		return nil
	})

	return res
}
