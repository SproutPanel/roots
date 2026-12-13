package filesystem

import (
	"os"
	"path/filepath"
	"testing"
)

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	return info.Mode()
}

func TestRepairPermissionsWidensOwnerBits(t *testing.T) {
	root := t.TempDir()
	lockedDir := filepath.Join(root, "world")
	nested := filepath.Join(lockedDir, "region")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	readOnly := filepath.Join(nested, "r.0.0.mca")
	script := filepath.Join(root, "start.sh")
	fine := filepath.Join(root, "server.properties")
	for path, mode := range map[string]os.FileMode{readOnly: 0444, script: 0555, fine: 0644} {
		if err := os.WriteFile(path, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	// A directory the owner cannot even list, as extracted from a bad archive.
	if err := os.Chmod(nested, 0000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockedDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(lockedDir, 0755); os.Chmod(nested, 0755) })

	res := RepairPermissions(root, os.Getuid(), os.Getgid(), false)
	if err := res.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := map[string]os.FileMode{
		lockedDir: 0700,
		nested:    0700,
		readOnly:  0644,
		script:    0755,
		fine:      0644,
	}
	for path, mode := range want {
		if got := modeOf(t, path).Perm(); got != mode {
			t.Errorf("%s: mode = %o, want %o", path, got, mode)
		}
	}
	if res.ModesFixed != 4 {
		t.Errorf("ModesFixed = %d, want 4", res.ModesFixed)
	}
	if res.Scanned != 6 { // root, world, region, 3 files
		t.Errorf("Scanned = %d, want 6", res.Scanned)
	}
}

func TestRepairPermissionsDoesNotFollowSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(outside, []byte("secret"), 0400); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	hidden := filepath.Join(outsideDir, "inner")
	if err := os.WriteFile(hidden, []byte("x"), 0400); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(root, "dirlink")); err != nil {
		t.Fatal(err)
	}

	res := RepairPermissions(root, os.Getuid(), os.Getgid(), true)
	if err := res.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := modeOf(t, outside).Perm(); got != 0400 {
		t.Errorf("symlink target mode changed to %o", got)
	}
	if got := modeOf(t, hidden).Perm(); got != 0400 {
		t.Errorf("file behind directory symlink changed to %o", got)
	}
}

func TestRepairPermissionsStripsSetuid(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "helper")
	if err := os.WriteFile(bin, []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0755|os.ModeSetuid|os.ModeSetgid); err != nil {
		t.Skipf("cannot set setuid here: %v", err)
	}
	if modeOf(t, bin)&os.ModeSetuid == 0 {
		t.Skip("filesystem ignores setuid")
	}

	res := RepairPermissions(root, os.Getuid(), os.Getgid(), false)
	if err := res.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m := modeOf(t, bin); m&(os.ModeSetuid|os.ModeSetgid) != 0 || m.Perm() != 0755 {
		t.Errorf("mode = %v, want plain 0755", m)
	}
}

func TestRepairPermissionsReportsFailures(t *testing.T) {
	res := RepairPermissions(filepath.Join(t.TempDir(), "missing"), os.Getuid(), os.Getgid(), false)
	if res.Err() == nil {
		t.Fatal("expected an error for a missing root")
	}
}
