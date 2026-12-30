package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Run in a short-lived launcher. Landlock applies to this thread and its
// descendants. Exec on this same thread before starting any CLI code.
func isolatedClaude() error {
	runtime.LockOSThread()
	if len(os.Args) < 4 {
		return unix.EINVAL
	}
	dir := os.Args[2]
	if filepath.Dir(dir) != "/tmp" || !strings.HasPrefix(filepath.Base(dir), "claude-run-") {
		return fmt.Errorf("expected private run directory")
	}
	// The TUI and MCP helpers re-exec this file under Landlock.
	helper, err := os.Executable()
	if err != nil {
		return err
	}
	const read = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	const rx = read | unix.LANDLOCK_ACCESS_FS_EXECUTE
	const write = unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
	const rw = read | write | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER
	attr := unix.LandlockRulesetAttr{Handled_access_fs: rw | rx | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK,
		Scoped: unix.LANDLOCK_SCOPE_SIGNAL}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), 24, 0)
	if errno != 0 {
		return errno
	}
	defer unix.Close(int(fd))
	allow := func(path string, rights uint64, optional bool) error {
		n, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if optional && err == unix.ENOENT {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		defer unix.Close(n)
		rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(n)}
		_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if e != 0 {
			return fmt.Errorf("%s: %w", path, e)
		}
		return nil
	}
	for _, r := range []struct {
		path     string
		rights   uint64
		optional bool
	}{
		{helper, unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_EXECUTE, false},
		{"/usr", rx, false}, {"/etc", read, false}, {"/sys", read, false},
		{"/dev", read | unix.LANDLOCK_ACCESS_FS_WRITE_FILE, false},
		{"/config/home", rw, false}, {"/config/cache/magpie/claude-code", rx, false},
		{"/config/cache/bun", rw, true}, {"/config/cache/claude-cli-nodejs", rw, true},
		{"/tmp/claude-work-65532", read, true}, {dir, rw, false},
	} {
		if err := allow(r.path, r.rights, r.optional); err != nil {
			return err
		}
	}
	if err := os.Setenv("TMPDIR", dir); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return e
	}
	return unix.Exec(os.Args[3], os.Args[3:], os.Environ())
}
