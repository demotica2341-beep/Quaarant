//go:build linux

package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestFileOps(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask uint64
		want []string
	}{
		{"merged create, open, write (CI run 46688231920)", fanCreate | fanOpen | fanCloseWrite, []string{"create", "open", "write"}},
		{"merged create, write, delete", fanCreate | fanOpen | fanCloseWrite | fanDelete, []string{"create", "open", "write", "unlink"}},
		{"merged open and write", fanOpen | fanCloseWrite, []string{"open", "write"}},
		{"merged create and chmod", fanCreate | fanAttrib, []string{"create", "chmod"}},
		{"create", fanCreate, []string{"create"}},
		{"open", fanOpen, []string{"open"}},
		{"write", fanCloseWrite, []string{"write"}},
		{"chmod", fanAttrib, []string{"chmod"}},
		{"delete", fanDelete, []string{"unlink"}},
		{"mkdir", fanCreate | fanOnDir, []string{"mkdir"}},
		{"merged mkdir and chmod", fanCreate | fanAttrib | fanOnDir, []string{"mkdir", "chmod"}},
		{"rmdir", fanDelete | fanOnDir, []string{"unlink"}},
		{"directory open: noise", fanOpen | fanOnDir, nil},
		{"directory close-write: noise", fanCloseWrite | fanOnDir, nil},
		{"exec open alone is no file op", fanOpenExec, nil},
		{"exec open and open", fanOpenExec | fanOpen, []string{"open"}},
		{"nothing", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fileOps(tc.mask); strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("fileOps(%#x) = %v, want %v", tc.mask, got, tc.want)
			}
		})
	}
}

// TestITestFanotifyMerged reproduces CI run 46688231920: fanotify merges queued events for the
// same file and process into one event whose mask holds several bits. Nothing reads the queue
// while a child shell creates and writes a file, so the kernel merges its create, open and
// close-write; every one of them must still be reported.
func TestITestFanotifyMerged(t *testing.T) {
	if os.Getenv("QT_ITEST") != "1" || os.Geteuid() != 0 {
		t.Skip("integration test: QT_ITEST=1 as root (fanotify needs CAP_SYS_ADMIN)")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fd, mountFD := testFanotify(t, dir)

	// One process (the shell's own redirect): create, open, write, close. Nobody reads yet.
	cmd := exec.Command("/bin/sh", "-c", "echo data > f")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh: %v: %s", err, out)
	}

	c := newCollector()
	drainFanotify(t, c, fd, mountFD)
	got := opsUnder(t, c, dir)
	f := filepath.Join(dir, "f")
	for _, want := range []string{"create", "open", "write"} {
		if !contains(got[f], want) {
			t.Errorf("%s: no %q event; got %v (all: %v)", f, want, got[f], got)
		}
	}
	if ops := got[f]; len(ops) >= 3 && (index(ops, "create") >= index(ops, "open") || index(ops, "open") >= index(ops, "write")) {
		t.Errorf("%s: ops out of order: %v", f, ops)
	}
}

// testFanotify sets up a non-blocking fanotify group like watchFiles does, on dir's filesystem.
func testFanotify(t *testing.T, dir string) (fd, mountFD int) {
	t.Helper()
	const fanNonblock = 0x2
	r, _, e := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassNotif|fanCloexec|fanNonblock|fanReportDFIDName, uintptr(syscall.O_RDONLY|syscall.O_LARGEFILE), 0)
	if e != 0 {
		t.Fatalf("fanotify_init: %v", e)
	}
	fd = int(r)
	t.Cleanup(func() { _ = syscall.Close(fd) })
	p, err := syscall.BytePtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	mask := uint64(fileMask)
	dirfd := atFDCWD
	if _, _, e := syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, uintptr(fd), fanMarkAdd|fanMarkFilesystem, uintptr(mask), uintptr(dirfd), uintptr(unsafe.Pointer(p)), 0); e != 0 {
		t.Fatalf("fanotify_mark: %v", e)
	}
	mountFD, err = syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(mountFD) })
	return fd, mountFD
}

// drainFanotify reads every queued event (the group is non-blocking) into the collector.
func drainFanotify(t *testing.T, c *collector, fd, mountFD int) {
	t.Helper()
	buf := make([]byte, 64<<10)
	for {
		n, err := syscall.Read(fd, buf)
		if errors.Is(err, syscall.EAGAIN) {
			return
		}
		if err != nil {
			t.Fatalf("read fanotify: %v", err)
		}
		b := buf[:n]
		for len(b) >= metadataLen {
			evLen := int(binary.NativeEndian.Uint32(b[0:4]))
			if evLen < metadataLen || evLen > len(b) {
				break
			}
			c.fanEvent(b[:evLen], mountFD)
			b = b[evLen:]
		}
	}
}

// opsUnder groups the collector's file events under dir by path, in order.
func opsUnder(t *testing.T, c *collector, dir string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, ev := range c.ring {
		if ev.Kind != "file" {
			continue
		}
		var f fileEvent
		if err := json.Unmarshal(ev.Data, &f); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(f.Path, dir+"/") {
			out[f.Path] = append(out[f.Path], f.Op)
		}
	}
	return out
}

func contains(ops []string, op string) bool { return index(ops, op) >= 0 }

func index(ops []string, op string) int {
	for i, o := range ops {
		if o == op {
			return i
		}
	}
	return -1
}
