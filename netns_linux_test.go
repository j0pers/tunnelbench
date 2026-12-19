//go:build linux

package main

import (
	"os"
	"syscall"
	"testing"
)

// fakeSetns records each setns call and answers with the next errno.
type fakeSetns struct {
	fds    []uintptr
	errnos []syscall.Errno
}

func (f *fakeSetns) setns(fd uintptr) syscall.Errno {
	f.fds = append(f.fds, fd)
	if len(f.errnos) == 0 {
		return 0
	}
	e := f.errnos[0]
	f.errnos = f.errnos[1:]
	return e
}

// readInNetns joins the target namespace, reads, and always setns()s back;
// restored is false only when that restore failed (the caller then keeps
// the thread locked so Go discards it). Runs unprivileged: setns is faked.
func TestReadInNetnsEntersAndRestores(t *testing.T) {
	names := []string{"net.core.somaxconn", "net.tunnelbench.missing"}
	self := os.Getpid()
	for _, tc := range []struct {
		name         string
		pid          int
		errnos       []syscall.Errno
		calls        int
		restored     bool
		statusOfLast string
	}{
		{"enter and restore", self, nil, 2, true, readNotPresent},
		{"restore fails", self, []syscall.Errno{0, syscall.EINVAL}, 2, false, readNotPresent},
		{"enter not permitted", self, []syscall.Errno{syscall.EPERM}, 1, true, readNeedsRoot},
		{"enter fails", self, []syscall.Errno{syscall.EINVAL}, 1, true, readUnreadable},
		{"no such process", 1 << 30, nil, 0, true, readNotPresent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSetns{errnos: tc.errnos}
			out, restored := readInNetns(tc.pid, names, f.setns)
			if len(f.fds) != tc.calls {
				t.Fatalf("setns called %d times, want %d", len(f.fds), tc.calls)
			}
			if tc.calls == 2 && f.fds[0] == f.fds[1] {
				t.Errorf("restore used the target fd %d, want the original namespace's", f.fds[1])
			}
			if restored != tc.restored {
				t.Errorf("restored %v, want %v", restored, tc.restored)
			}
			if len(out) != len(names) || out[len(out)-1].Status != tc.statusOfLast {
				t.Errorf("readings %+v, want %d with last status %q", out, len(names), tc.statusOfLast)
			}
		})
	}
}
