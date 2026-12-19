//go:build linux

package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
)

// setnsSysctls reads sysctls inside the network namespace of pid.
//
// /proc/sys/net/* answers for the network namespace of the thread that opens
// the file, so reading /proc/PID/root/proc/sys/net/... from the host shows the
// HOST's values. Instead, a dedicated goroutine locks itself to its OS thread,
// joins the namespace with setns(2), reads /proc/sys/net there and setns()s
// back to the thread's original namespace. The thread is unlocked only when
// that restore succeeded; otherwise it stays locked and the Go runtime
// terminates it when the goroutine exits. That alone is not enough: if the
// goroutine happens to run on the main thread, the runtime cannot terminate
// it, and since /proc/net is /proc/self/net (the thread-group leader's
// namespace) every later host /proc/net read would come from the target
// namespace; inspector.path therefore reads /proc/thread-self/net.
// Read-only: setns changes only this thread, and nothing is written.
func setnsSysctls(pid int, names []string) []SysctlReading {
	trap, ok := setnsTrap()
	if !ok {
		return netnsStatusAll(names, readUnreadable)
	}
	setns := func(fd uintptr) syscall.Errno {
		_, _, errno := syscall.RawSyscall(trap, fd, syscall.CLONE_NEWNET, 0)
		return errno
	}
	ch := make(chan []SysctlReading, 1)
	go func() {
		runtime.LockOSThread()
		out, restored := readInNetns(pid, names, setns)
		if restored {
			runtime.UnlockOSThread()
		}
		ch <- out
	}()
	return <-ch
}

// readInNetns must run on a locked OS thread. setns joins the network
// namespace open as fd on the calling thread (tests pass a fake). restored
// reports whether the thread is back in (or never left) its original
// network namespace.
func readInNetns(pid int, names []string, setns func(fd uintptr) syscall.Errno) (out []SysctlReading, restored bool) {
	self, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return netnsStatusAll(names, classifyReadErr(err)), true
	}
	defer self.Close()
	f, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return netnsStatusAll(names, classifyReadErr(err)), true
	}
	defer f.Close()
	if errno := setns(f.Fd()); errno != 0 {
		status := readUnreadable
		if errno == syscall.EPERM || errno == syscall.EACCES {
			status = readNeedsRoot
		}
		return netnsStatusAll(names, status), true
	}
	defer func() { restored = setns(self.Fd()) == 0 }()
	out = make([]SysctlReading, 0, len(names))
	for _, name := range names {
		b, err := os.ReadFile(sysctlPath(name))
		switch {
		case err != nil:
			out = append(out, SysctlReading{Name: name, Status: classifyReadErr(err)})
		default:
			out = append(out, SysctlReading{Name: name, Value: strings.TrimSpace(string(b)), Status: readOK})
		}
	}
	return out, false
}

// setnsTrap is the setns(2) system call number. The frozen syscall package
// does not define SYS_SETNS on every architecture (linux/amd64 lacks it), so
// the numbers come from the kernel's syscall tables.
func setnsTrap() (uintptr, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 308, true
	case "arm64", "riscv64", "loong64":
		return 268, true
	case "386":
		return 346, true
	case "arm":
		return 375, true
	case "ppc64", "ppc64le":
		return 350, true
	case "s390x":
		return 339, true
	case "mips64", "mips64le":
		return 5303, true
	}
	return 0, false
}
