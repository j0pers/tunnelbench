//go:build windows

package main

import (
	"errors"
	"syscall"
	"time"
)

// Windows runs the load test only: no open-files limit like RLIMIT_NOFILE to
// check, and no process counters for the generator self-check.

func fdLimit() (cur, max uint64, err error) { return 0, 0, errors.ErrUnsupported }
func processCPUTime() (time.Duration, bool) { return 0, false }
func peakRSSBytes() int64                   { return 0 }

func isTerminal(fd int) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(fd), &mode) == nil
}

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

const enableEchoInput = 0x0004

// disableEcho turns off console echo for the hidden password prompt and
// returns a function that restores the original mode.
func disableEcho(fd int) (restore func(), err error) {
	h := syscall.Handle(fd)
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return nil, err
	}
	set := func(m uint32) error {
		if ok, _, err := setConsoleMode.Call(uintptr(h), uintptr(m)); ok == 0 {
			return err
		}
		return nil
	}
	if err := set(mode &^ enableEchoInput); err != nil {
		return nil, err
	}
	return func() { _ = set(mode) }, nil
}
