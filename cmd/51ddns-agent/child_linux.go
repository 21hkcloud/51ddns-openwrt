package main

import (
	"os/exec"
	"syscall"
)

// Do not leave a tunnel behind if the supervisor is killed.
func bindChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

// /proc may be hidden inside ujail. Query the running thread directly.
func noNewPrivs() bool {
	const prGetNoNewPrivs = 39
	v, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0, 0, 0, 0)
	return errno == 0 && v == 1
}
