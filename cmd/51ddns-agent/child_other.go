//go:build !linux

package main

import "os/exec"

func bindChild(*exec.Cmd) {}

func noNewPrivs() bool { return false }
