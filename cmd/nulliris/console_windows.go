//go:build windows

package main

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// attachParentConsole lets the headless flags print to the terminal that launched them.
// Release builds use the GUI subsystem (-H=windowsgui), which starts with no console, so
// without this --version, --self-check and --triage-* produce no visible output.
// GUI launches are left detached so Ctrl+C in the terminal cannot kill the window.
func attachParentConsole(args []string) {
	headless := false
	for _, a := range args {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if name != "demo" && name != "dev" && name != "no-alerts" {
			headless = true
		}
	}
	if !headless {
		return
	}
	needOut, needErr := !hasHandle(windows.STD_OUTPUT_HANDLE), !hasHandle(windows.STD_ERROR_HANDLE)
	if !needOut && !needErr {
		return // already a console build, piped, or redirected
	}
	const attachParentProcess = ^uintptr(0)
	attach := windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")
	if r, _, _ := attach.Call(attachParentProcess); r == 0 {
		return
	}
	con, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return
	}
	if needOut {
		os.Stdout = con
	}
	if needErr {
		os.Stderr = con
	}
}

func hasHandle(id uint32) bool {
	h, err := windows.GetStdHandle(id)
	return err == nil && h != 0 && h != windows.InvalidHandle
}
