//go:build windows

package adapters

import (
	"os/exec"
	"syscall"
)

// hideCmdWindow prevents background ssh.exe processes from flashing a console
// window when AgentStalker runs as a GUI executable (-H=windowsgui).
func hideCmdWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
