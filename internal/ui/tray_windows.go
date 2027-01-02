//go:build windows

package ui

import (
	"unsafe"

	"github.com/brandofsacrifice/nulliris/internal/security"
	"golang.org/x/sys/windows"
)

const (
	wmAppTray = 0x8002 // WM_APP + 2

	nimAdd, nimModify, nimDelete         = 0, 1, 2
	nifMessage, nifIcon, nifTip, nifInfo = 0x1, 0x2, 0x4, 0x10
	niifWarning                          = 0x2
	wmLButtonUp                          = 0x0202
	ninBalloonUserClick                  = 0x0405
	swRestore                            = 9
)

var (
	procShellNotifyIconW    = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procIsIconic            = user32.NewProc("IsIconic")
)

// notifyIconData mirrors NOTIFYICONDATAW.
type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

func trayCall(op uintptr, hwnd uintptr, fill func(*notifyIconData)) bool {
	nid := notifyIconData{hWnd: hwnd, uID: 1}
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	if fill != nil {
		fill(&nid)
	}
	r, _, _ := procShellNotifyIconW.Call(op, uintptr(unsafe.Pointer(&nid)))
	return r != 0
}

func trayAdd(hwnd, icon uintptr) bool {
	return trayCall(nimAdd, hwnd, func(n *notifyIconData) {
		n.uFlags = nifMessage | nifIcon | nifTip
		n.uCallbackMessage = wmAppTray
		n.hIcon = icon
		setUTF16(n.szTip[:], "NullIris")
	})
}

// trayAlert shows a native Windows notification. The text has already been redacted by Ingest.
func trayAlert(hwnd uintptr, title, body string) bool {
	return trayCall(nimModify, hwnd, func(n *notifyIconData) {
		n.uFlags = nifInfo
		n.dwInfoFlags = niifWarning
		setUTF16(n.szInfoTitle[:], security.ClipUTF8(title, 63))
		setUTF16(n.szInfo[:], security.ClipUTF8(body, 255))
	})
}

func trayRemove(hwnd uintptr) { trayCall(nimDelete, hwnd, nil) }

// onTrayMessage brings the window forward when the icon or a notification is clicked.
func onTrayMessage(hwnd, lParam uintptr) {
	if lParam != wmLButtonUp && lParam != ninBalloonUserClick {
		return
	}
	if r, _, _ := procIsIconic.Call(hwnd); r != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	}
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

// setUTF16 copies s into dst, always leaving a terminating NUL.
func setUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return // embedded NUL: leave the field empty
	}
	copy(dst[:len(dst)-1], u)
}
