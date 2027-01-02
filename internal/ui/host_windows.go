//go:build windows

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/brandofsacrifice/nulliris/internal/adapters"
	"github.com/brandofsacrifice/nulliris/internal/analytics"
	"github.com/brandofsacrifice/nulliris/internal/export"
	"github.com/brandofsacrifice/nulliris/internal/model"
	"github.com/brandofsacrifice/nulliris/internal/procmon"
	"github.com/brandofsacrifice/nulliris/internal/store"
	"github.com/brandofsacrifice/nulliris/internal/triage"
	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	swShowNormal       = 1
	wmDestroy          = 0x0002
	wmSize             = 0x0005
	wmMove             = 0x0003
	wmMoving           = 0x0216
	wmAppPush          = 0x8001 // WM_APP + 1
	wmGetMinMaxInfo    = 0x0024
	wmSetIcon          = 0x0080
	iconSmall          = 0
	iconBig            = 1
	idcArrow           = 32512
	dwmwaUseImmersive  = 20
	cfUnicodeText      = 13
	gmemMoveable       = 0x0002
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")

	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procPostMessageW          = user32.NewProc("PostMessageW")
	procShowWindow            = user32.NewProc("ShowWindow")
	procUpdateWindow          = user32.NewProc("UpdateWindow")
	procLoadCursorW           = user32.NewProc("LoadCursorW")
	procLoadIconW             = user32.NewProc("LoadIconW")
	procSendMessageW          = user32.NewProc("SendMessageW")
	procGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	procSetProcessDpiAwareCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	procOpenClipboard         = user32.NewProc("OpenClipboard")
	procCloseClipboard        = user32.NewProc("CloseClipboard")
	procEmptyClipboard        = user32.NewProc("EmptyClipboard")
	procSetClipboardData      = user32.NewProc("SetClipboardData")
	procGetModuleHandleW      = kernel32.NewProc("GetModuleHandleW")
	procGlobalAlloc           = kernel32.NewProc("GlobalAlloc")
	procGlobalFree            = kernel32.NewProc("GlobalFree")
	procGlobalLock            = kernel32.NewProc("GlobalLock")
	procGlobalUnlock          = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory         = kernel32.NewProc("RtlMoveMemory")
	procCreateSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	procDwmSetWindowAttribute = dwmapi.NewProc("DwmSetWindowAttribute")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x, y int32
}

type msgStruct struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type minMaxInfo struct {
	ptReserved     point
	ptMaxSize      point
	ptMaxPosition  point
	ptMinTrackSize point
	ptMaxTrackSize point
}

// HostOptions configures the local-only native WebView2 window.
type HostOptions struct {
	Title           string
	DevToolsEnabled bool
	DemoMode        bool
	Store           *store.Store
	Adapters        *adapters.Manager
	Radar           *procmon.Monitor
	Triage          *triage.Manager
	Alerts          bool // desktop notifications for new critical findings
}

type ipcRequest struct {
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload"`
}

type ipcEnvelope struct {
	Type    string `json:"type"` // "response" | "delta"
	ID      string `json:"id,omitempty"`
	OK      bool   `json:"ok,omitempty"`
	Error   string `json:"error,omitempty"`
	Payload any    `json:"payload,omitempty"`
}

type hostState struct {
	hwnd     uintptr
	chromium *edge.Chromium
	webview  *edge.ICoreWebView2
	store    *store.Store
	adapters *adapters.Manager
	radar    *procmon.Monitor
	triage   *triage.Manager

	pushMu    sync.Mutex
	pushQueue []string
	ready     bool
}

var activeHost *hostState

// Run starts the native Win32 + WebView2 UI loop (must be called on main goroutine).
func Run(opts HostOptions) error {
	runtime.LockOSThread()

	// Per-Monitor DPI Awareness v2 (-4) for sharp rendering on high-DPI displays.
	_, _, _ = procSetProcessDpiAwareCtx.Call(^uintptr(3))

	html, styleHash, scriptHash, err := BuildHardenedHTML()
	if err != nil {
		return fmt.Errorf("embed assets: %w", err)
	}
	opts.Store.SetSecurityMeta(styleHash, scriptHash, true, opts.DemoMode, opts.DevToolsEnabled)

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("NullIrisHUDClass")
	winTitle, _ := windows.UTF16PtrFromString(opts.Title)

	// Dark obsidian brush (#06090f -> BGR 0x000F0906) eliminates white flash on launch.
	bgBrush, _, _ := procCreateSolidBrush.Call(0x000F0906)
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	// Load embedded RT_GROUP_ICON (ID 1) generated by scripts/genicon.go
	appIcon, _, _ := procLoadIconW.Call(hInst, 1)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hIcon:         appIcon,
		hCursor:       cursor,
		hbrBackground: bgBrush,
		lpszClassName: className,
		hIconSm:       appIcon,
	}
	if r, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW failed: %v", callErr)
	}

	screenW, _, _ := procGetSystemMetrics.Call(0)
	screenH, _, _ := procGetSystemMetrics.Call(1)
	winW := uintptr(1460)
	winH := uintptr(920)
	if screenW > 0 && winW > screenW-80 {
		winW = screenW - 80
	}
	if screenH > 0 && winH > screenH-80 {
		winH = screenH - 80
	}
	posX := (screenW - winW) / 2
	posY := (screenH - winH) / 2

	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		wsOverlappedWindow|wsVisible,
		posX, posY, winW, winH,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %v", callErr)
	}

	// Enable Windows 11 native dark title bar and set taskbar/titlebar icon.
	var darkMode int32 = 1
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaUseImmersive, uintptr(unsafe.Pointer(&darkMode)), 4)
	if appIcon != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, appIcon)
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, appIcon)
	}

	_, _, _ = procShowWindow.Call(hwnd, swShowNormal)
	_, _, _ = procUpdateWindow.Call(hwnd)

	// Isolate WebView2 browser profile inside %LOCALAPPDATA%\NullIris\WebView2Data.
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		localAppData = os.TempDir()
	}
	dataPath := filepath.Join(localAppData, "NullIris", "WebView2Data")
	_ = os.MkdirAll(dataPath, 0o700)

	chromium := edge.NewChromium()
	chromium.DataPath = dataPath
	chromium.Debug = opts.DevToolsEnabled
	// Disable unneeded browser background features & network predictors for offline UI hygiene.
	chromium.AdditionalBrowserArgs = []string{
		"--disable-features=msWebOOUI,msPdfOOUI,Translate,MediaRouter",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-extensions",
		"--no-pings",
		"--disable-domain-reliability",
	}

	h := &hostState{
		hwnd:     hwnd,
		chromium: chromium,
		store:    opts.Store,
		adapters: opts.Adapters,
		radar:    opts.Radar,
		triage:   opts.Triage,
	}
	activeHost = h

	chromium.MessageCallback = func(message string, sender *edge.ICoreWebView2, _ *edge.ICoreWebView2WebMessageReceivedEventArgs) {
		h.webview = sender
		h.handleIPC(message)
	}

	// Hard-block EVERY network resource request inside WebView2.
	chromium.WebResourceRequestedCallback = func(req *edge.ICoreWebView2WebResourceRequest, args *edge.ICoreWebView2WebResourceRequestedEventArgs) {
		uri, err := req.GetUri()
		if err != nil {
			return
		}
		lower := strings.ToLower(uri)
		if strings.HasPrefix(lower, "about:") || strings.HasPrefix(lower, "data:") {
			return
		}
		if env := chromium.Environment(); env != nil {
			if resp, rErr := env.CreateWebResourceResponse([]byte("Blocked by NullIris Offline UI Policy"), 403, "Forbidden", "Content-Type: text/plain"); rErr == nil {
				defer resp.Release()
				_ = args.PutResponse(resp)
			}
		}
	}

	if ok := chromium.Embed(hwnd); !ok {
		return fmt.Errorf("failed to embed WebView2 runtime")
	}

	// Apply maximum WebView2 hardening settings.
	chromium.SetGlobalPermission(edge.CoreWebView2PermissionStateDeny)
	chromium.SetBackgroundColour(6, 9, 15, 255) // #06090f
	if settings, err := chromium.GetSettings(); err == nil && settings != nil {
		_ = settings.PutIsScriptEnabled(true)
		_ = settings.PutIsWebMessageEnabled(true)
		_ = settings.PutAreDefaultScriptDialogsEnabled(false)
		_ = settings.PutIsStatusBarEnabled(false)
		_ = settings.PutAreDevToolsEnabled(opts.DevToolsEnabled)
		_ = settings.PutAreDefaultContextMenusEnabled(opts.DevToolsEnabled)
		_ = settings.PutAreHostObjectsAllowed(false)
		_ = settings.PutIsZoomControlEnabled(false)
		_ = settings.PutIsBuiltInErrorPageEnabled(false)
	}
	chromium.AddWebResourceRequestedFilter("*", edge.COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
	chromium.Resize()
	chromium.NavigateToString(html)
	_ = chromium.Show()

	// Subscribe to batched 120ms store deltas.
	alerts := alertGate{resolved: opts.Triage.IsResolved}
	alertsOn := opts.Alerts && trayAdd(hwnd, appIcon)
	opts.Store.SetDeltaCallback(func(delta model.DeltaBatch) {
		if alertsOn {
			if title, body, ok := alerts.next(delta.Events, time.Now()); ok {
				if opts.DemoMode {
					title = "[Demo] " + title
				}
				trayAlert(hwnd, title, body)
			}
		}
		h.pushEnvelope(ipcEnvelope{
			Type:    "delta",
			Payload: delta,
		})
	})

	// Standard Win32 STA message pump.
	var msg msgStruct
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	chromium.ShuttingDown()
	return nil
}

func wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmSize:
		if activeHost != nil && activeHost.chromium != nil {
			activeHost.chromium.Resize()
		}
		return 0
	case wmMove, wmMoving:
		if activeHost != nil && activeHost.chromium != nil {
			_ = activeHost.chromium.NotifyParentWindowPositionChanged()
		}
	case wmGetMinMaxInfo:
		if lParam != 0 {
			var mmi minMaxInfo
			_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&mmi)), lParam, unsafe.Sizeof(mmi))
			mmi.ptMinTrackSize.x = 1040
			mmi.ptMinTrackSize.y = 660
			_, _, _ = procRtlMoveMemory.Call(lParam, uintptr(unsafe.Pointer(&mmi)), unsafe.Sizeof(mmi))
			return 0
		}
	case wmAppPush:
		if activeHost != nil {
			activeHost.drainPushQueue()
		}
		return 0
	case wmAppTray:
		onTrayMessage(hwnd, lParam)
		return 0
	case wmDestroy:
		trayRemove(hwnd)
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func (h *hostState) pushEnvelope(env ipcEnvelope) {
	raw, err := json.Marshal(env)
	if err != nil {
		return
	}
	h.pushMu.Lock()
	if !h.ready && env.Type == "delta" {
		h.pushMu.Unlock()
		return
	}
	h.pushQueue = append(h.pushQueue, string(raw))
	if len(h.pushQueue) > 200 {
		h.pushQueue = h.pushQueue[len(h.pushQueue)-200:]
	}
	h.pushMu.Unlock()
	_, _, _ = procPostMessageW.Call(h.hwnd, wmAppPush, 0, 0)
}

func (h *hostState) drainPushQueue() {
	h.pushMu.Lock()
	if len(h.pushQueue) == 0 {
		h.pushMu.Unlock()
		return
	}
	batch := append([]string(nil), h.pushQueue...)
	h.pushQueue = h.pushQueue[:0]
	h.pushMu.Unlock()

	if h.webview == nil {
		return
	}
	for _, msg := range batch {
		_ = h.webview.PostWebMessageAsString(msg)
	}
}

func (h *hostState) handleIPC(raw string) {
	var req ipcRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return
	}
	reply := func(ok bool, payload any, errMsg string) {
		env := ipcEnvelope{
			Type:    "response",
			ID:      req.ID,
			OK:      ok,
			Error:   errMsg,
			Payload: payload,
		}
		if b, err := json.Marshal(env); err == nil && h.webview != nil {
			_ = h.webview.PostWebMessageAsString(string(b))
		}
	}

	switch req.Method {
	case "bootstrap":
		h.pushMu.Lock()
		h.ready = true
		h.pushMu.Unlock()
		reply(true, map[string]any{
			"sessions":               h.store.Sessions(),
			"events":                 h.store.QueryEvents(model.EventFilter{Limit: 250}, true),
			"counts":                 h.store.Counts(),
			"processes":              h.store.Processes(),
			"agent_resources":        h.store.AgentResources(),
			"process_controls_armed": h.radar != nil && h.radar.IsArmed(),
			"commands":               h.store.TopCommands(100),
			"sources":                h.store.Sources(),
			"sparkline":              h.store.Sparkline(),
			"posture":                h.store.Posture(),
			"total_stored":           h.store.TotalStored(),
		}, "")

	case "queryEvents":
		var f model.EventFilter
		_ = json.Unmarshal(req.Payload, &f)
		reply(true, map[string]any{
			"events":       h.store.QueryEvents(f, true),
			"counts":       h.store.Counts(),
			"total_stored": h.store.TotalStored(),
		}, "")

	case "getEventDetail":
		var p struct {
			ID uint64 `json:"id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid event id")
			return
		}
		ev, ok := h.store.GetEventByID(p.ID)
		if !ok {
			reply(false, nil, "event not found in ring buffer")
			return
		}
		reply(true, ev, "")

	case "getProcesses":
		reply(true, map[string]any{
			"processes":              h.store.Processes(),
			"agent_resources":        h.store.AgentResources(),
			"process_controls_armed": h.radar != nil && h.radar.IsArmed(),
			"commands":               h.store.TopCommands(120),
		}, "")

	case "setProcessControlArmed":
		var p struct {
			Armed bool `json:"armed"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid arm payload")
			return
		}
		if h.radar == nil {
			reply(false, nil, "process radar unavailable")
			return
		}
		h.radar.SetArmed(p.Armed)
		stateTxt := "LOCKED (read-only)"
		if p.Armed {
			stateTxt = "ARMED (session-only, unprivileged tracked agent processes)"
		}
		h.adapters.Ingest(model.Event{
			AgentType:    "custom",
			SessionID:    "procmon-audit",
			SessionTitle: "NullIris Audit Trail",
			Kind:         model.KindSystem,
			ToolName:     "kill-gate",
			Title:        "Process controls " + stateTxt,
			Body:         "Session-only control state changed by user inside Radar.",
		})
		reply(true, map[string]any{"armed": h.radar.IsArmed()}, "")

	case "terminateProcess":
		var p struct {
			PID  uint32 `json:"pid"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid terminate payload")
			return
		}
		if h.radar == nil {
			reply(false, nil, "process radar unavailable")
			return
		}
		res, err := h.radar.TerminateTrackedProcess(p.PID, p.Name)
		if err != nil {
			h.adapters.Ingest(model.Event{
				AgentType:    "custom",
				SessionID:    "procmon-audit",
				SessionTitle: "NullIris Audit Trail",
				Kind:         model.KindSystem,
				ToolName:     "kill-gate",
				Title:        fmt.Sprintf("Terminate REFUSED for PID %d (%s)", p.PID, p.Name),
				Body:         err.Error(),
			})
			reply(false, nil, err.Error())
			return
		}
		h.adapters.Ingest(model.Event{
			AgentType:    "custom",
			SessionID:    "procmon-audit",
			SessionTitle: "NullIris Audit Trail",
			Kind:         model.KindSystem,
			ToolName:     "kill-gate",
			Title:        fmt.Sprintf("Terminated %s (PID %d · %s)", res.Name, res.PID, res.AgentFamily),
			Body:         "Unprivileged same-user TerminateProcess after arming, allow-list and live path checks. Exe: " + res.ExePath,
		})
		h.radar.RefreshNow()
		reply(true, map[string]any{
			"terminated":             res,
			"processes":              h.store.Processes(),
			"agent_resources":        h.store.AgentResources(),
			"process_controls_armed": h.radar.IsArmed(),
		}, "")

	case "getGraph":
		reply(true, h.store.Graph(24), "")

	case "getSessionDNA":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil || p.SessionID == "" {
			reply(false, nil, "session_id required")
			return
		}
		var target model.AgentSession
		for _, s := range h.store.Sessions() {
			if s.ID == p.SessionID {
				target = s
				break
			}
		}
		evs := h.store.QueryEvents(model.EventFilter{SessionID: p.SessionID, Limit: 500}, true)
		// QueryEvents returns newest-first; reverse to oldest-first for timeline & loops.
		for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
			evs[i], evs[j] = evs[j], evs[i]
		}
		reply(true, analytics.ComputeSessionDNA(target, evs), "")

	case "getSecurityMatrix":
		var p struct {
			Domain     string `json:"domain"`
			TriageView string `json:"triage_view"`
		}
		_ = json.Unmarshal(req.Payload, &p)
		filter := model.EventFilter{MinRisk: model.RiskWarn, Limit: 300}
		if p.Domain == "security" || p.Domain == "operational" {
			filter.Domain = p.Domain
		}
		flagged := h.store.QueryEvents(filter, true)
		if p.TriageView == "" || p.TriageView == "open" {
			openOnly := make([]model.Event, 0, len(flagged))
			for _, ev := range flagged {
				if ev.TriageStatus == "" {
					openOnly = append(openOnly, ev)
				}
			}
			flagged = openOnly
		}
		var resolutions []model.TriageResolution
		if h.triage != nil {
			resolutions = h.triage.List()
		}
		reply(true, map[string]any{
			"posture":       h.store.Posture(),
			"flagged":       flagged,
			"open_findings": h.store.OpenFindings(),
			"resolutions":   resolutions,
		}, "")

	case "resolveFinding":
		var p model.TriageResolution
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid resolve payload")
			return
		}
		if h.triage == nil {
			reply(false, nil, "triage manager unavailable")
			return
		}
		if p.ResolvedBy == "" {
			p.ResolvedBy = "user"
		}
		if err := h.triage.Resolve(p); err != nil {
			reply(false, nil, err.Error())
			return
		}
		_ = h.store.SyncOpenFindings()
		if h.adapters != nil {
			h.adapters.Ingest(model.Event{
				AgentType:    "custom",
				SessionID:    "procmon-audit",
				SessionTitle: "NullIris Audit Trail",
				Kind:         model.KindSystem,
				ToolName:     "triage",
				Title:        fmt.Sprintf("Triaged %s → %s", p.FindingID, p.Status),
				Body:         p.Note,
			})
		}
		flagged := h.store.QueryEvents(model.EventFilter{MinRisk: model.RiskWarn, Domain: "security", Limit: 300}, true)
		openOnly := make([]model.Event, 0, len(flagged))
		for _, ev := range flagged {
			if ev.TriageStatus == "" {
				openOnly = append(openOnly, ev)
			}
		}
		reply(true, map[string]any{
			"posture":       h.store.Posture(),
			"flagged":       openOnly,
			"open_findings": h.store.OpenFindings(),
			"resolutions":   h.triage.List(),
		}, "")

	case "reopenFinding":
		var p struct {
			FindingID string `json:"finding_id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid reopen payload")
			return
		}
		if h.triage == nil {
			reply(false, nil, "triage manager unavailable")
			return
		}
		if err := h.triage.Reopen(p.FindingID); err != nil {
			reply(false, nil, err.Error())
			return
		}
		_ = h.store.SyncOpenFindings()
		if h.adapters != nil {
			h.adapters.Ingest(model.Event{
				AgentType:    "custom",
				SessionID:    "procmon-audit",
				SessionTitle: "NullIris Audit Trail",
				Kind:         model.KindSystem,
				ToolName:     "triage",
				Title:        fmt.Sprintf("Reopened finding %s", p.FindingID),
				Body:         "Returned finding to open triage queue.",
			})
		}
		flagged := h.store.QueryEvents(model.EventFilter{MinRisk: model.RiskWarn, Domain: "security", Limit: 300}, true)
		openOnly := make([]model.Event, 0, len(flagged))
		for _, ev := range flagged {
			if ev.TriageStatus == "" {
				openOnly = append(openOnly, ev)
			}
		}
		reply(true, map[string]any{
			"posture":       h.store.Posture(),
			"flagged":       openOnly,
			"open_findings": h.store.OpenFindings(),
			"resolutions":   h.triage.List(),
		}, "")

	case "getSources":
		reply(true, map[string]any{
			"sources": h.store.Sources(),
		}, "")

	case "addCustomSource":
		var p struct {
			Name      string `json:"name"`
			AgentType string `json:"agent_type"`
			Path      string `json:"path"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid source payload")
			return
		}
		if h.adapters == nil {
			reply(false, nil, "adapter manager unavailable")
			return
		}
		src, err := h.adapters.AddCustomSource(p.Name, p.AgentType, p.Path)
		if err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"added": src, "sources": h.store.Sources(), "sessions": h.store.Sessions()}, "")

	case "removeCustomSource":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid source id")
			return
		}
		if err := h.adapters.RemoveCustomSource(p.ID); err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"sources": h.store.Sources(), "sessions": h.store.Sessions()}, "")

	case "addRemoteSource":
		var p struct {
			Name      string `json:"name"`
			AgentType string `json:"agent_type"`
			Host      string `json:"host"`
			Port      int    `json:"port"`
			Mode      string `json:"mode"`
			Target    string `json:"target"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid remote source payload")
			return
		}
		if h.adapters == nil {
			reply(false, nil, "adapter manager unavailable")
			return
		}
		src, err := h.adapters.AddRemoteSource(p.Name, p.AgentType, p.Host, p.Port, p.Mode, p.Target)
		if err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"added": src, "sources": h.store.Sources(), "sessions": h.store.Sessions()}, "")

	case "testRemoteSource":
		var p struct {
			Host   string `json:"host"`
			Port   int    `json:"port"`
			Mode   string `json:"mode"`
			Target string `json:"target"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid remote test payload")
			return
		}
		if h.adapters == nil {
			reply(false, nil, "adapter manager unavailable")
			return
		}
		reqID := req.ID
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			msg, err := h.adapters.TestRemoteSource(ctx, p.Host, p.Port, p.Mode, p.Target)
			if err != nil {
				h.pushEnvelope(ipcEnvelope{
					Type:  "response",
					ID:    reqID,
					OK:    false,
					Error: err.Error(),
				})
				return
			}
			h.pushEnvelope(ipcEnvelope{
				Type:    "response",
				ID:      reqID,
				OK:      true,
				Payload: map[string]any{"message": msg},
			})
		}()

	case "removeRemoteSource":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid remote source id")
			return
		}
		if err := h.adapters.RemoveRemoteSource(p.ID); err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"sources": h.store.Sources(), "sessions": h.store.Sessions()}, "")

	case "getWatchRules":
		reply(true, map[string]any{"rules": h.adapters.WatchRules()}, "")

	case "addWatchRule":
		var p struct {
			Name     string `json:"name"`
			Pattern  string `json:"pattern"`
			Severity string `json:"severity"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid watch rule payload")
			return
		}
		if _, err := h.adapters.AddWatchRule(p.Name, p.Pattern, p.Severity); err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"rules": h.adapters.WatchRules()}, "")

	case "removeWatchRule":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid rule id")
			return
		}
		if err := h.adapters.RemoveWatchRule(p.ID); err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"rules": h.adapters.WatchRules()}, "")

	case "exportReport":
		var p struct {
			Format     string `json:"format"`
			SessionID  string `json:"session_id"`
			AlertsOnly bool   `json:"alerts_only"`
		}
		_ = json.Unmarshal(req.Payload, &p)
		filter := model.EventFilter{SessionID: p.SessionID, Limit: 500}
		if p.AlertsOnly {
			filter.MinRisk = model.RiskWarn
		}
		path, err := export.WriteReport(p.Format, export.ReportPayload{
			GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			Posture:     h.store.Posture(),
			Counts:      h.store.Counts(),
			Sessions:    h.store.Sessions(),
			Events:      h.store.QueryEvents(filter, false),
		})
		if err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"path": path}, "")

	case "copyText":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			reply(false, nil, "invalid clipboard payload")
			return
		}
		if err := copyToClipboard(h.hwnd, p.Text); err != nil {
			reply(false, nil, err.Error())
			return
		}
		reply(true, map[string]any{"copied": true}, "")

	default:
		reply(false, nil, "unknown IPC method")
	}
}

func copyToClipboard(hwnd uintptr, text string) error {
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	byteLen := uintptr(len(utf16) * 2)
	if r, _, _ := procOpenClipboard.Call(hwnd); r == 0 {
		return fmt.Errorf("clipboard busy")
	}
	defer procCloseClipboard.Call()
	_, _, _ = procEmptyClipboard.Call()

	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed")
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&utf16[0])), byteLen)
	_, _, _ = procGlobalUnlock.Call(hMem)

	if r, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed")
	}
	return nil
}
