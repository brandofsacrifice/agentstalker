//go:build windows

package procmon

import (
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"golang.org/x/sys/windows"
)

var (
	modPsapi               = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemInfo  = modPsapi.NewProc("GetProcessMemoryInfo")
	agentRuntimeNames      = []string{"antigravity", "language_server", "codex", "claude", "cursor", "grok", "ollama", "lmstudio", "hermes", "openclaw", "windsurf"}
	shellNames             = map[string]bool{"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "bash.exe": true, "sh.exe": true, "zsh.exe": true, "wsl.exe": true}
	interpreterNames       = map[string]bool{"python.exe": true, "python3.exe": true, "pythonw.exe": true, "python3.12.exe": true, "node.exe": true, "bun.exe": true, "deno.exe": true, "ruby.exe": true, "uv.exe": true, "go.exe": true}
	networkToolNames       = map[string]bool{"ssh.exe": true, "scp.exe": true, "curl.exe": true, "wget.exe": true, "nc.exe": true, "ncat.exe": true}
	devToolNames           = map[string]bool{"git.exe": true, "rg.exe": true, "fd.exe": true, "jq.exe": true, "ffmpeg.exe": true, "godot.exe": true}
)

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// Monitor enumerates live agent runtimes and child executables strictly via native Win32 APIs.
// Zero shells, zero PowerShell, zero WMI.
type Monitor struct {
	mu       sync.Mutex
	seen     map[uint32]string
	onUpdate func([]model.ProcessInfo)
	onSpawn  func(model.ProcessInfo, string)
	stopCh   chan struct{}
}

// New creates a native Win32 process radar.
func New(onUpdate func([]model.ProcessInfo), onSpawn func(model.ProcessInfo, string)) *Monitor {
	return &Monitor{
		seen:     make(map[uint32]string),
		onUpdate: onUpdate,
		onSpawn:  onSpawn,
		stopCh:   make(chan struct{}),
	}
}

// Start begins periodic snapshot polling (first snapshot runs synchronously).
func (m *Monitor) Start() {
	m.poll(true)
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				m.poll(false)
			}
		}
	}()
}

// Stop halts polling.
func (m *Monitor) Stop() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
}

func (m *Monitor) poll(initial bool) {
	procs, err := Snapshot()
	if err != nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)

	m.mu.Lock()
	activePIDs := make(map[uint32]bool, len(procs))
	namesByPID := make(map[uint32]string, len(procs))
	for i := range procs {
		p := &procs[i]
		activePIDs[p.PID] = true
		namesByPID[p.PID] = p.Name
		if first, ok := m.seen[p.PID]; ok {
			p.FirstSeen = first
			p.IsNew = false
		} else {
			p.FirstSeen = now
			m.seen[p.PID] = now
			p.IsNew = !initial
		}
	}
	for pid := range m.seen {
		if !activePIDs[pid] {
			delete(m.seen, pid)
		}
	}
	m.mu.Unlock()

	if m.onUpdate != nil {
		m.onUpdate(procs)
	}
	if !initial && m.onSpawn != nil {
		for _, p := range procs {
			if p.IsNew && !p.IsAgent {
				parentName := namesByPID[p.PPID]
				m.onSpawn(p, parentName)
			}
		}
	}
}

// Snapshot enumerates agent runtimes and all descendant processes via CreateToolhelp32Snapshot.
func Snapshot() ([]model.ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	type rawProc struct {
		pid  uint32
		ppid uint32
		name string
	}
	var all []rawProc
	childrenMap := make(map[uint32][]uint32)
	byPID := make(map[uint32]rawProc)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		rp := rawProc{pid: entry.ProcessID, ppid: entry.ParentProcessID, name: name}
		all = append(all, rp)
		byPID[rp.pid] = rp
		childrenMap[rp.ppid] = append(childrenMap[rp.ppid], rp.pid)
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	included := make(map[uint32]bool)
	isAgentMap := make(map[uint32]bool)

	// Mark all known agent runtimes and recursively include their descendants.
	var markDescendants func(pid uint32, depth int)
	markDescendants = func(pid uint32, depth int) {
		if depth > 6 {
			return
		}
		for _, child := range childrenMap[pid] {
			if !included[child] {
				included[child] = true
				markDescendants(child, depth+1)
			}
		}
	}

	for _, rp := range all {
		lower := strings.ToLower(rp.name)
		if isAgentRuntimeName(lower) {
			included[rp.pid] = true
			isAgentMap[rp.pid] = true
			markDescendants(rp.pid, 0)
		}
	}

	// Also surface standalone AI-adjacent interpreters/network tools? Keep focused on
	// agent runtimes + descendants + notable python/node/ssh processes only if spawned.
	out := make([]model.ProcessInfo, 0, len(included))
	for pid := range included {
		rp := byPID[pid]
		lower := strings.ToLower(rp.name)
		out = append(out, model.ProcessInfo{
			PID:      rp.pid,
			PPID:     rp.ppid,
			Name:     rp.name,
			Category: categorize(lower, isAgentMap[pid]),
			MemoryMB: queryMemoryMB(rp.pid),
			IsAgent:  isAgentMap[pid],
		})
	}
	return out, nil
}

func isAgentRuntimeName(lower string) bool {
	for _, needle := range agentRuntimeNames {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func categorize(lower string, isAgent bool) string {
	if isAgent {
		return "agent_runtime"
	}
	if shellNames[lower] {
		return "shell"
	}
	if networkToolNames[lower] {
		return "network"
	}
	if interpreterNames[lower] {
		return "interpreter"
	}
	if devToolNames[lower] {
		return "tool"
	}
	return "tool"
}

func queryMemoryMB(pid uint32) float64 {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var mc processMemoryCounters
	mc.CB = uint32(unsafe.Sizeof(mc))
	r, _, _ := procGetProcessMemInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&mc)), uintptr(mc.CB))
	if r == 0 {
		return 0
	}
	mb := float64(mc.WorkingSetSize) / (1024 * 1024)
	// Round to 1 decimal place cleanly.
	return float64(int(mb*10+0.5)) / 10
}
