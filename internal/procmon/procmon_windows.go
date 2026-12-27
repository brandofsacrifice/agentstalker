//go:build windows

package procmon

import (
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/brandofsacrifice/agentstalker/internal/model"
	"golang.org/x/sys/windows"
)

const maxResourceHistory = 30 // 30 samples * 2s = 60s rolling history

var (
	modPsapi              = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemInfo = modPsapi.NewProc("GetProcessMemoryInfo")
	agentRuntimeNames     = []string{"antigravity", "language_server", "codex", "claude", "cursor", "grok", "ollama", "lmstudio", "hermes", "openclaw", "windsurf"}
	shellNames            = map[string]bool{"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "bash.exe": true, "sh.exe": true, "zsh.exe": true, "wsl.exe": true}
	interpreterNames      = map[string]bool{"python.exe": true, "python3.exe": true, "pythonw.exe": true, "python3.12.exe": true, "node.exe": true, "bun.exe": true, "deno.exe": true, "ruby.exe": true, "uv.exe": true, "go.exe": true}
	networkToolNames      = map[string]bool{"ssh.exe": true, "scp.exe": true, "curl.exe": true, "wget.exe": true, "nc.exe": true, "ncat.exe": true}
	devToolNames          = map[string]bool{"git.exe": true, "rg.exe": true, "fd.exe": true, "jq.exe": true, "ffmpeg.exe": true, "godot.exe": true}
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

type cpuSample struct {
	total100ns uint64
	wallTime   time.Time
}

// Monitor enumerates live agent runtimes, per-agent CPU/RAM telemetry, and child executables
// strictly via native Win32 APIs. Zero shells, zero PowerShell, zero WMI.
type Monitor struct {
	mu              sync.Mutex
	seen            map[uint32]string
	prevCPU         map[uint32]cpuSample
	historyByFamily map[string][]model.ResourceSample
	peakByFamily    map[string]float64
	latestProcs     map[uint32]model.ProcessInfo
	latestResources []model.AgentResourceSummary
	armed           bool

	onUpdate    func([]model.ProcessInfo)
	onResources func([]model.AgentResourceSummary)
	onSpawn     func(model.ProcessInfo, string)
	stopCh      chan struct{}
}

// New creates a native Win32 process radar.
func New(onUpdate func([]model.ProcessInfo), onSpawn func(model.ProcessInfo, string)) *Monitor {
	return &Monitor{
		seen:            make(map[uint32]string),
		prevCPU:         make(map[uint32]cpuSample),
		historyByFamily: make(map[string][]model.ResourceSample),
		peakByFamily:    make(map[string]float64),
		latestProcs:     make(map[uint32]model.ProcessInfo),
		onUpdate:        onUpdate,
		onSpawn:         onSpawn,
		stopCh:          make(chan struct{}),
	}
}

// SetResourceCallback registers a callback receiving per-agent CPU/RAM summaries on every poll.
func (m *Monitor) SetResourceCallback(fn func([]model.AgentResourceSummary)) {
	m.mu.Lock()
	m.onResources = fn
	m.mu.Unlock()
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

// RefreshNow runs an immediate synchronous snapshot update.
func (m *Monitor) RefreshNow() {
	m.poll(false)
}

// Stop halts polling.
func (m *Monitor) Stop() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
}

// AgentResources returns the latest per-agent resource summary slice.
func (m *Monitor) AgentResources() []model.AgentResourceSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.AgentResourceSummary, len(m.latestResources))
	copy(out, m.latestResources)
	return out
}

func (m *Monitor) poll(initial bool) {
	procs, err := Snapshot()
	if err != nil {
		return
	}
	nowTime := time.Now()
	nowISO := nowTime.UTC().Format(time.RFC3339)
	nowUnix := nowTime.Unix()
	numCPU := runtime.NumCPU()

	m.mu.Lock()
	activePIDs := make(map[uint32]bool, len(procs))
	namesByPID := make(map[uint32]string, len(procs))
	newLatest := make(map[uint32]model.ProcessInfo, len(procs))

	type famAgg struct {
		count   int
		threads int
		cpu     float64
		ram     float64
	}
	aggs := make(map[string]*famAgg)

	for i := range procs {
		p := &procs[i]
		activePIDs[p.PID] = true
		namesByPID[p.PID] = p.Name
		if first, ok := m.seen[p.PID]; ok {
			p.FirstSeen = first
			p.IsNew = false
		} else {
			p.FirstSeen = nowISO
			m.seen[p.PID] = nowISO
			p.IsNew = !initial
		}

		// Compute per-process CPU% via GetProcessTimes delta.
		if curCPU, ok := queryProcessCPUTicks(p.PID); ok {
			if prev, had := m.prevCPU[p.PID]; had {
				elapsed := nowTime.Sub(prev.wallTime).Nanoseconds()
				if curCPU >= prev.total100ns && elapsed > 0 {
					p.CPUPercent = ComputeCPUPercent(curCPU-prev.total100ns, elapsed, numCPU)
				}
			}
			m.prevCPU[p.PID] = cpuSample{total100ns: curCPU, wallTime: nowTime}
		}

		fam := p.AgentFamily
		if fam == "" {
			fam = "Other"
			p.AgentFamily = fam
		}
		agg, ok := aggs[fam]
		if !ok {
			agg = &famAgg{}
			aggs[fam] = agg
		}
		agg.count++
		agg.threads += int(p.Threads)
		agg.cpu += p.CPUPercent
		agg.ram += p.MemoryMB

		newLatest[p.PID] = *p
	}

	for pid := range m.seen {
		if !activePIDs[pid] {
			delete(m.seen, pid)
			delete(m.prevCPU, pid)
		}
	}
	m.latestProcs = newLatest

	// Build rolling per-agent resource summaries.
	summaries := make([]model.AgentResourceSummary, 0, len(aggs))
	for fam, agg := range aggs {
		ram := math.Round(agg.ram*10) / 10
		cpu := math.Round(math.Min(100, agg.cpu)*10) / 10
		if ram > m.peakByFamily[fam] {
			m.peakByFamily[fam] = ram
		}
		hist := append(m.historyByFamily[fam], model.ResourceSample{
			TS:    nowUnix,
			CPU:   cpu,
			RAMMB: ram,
		})
		if len(hist) > maxResourceHistory {
			hist = hist[len(hist)-maxResourceHistory:]
		}
		m.historyByFamily[fam] = hist

		histCopy := make([]model.ResourceSample, len(hist))
		copy(histCopy, hist)
		summaries = append(summaries, model.AgentResourceSummary{
			Family:       fam,
			ProcessCount: agg.count,
			Threads:      agg.threads,
			CPUPercent:   cpu,
			MemoryMB:     ram,
			PeakMemoryMB: m.peakByFamily[fam],
			History:      histCopy,
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].MemoryMB > summaries[j].MemoryMB
	})
	m.latestResources = summaries

	onUpd := m.onUpdate
	onRes := m.onResources
	onSp := m.onSpawn
	m.mu.Unlock()

	if onUpd != nil {
		onUpd(procs)
	}
	if onRes != nil {
		onRes(summaries)
	}
	if !initial && onSp != nil {
		for _, p := range procs {
			if p.IsNew && !p.IsAgent {
				parentName := namesByPID[p.PPID]
				onSp(p, parentName)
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
		pid     uint32
		ppid    uint32
		threads uint32
		name    string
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
		rp := rawProc{
			pid:     entry.ProcessID,
			ppid:    entry.ParentProcessID,
			threads: entry.Threads,
			name:    name,
		}
		all = append(all, rp)
		byPID[rp.pid] = rp
		childrenMap[rp.ppid] = append(childrenMap[rp.ppid], rp.pid)
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	selfPID := uint32(os.Getpid())
	protectedPIDs := make(map[uint32]bool)
	protectedPIDs[0] = true
	protectedPIDs[selfPID] = true
	var protectChildren func(pid uint32, depth int)
	protectChildren = func(pid uint32, depth int) {
		if depth > 4 {
			return
		}
		for _, ch := range childrenMap[pid] {
			protectedPIDs[ch] = true
			protectChildren(ch, depth+1)
		}
	}
	protectChildren(selfPID, 0)

	included := make(map[uint32]bool)
	isAgentMap := make(map[uint32]bool)
	familyMap := make(map[uint32]string)

	var markDescendants func(pid uint32, fam string, depth int)
	markDescendants = func(pid uint32, fam string, depth int) {
		if depth > 6 {
			return
		}
		for _, child := range childrenMap[pid] {
			if !included[child] {
				included[child] = true
				familyMap[child] = fam
				markDescendants(child, fam, depth+1)
			}
		}
	}

	for _, rp := range all {
		lower := strings.ToLower(rp.name)
		if isAgentRuntimeName(lower) && !protectedPIDs[rp.pid] {
			fam := ClassifyAgentFamily(lower)
			included[rp.pid] = true
			isAgentMap[rp.pid] = true
			familyMap[rp.pid] = fam
			markDescendants(rp.pid, fam, 0)
		}
	}

	out := make([]model.ProcessInfo, 0, len(included))
	for pid := range included {
		rp := byPID[pid]
		lower := strings.ToLower(rp.name)
		fam := familyMap[pid]
		if fam == "" {
			fam = ClassifyAgentFamily(lower)
		}
		out = append(out, model.ProcessInfo{
			PID:          rp.pid,
			PPID:         rp.ppid,
			Name:         rp.name,
			AgentFamily:  fam,
			Category:     categorize(lower, isAgentMap[pid]),
			MemoryMB:     queryMemoryMB(rp.pid),
			Threads:      rp.threads,
			ExePath:      queryExePath(rp.pid),
			IsAgent:      isAgentMap[pid],
			CanTerminate: !protectedPIDs[rp.pid],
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
	return float64(int(mb*10+0.5)) / 10
}

func queryProcessCPUTicks(pid uint32) (uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	k := (uint64(kernel.HighDateTime) << 32) | uint64(kernel.LowDateTime)
	u := (uint64(user.HighDateTime) << 32) | uint64(user.LowDateTime)
	return k + u, true
}

func queryExePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
