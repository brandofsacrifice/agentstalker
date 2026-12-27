//go:build !windows

package ui

import (
	"fmt"

	"github.com/brandofsacrifice/agentstalker/internal/adapters"
	"github.com/brandofsacrifice/agentstalker/internal/procmon"
	"github.com/brandofsacrifice/agentstalker/internal/store"
	"github.com/brandofsacrifice/agentstalker/internal/triage"
)

type HostOptions struct {
	Title           string
	DevToolsEnabled bool
	DemoMode        bool
	Store           *store.Store
	Adapters        *adapters.Manager
	Radar           *procmon.Monitor
	Triage          *triage.Manager
}

func Run(_ HostOptions) error {
	return fmt.Errorf("AgentStalker native WebView2 host currently supports Windows; run with --self-check on this platform")
}
