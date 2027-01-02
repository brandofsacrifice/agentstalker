//go:build !windows

package ui

import (
	"fmt"

	"github.com/brandofsacrifice/nulliris/internal/adapters"
	"github.com/brandofsacrifice/nulliris/internal/procmon"
	"github.com/brandofsacrifice/nulliris/internal/store"
	"github.com/brandofsacrifice/nulliris/internal/triage"
)

type HostOptions struct {
	Title           string
	DevToolsEnabled bool
	DemoMode        bool
	Store           *store.Store
	Adapters        *adapters.Manager
	Radar           *procmon.Monitor
	Triage          *triage.Manager
	Alerts          bool
}

func Run(_ HostOptions) error {
	return fmt.Errorf("NullIris native WebView2 host currently supports Windows; run with --self-check on this platform")
}
