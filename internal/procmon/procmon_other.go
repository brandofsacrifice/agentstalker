//go:build !windows

package procmon

import "github.com/brandofsacrifice/agentstalker/internal/model"

type Monitor struct{}

func New(onUpdate func([]model.ProcessInfo), onSpawn func(model.ProcessInfo, string)) *Monitor {
	return &Monitor{}
}

func (m *Monitor) SetResourceCallback(_ func([]model.AgentResourceSummary)) {}
func (m *Monitor) Start()                                                    {}
func (m *Monitor) RefreshNow()                                               {}
func (m *Monitor) Stop()                                                     {}
func (m *Monitor) AgentResources() []model.AgentResourceSummary              { return nil }

func Snapshot() ([]model.ProcessInfo, error) {
	return nil, nil
}
