package service

import (
	"errors"
	"singport-server/logger"
	"singport-server/singbox"
	"sync"

	"go.uber.org/atomic"
)

var p *singbox.Process
var lock sync.Mutex
var isNeedCoreRestart atomic.Bool
var result string

type CoreService struct {
	inboundService InboundService
	settingService SettingService
}

func (s *CoreService) IsCoreRunning() bool {
	return p != nil && p.IsRunning()
}

func (s *CoreService) GetCoreErr() error {
	if p == nil {
		return nil
	}
	return p.GetErr()
}

func (s *CoreService) GetCoreResult() string {
	if result != "" {
		return result
	}
	if s.IsCoreRunning() {
		return ""
	}
	if p == nil {
		return ""
	}
	result = p.GetResult()
	return result
}

func (s *CoreService) GetCoreVersion() string {
	if p == nil {
		return "Unknown"
	}
	return p.GetVersion()
}

// GetCoreConfig renders the sing-box configuration from the stored template
// and the enabled inbounds. The method name is kept for compatibility with the
// rest of the panel.
func (s *CoreService) GetCoreConfig() (*singbox.Config, error) {
	templateConfig, err := s.settingService.GetCoreTemplateConfig()
	if err != nil {
		return nil, err
	}
	if singbox.IsLegacyTemplate(templateConfig) {
		// Upgrade a legacy template stored by a previous version.
		logger.Info("migrating stored core template to the sing-box format")
		templateConfig = singbox.DefaultTemplate
		if err := s.settingService.setString("coreTemplateConfig", templateConfig); err != nil {
			logger.Warning("save migrated sing-box template failed:", err)
		}
	}

	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	return singbox.Render(templateConfig, inbounds)
}

func (s *CoreService) GetCoreTraffic() ([]*singbox.Traffic, error) {
	if !s.IsCoreRunning() {
		return nil, errors.New("sing-box is not running")
	}
	return p.GetTraffic(true)
}

func (s *CoreService) RestartCore(isForce bool) error {
	lock.Lock()
	defer lock.Unlock()
	logger.Debug("restart sing-box, force:", isForce)

	coreConfig, err := s.GetCoreConfig()
	if err != nil {
		return err
	}

	if p != nil && p.IsRunning() {
		if !isForce && p.GetConfig().Equals(coreConfig) {
			logger.Debug("not need to restart sing-box")
			return nil
		}
		p.Stop()
	}

	p = singbox.NewProcess(coreConfig)
	result = ""
	return p.Start()
}

func (s *CoreService) StopCore() error {
	lock.Lock()
	defer lock.Unlock()
	logger.Debug("stop sing-box")
	if s.IsCoreRunning() {
		return p.Stop()
	}
	return errors.New("sing-box is not running")
}

func (s *CoreService) SetToNeedRestart() {
	isNeedCoreRestart.Store(true)
}

func (s *CoreService) IsNeedRestartAndSetFalse() bool {
	return isNeedCoreRestart.CAS(true, false)
}
