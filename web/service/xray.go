package service

import (
	"errors"
	"sync"
	"x-ui/logger"
	"x-ui/singbox"
	"x-ui/xray"

	"go.uber.org/atomic"
)

var p *singbox.Process
var lock sync.Mutex
var isNeedXrayRestart atomic.Bool
var result string

type XrayService struct {
	inboundService InboundService
	settingService SettingService
}

func (s *XrayService) IsXrayRunning() bool {
	return p != nil && p.IsRunning()
}

func (s *XrayService) GetXrayErr() error {
	if p == nil {
		return nil
	}
	return p.GetErr()
}

func (s *XrayService) GetXrayResult() string {
	if result != "" {
		return result
	}
	if s.IsXrayRunning() {
		return ""
	}
	if p == nil {
		return ""
	}
	result = p.GetResult()
	return result
}

func (s *XrayService) GetXrayVersion() string {
	if p == nil {
		return "Unknown"
	}
	return p.GetVersion()
}

// GetXrayConfig renders the sing-box configuration from the stored template
// and the enabled inbounds. The method name is kept for compatibility with the
// rest of the panel.
func (s *XrayService) GetXrayConfig() (*singbox.Config, error) {
	templateConfig, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	if singbox.IsLegacyXrayTemplate(templateConfig) {
		// Upgrade an old Xray template stored by a previous version.
		logger.Info("migrating stored core template from Xray to sing-box")
		templateConfig = singbox.DefaultTemplate
		if err := s.settingService.setString("xrayTemplateConfig", templateConfig); err != nil {
			logger.Warning("save migrated sing-box template failed:", err)
		}
	}

	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	return singbox.Render(templateConfig, inbounds)
}

func (s *XrayService) GetXrayTraffic() ([]*xray.Traffic, error) {
	if !s.IsXrayRunning() {
		return nil, errors.New("sing-box is not running")
	}
	return p.GetTraffic(true)
}

func (s *XrayService) RestartXray(isForce bool) error {
	lock.Lock()
	defer lock.Unlock()
	logger.Debug("restart sing-box, force:", isForce)

	xrayConfig, err := s.GetXrayConfig()
	if err != nil {
		return err
	}

	if p != nil && p.IsRunning() {
		if !isForce && p.GetConfig().Equals(xrayConfig) {
			logger.Debug("not need to restart sing-box")
			return nil
		}
		p.Stop()
	}

	p = singbox.NewProcess(xrayConfig)
	result = ""
	return p.Start()
}

func (s *XrayService) StopXray() error {
	lock.Lock()
	defer lock.Unlock()
	logger.Debug("stop sing-box")
	if s.IsXrayRunning() {
		return p.Stop()
	}
	return errors.New("sing-box is not running")
}

func (s *XrayService) SetToNeedRestart() {
	isNeedXrayRestart.Store(true)
}

func (s *XrayService) IsNeedRestartAndSetFalse() bool {
	return isNeedXrayRestart.CAS(true, false)
}
