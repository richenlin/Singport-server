package job

import (
	"singport-server/logger"
	"singport-server/web/service"
)

type CoreTrafficJob struct {
	coreService    service.CoreService
	inboundService service.InboundService
}

func NewCoreTrafficJob() *CoreTrafficJob {
	return new(CoreTrafficJob)
}

func (j *CoreTrafficJob) Run() {
	if !j.coreService.IsCoreRunning() {
		return
	}
	traffics, err := j.coreService.GetCoreTraffic()
	if err != nil {
		logger.Warning("get xray traffic failed:", err)
		return
	}
	err = j.inboundService.AddTraffic(traffics)
	if err != nil {
		logger.Warning("add traffic failed:", err)
	}
}
