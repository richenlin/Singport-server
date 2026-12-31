package job

import (
	"singport-server/logger"
	"singport-server/web/service"
)

type CheckInboundJob struct {
	coreService    service.CoreService
	inboundService service.InboundService
}

func NewCheckInboundJob() *CheckInboundJob {
	return new(CheckInboundJob)
}

func (j *CheckInboundJob) Run() {
	count, err := j.inboundService.DisableInvalidInbounds()
	if err != nil {
		logger.Warning("disable invalid inbounds err:", err)
	} else if count > 0 {
		logger.Debugf("disabled %v inbounds", count)
		j.coreService.SetToNeedRestart()
	}
}
