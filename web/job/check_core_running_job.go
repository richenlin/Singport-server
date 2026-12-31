package job

import "singport-server/web/service"

type CheckCoreRunningJob struct {
	coreService service.CoreService

	checkTime int
}

func NewCheckCoreRunningJob() *CheckCoreRunningJob {
	return new(CheckCoreRunningJob)
}

func (j *CheckCoreRunningJob) Run() {
	if j.coreService.IsCoreRunning() {
		j.checkTime = 0
		return
	}
	j.checkTime++
	if j.checkTime < 2 {
		return
	}
	j.coreService.SetToNeedRestart()
}
