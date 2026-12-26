package job

import (
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// OutboundHealthSchedule ticks every minute; the monitor checks the configured
// outboundHealthInterval inside RunOutboundHealthCheck so interval edits apply
// immediately without restarting the panel.
const OutboundHealthSchedule = "@every 1m"

// OutboundHealthJob periodically runs Real Delay health checks across eligible
// outbounds and sends Telegram alerts on failures/recoveries.
type OutboundHealthJob struct {
	outboundService service.OutboundService
}

// NewOutboundHealthJob creates a new outbound health check job instance.
func NewOutboundHealthJob() *OutboundHealthJob {
	return new(OutboundHealthJob)
}

// Run executes one scheduled health check evaluation tick.
func (j *OutboundHealthJob) Run() {
	if _, err := j.outboundService.RunOutboundHealthCheck(false); err != nil {
		logger.Warning("outbound health check failed:", err)
	}
}
