package controller

import (
	"net"

	"github.com/gin-gonic/gin"
	"singport-server/database/model"
	"singport-server/logger"
	"singport-server/web/global"
	"singport-server/web/service"
	"singport-server/web/session"
	"strconv"
)

type InboundController struct {
	inboundService service.InboundService
	coreService    service.CoreService
}

func NewInboundController(g *gin.RouterGroup) *InboundController {
	a := &InboundController{}
	a.initRouter(g)
	a.startTask()
	return a
}

func (a *InboundController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/inbound")

	g.POST("/list", a.getInbounds)
	g.POST("/links", a.getLinks)
	g.POST("/link/:id", a.getLink)
	g.POST("/resetTraffic/:id", a.resetTraffic)
	g.POST("/add", a.addInbound)
	g.POST("/del/:id", a.delInbound)
	g.POST("/update/:id", a.updateInbound)
	g.POST("/certs", a.getCerts)
	g.POST("/apply", a.applyConfig)
	g.POST("/singbox/:id", a.singboxConfig)
}

func (a *InboundController) startTask() {
	webServer := global.GetWebServer()
	c := webServer.GetCron()
	c.AddFunc("@every 10s", func() {
		if a.coreService.IsNeedRestartAndSetFalse() {
			err := a.coreService.RestartCore(false)
			if err != nil {
				logger.Error("restart core failed:", err)
			}
		}
	})
}

// requestHost returns the hostname the panel is currently reached at, so that
// generated client links point at a usable address.
func requestHost(c *gin.Context) string {
	host := c.Request.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func (a *InboundController) getLinks(c *gin.Context) {
	links, err := a.inboundService.GetInboundLinks(requestHost(c))
	jsonObj(c, links, err)
}

func (a *InboundController) getLink(c *gin.Context) {
	id := getUriId(c)
	link, err := a.inboundService.GetInboundLink(requestHost(c), int(id))
	jsonObj(c, link, err)
}

func (a *InboundController) resetTraffic(c *gin.Context) {
	id := getUriId(c)
	err := a.inboundService.ResetTraffic(int(id))
	if err == nil {
		a.coreService.SetToNeedRestart()
	}
	jsonMsg(c, "重置流量", err)
}

func (a *InboundController) getInbounds(c *gin.Context) {
	user := session.GetLoginUser(c)
	inbounds, err := a.inboundService.GetInbounds(user.Id)
	if err != nil {
		jsonMsg(c, "获取", err)
		return
	}
	jsonObj(c, inbounds, nil)
}

func (a *InboundController) addInbound(c *gin.Context) {
	inbound := &model.Inbound{}
	err := c.ShouldBind(inbound)
	if err != nil {
		jsonMsg(c, "添加", err)
		return
	}
	user := session.GetLoginUser(c)
	inbound.UserId = user.Id
	inbound.Enable = true
	inbound.Tag = a.inboundService.NextTag(inbound.Port)
	err = a.inboundService.AddInbound(inbound)
	jsonMsg(c, "添加", err)
	if err == nil {
		a.coreService.SetToNeedRestart()
	}
}

func (a *InboundController) delInbound(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "删除", err)
		return
	}
	err = a.inboundService.DelInbound(id)
	jsonMsg(c, "删除", err)
	if err == nil {
		a.coreService.SetToNeedRestart()
	}
}

// getCerts returns the TLS material available to inbound settings so the form
// can offer a picker instead of asking the operator to guess file paths.
func (a *InboundController) getCerts(c *gin.Context) {
	certs, keys := service.ListCertFiles()
	jsonObj(c, gin.H{"certs": certs, "keys": keys}, nil)
}

// singboxConfig renders a ready-to-paste sing-box client config for an inbound.
func (a *InboundController) singboxConfig(c *gin.Context) {
	id := getUriId(c)
	inbound, err := a.inboundService.GetInbound(int(id))
	if err != nil {
		jsonObj(c, nil, err)
		return
	}
	export, err := service.BuildSingBoxExport(inbound, requestHost(c))
	jsonObj(c, export, err)
}

// applyConfig restarts the core right away instead of waiting for the 10 second
// polling job, so saving an inbound gives immediate feedback.
func (a *InboundController) applyConfig(c *gin.Context) {
	_ = a.coreService.IsNeedRestartAndSetFalse()
	err := a.coreService.RestartCore(false)
	jsonObj(c, nil, err)
}

func (a *InboundController) updateInbound(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, "修改", err)
		return
	}
	inbound := &model.Inbound{
		Id: id,
	}
	err = c.ShouldBind(inbound)
	if err != nil {
		jsonMsg(c, "修改", err)
		return
	}
	err = a.inboundService.UpdateInbound(inbound)
	jsonMsg(c, "修改", err)
	if err == nil {
		a.coreService.SetToNeedRestart()
	}
}
