package controller

import (
	"github.com/gin-gonic/gin"
)

type ConsoleController struct {
	BaseController

	inboundController *InboundController
	settingController *SettingController
}

func NewConsoleController(g *gin.RouterGroup) *ConsoleController {
	a := &ConsoleController{}
	a.initRouter(g)
	return a
}

func (a *ConsoleController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/singport")
	g.Use(a.checkLogin)

	g.GET("/", a.index)
	g.GET("/inbounds", a.inbounds)
	g.GET("/setting", a.setting)

	a.inboundController = NewInboundController(g)
	a.settingController = NewSettingController(g)
}

func (a *ConsoleController) index(c *gin.Context) {
	html(c, "index.html", "系统状态", nil)
}

func (a *ConsoleController) inbounds(c *gin.Context) {
	html(c, "inbounds.html", "入站列表", nil)
}

func (a *ConsoleController) setting(c *gin.Context) {
	html(c, "setting.html", "设置", nil)
}
