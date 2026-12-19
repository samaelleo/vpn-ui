package controller

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

type addOutboundSubForm struct {
	Name     string `json:"name" form:"name"`
	Url      string `json:"url" form:"url"`
	RawLinks string `json:"rawLinks" form:"rawLinks"`
}

type startOutboundSubTestForm struct {
	SubId      int    `json:"subId" form:"subId"`
	NodeIds    []int  `json:"nodeIds"`
	NodeIdsCsv string `json:"nodeIdsCsv" form:"nodeIdsCsv"`
	Mode       string `json:"mode" form:"mode"`
	TestUrl    string `json:"testUrl" form:"testUrl"`
	SpeedMb    int    `json:"speedMb" form:"speedMb"`
}

type testSingleOutboundSubNodeForm struct {
	Mode    string `json:"mode" form:"mode"`
	TestUrl string `json:"testUrl" form:"testUrl"`
	SpeedMb int    `json:"speedMb" form:"speedMb"`
}

func (a *XraySettingController) listOutboundSubs(c *gin.Context) {
	subs, err := a.OutboundSubService.ListSubscriptions()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, map[string]any{
		"subscriptions": subs,
		"testStatus":    a.OutboundSubService.GetTestStatus(),
	}, nil)
}

func (a *XraySettingController) addOutboundSub(c *gin.Context) {
	var form addOutboundSubForm
	if err := c.ShouldBind(&form); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	sub, skipped, err := a.OutboundSubService.AddSubscription(form.Name, form.Url, form.RawLinks)
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.xray.outboundSub.added"), map[string]any{
		"subscription": sub,
		"skipped":      skipped,
	}, nil)
}

func (a *XraySettingController) refreshOutboundSub(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		jsonMsg(c, "Invalid subscription ID", err)
		return
	}
	sub, skipped, err := a.OutboundSubService.RefreshSubscription(id)
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.xray.outboundSub.refreshed"), map[string]any{
		"subscription": sub,
		"skipped":      skipped,
	}, nil)
}

func (a *XraySettingController) deleteOutboundSub(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		jsonMsg(c, "Invalid subscription ID", err)
		return
	}
	if err := a.OutboundSubService.DeleteSubscription(id); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.xray.outboundSub.deleted"), nil)
}

func parseNodeIdList(explicit []int, csv string) []int {
	if len(explicit) > 0 {
		return explicit
	}
	var out []int
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if id, err := strconv.Atoi(part); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

func (a *XraySettingController) startOutboundSubTest(c *gin.Context) {
	var form startOutboundSubTestForm
	if err := c.ShouldBind(&form); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	nodeIds := parseNodeIdList(form.NodeIds, form.NodeIdsCsv)
	st, err := a.OutboundSubService.StartTestJob(form.SubId, nodeIds, form.Mode, form.TestUrl, form.SpeedMb)
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonObj(c, st, nil)
}

func (a *XraySettingController) stopOutboundSubTest(c *gin.Context) {
	st := a.OutboundSubService.StopTestJob()
	jsonObj(c, st, nil)
}

func (a *XraySettingController) testSingleOutboundSubNode(c *gin.Context) {
	nodeId, err := strconv.Atoi(c.Param("nodeId"))
	if err != nil || nodeId <= 0 {
		jsonMsg(c, "Invalid node ID", err)
		return
	}
	var form testSingleOutboundSubNodeForm
	_ = c.ShouldBind(&form)
	node, err := a.OutboundSubService.TestSingleNode(nodeId, form.Mode, form.TestUrl, form.SpeedMb)
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, err.Error())
		return
	}
	jsonObj(c, node, nil)
}

func (a *XraySettingController) getOutboundSubTestStatus(c *gin.Context) {
	st := a.OutboundSubService.GetTestStatus()
	subId, _ := strconv.Atoi(c.Query("subId"))
	if subId <= 0 {
		subId = st.SubId
	}
	subs, err := a.OutboundSubService.ListSubscriptions()
	if err != nil {
		jsonObj(c, map[string]any{
			"testStatus": st,
		}, nil)
		return
	}
	var nodes any
	for _, s := range subs {
		if s.Id == subId {
			nodes = s.Nodes
			break
		}
	}
	jsonObj(c, map[string]any{
		"testStatus": st,
		"nodes":      nodes,
	}, nil)
}
