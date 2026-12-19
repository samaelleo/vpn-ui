package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// SUBController handles HTTP requests for subscription links and JSON configurations.
type SUBController struct {
	subTitle         string
	subSupportUrl    string
	subProfileUrl    string
	subAnnounce      string
	subEnableRouting bool
	subRoutingRules  string
	subPath          string
	subJsonPath      string
	subClashPath     string
	jsonEnabled      bool
	clashEnabled     bool
	subEncrypt       bool
	updateInterval   string

	subService      *SubService
	subJsonService  *SubJsonService
	subClashService *SubClashService
	smartDnsService service.SmartDnsService
	settingService  service.SettingService
}

// NewSUBController creates a new subscription controller with the given configuration.
func NewSUBController(
	g *gin.RouterGroup,
	subPath string,
	jsonPath string,
	clashPath string,
	jsonEnabled bool,
	clashEnabled bool,
	encrypt bool,
	showInfo bool,
	rModel string,
	update string,
	jsonFragment string,
	jsonNoise string,
	jsonMux string,
	jsonRules string,
	subTitle string,
	subSupportUrl string,
	subProfileUrl string,
	subAnnounce string,
	subEnableRouting bool,
	subRoutingRules string,
) *SUBController {
	sub := NewSubService(showInfo, rModel)
	a := &SUBController{
		subTitle:         subTitle,
		subSupportUrl:    subSupportUrl,
		subProfileUrl:    subProfileUrl,
		subAnnounce:      subAnnounce,
		subEnableRouting: subEnableRouting,
		subRoutingRules:  subRoutingRules,
		subPath:          subPath,
		subJsonPath:      jsonPath,
		subClashPath:     clashPath,
		jsonEnabled:      jsonEnabled,
		clashEnabled:     clashEnabled,
		subEncrypt:       encrypt,
		updateInterval:   update,

		subService:      sub,
		subJsonService:  NewSubJsonService(jsonFragment, jsonNoise, jsonMux, jsonRules, sub),
		subClashService: NewSubClashService(sub),
	}
	a.initRouter(g)
	return a
}

// initRouter registers HTTP routes for subscription links and JSON endpoints
// on the provided router group.
func (a *SUBController) initRouter(g *gin.RouterGroup) {
	gLink := g.Group(a.subPath)
	gLink.GET(":subid", a.subs)
	// Client config downloads offered by the subscriber page (OpenVPN .ovpn, wg-c/awg
	// .conf). Under the raw sub path so it inherits the same host, port and base path,
	// and so the subId stays the only credential involved.
	gLink.GET(":subid/configs/:key", a.subConfig)
	gLink.GET(":subid/dns/status", a.subDnsStatus)
	gLink.POST(":subid/dns/register", a.subDnsRegister)
	gLink.POST(":subid/dns/remove", a.subDnsRemove)
	gLink.GET(":subid/dns/update", a.subDnsUpdate)
	gLink.POST(":subid/dns/update", a.subDnsUpdate)
	if a.jsonEnabled {
		gJson := g.Group(a.subJsonPath)
		gJson.GET(":subid", a.subJsons)
	}
	if a.clashEnabled {
		gClash := g.Group(a.subClashPath)
		gClash.GET(":subid", a.subClashs)
	}
}

// subs handles HTTP requests for subscription links, returning either HTML page or base64-encoded subscription data.
func (a *SUBController) subs(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, hostHeader := a.subService.ResolveRequest(c)
	subs, lastOnline, traffic, err := a.subService.GetSubs(subId, host)
	// An empty link list is NOT an error: an account whose only inbounds are wg-c/awg
	// has real usage and a real expiry to report, but no single-line raw form (its
	// config comes from the Clash sub). Erroring here would hide the traffic/days page
	// from exactly those accounts. GetSubs already errors when the subId matches nothing.
	if err != nil {
		c.String(400, "Error!")
	} else {
		result := ""
		for _, sub := range subs {
			result += sub + "\n"
		}

		// If the request expects HTML (e.g., browser) or explicitly asked (?html=1 or ?view=html), render the info page here
		accept := c.GetHeader("Accept")
		if strings.Contains(strings.ToLower(accept), "text/html") || c.Query("html") == "1" || strings.EqualFold(c.Query("view"), "html") {
			// Build page data in service
			subURL, subJsonURL, subClashURL := a.subService.BuildURLs(scheme, hostWithPort, a.subPath, a.subJsonPath, a.subClashPath, subId)
			if !a.jsonEnabled {
				subJsonURL = ""
			}
			if !a.clashEnabled {
				subClashURL = ""
			}
			// Get base_path from context (set by middleware)
			basePath, exists := c.Get("base_path")
			if !exists {
				basePath = "/"
			}
			// Add subId to base_path for asset URLs
			basePathStr := basePath.(string)
			if basePathStr == "/" {
				basePathStr = "/" + subId + "/"
			} else {
				// Remove trailing slash if exists, add subId, then add trailing slash
				basePathStr = strings.TrimRight(basePathStr, "/") + "/" + subId + "/"
			}
			webLinks, vpnCards := a.subService.GetWebViewLinksAndCards(subId, host)
			page := a.subService.BuildPageData(subId, hostHeader, traffic, lastOnline, webLinks, subURL, subJsonURL, subClashURL, basePathStr)
			// OpenVPN and WireGuard cannot be set up from a link: the page offers their
			// config files as downloads. Rendered only for the browser view, since a
			// subscription client has no use for them.
			page.Configs = a.subService.ConfigLinks(subId, host, scheme, hostWithPort, a.subPath)
			vpnCardsJSON := "[]"
			if len(vpnCards) > 0 {
				if raw, err := json.Marshal(vpnCards); err == nil {
					vpnCardsJSON = string(raw)
				}
			}
			smartDnsJSON := ""
			if sd, _ := a.smartDnsService.GetSubDnsStatus(subId, service.ExtractTrustedClientIP(c.Request), host, scheme, hostWithPort, a.subPath); sd != nil {
				if raw, err := json.Marshal(sd); err == nil {
					smartDnsJSON = string(raw)
				}
			}
			dnsBaseUrl := strings.TrimRight(subURL, "/")
			theme, err := a.settingService.GetSubPageTheme()
			if err != nil {
				theme = "classic"
			}
			subTitle := a.subTitle
			if v, err := a.settingService.GetSubTitle(); err == nil {
				subTitle = v
			}
			subSupportUrl := a.subSupportUrl
			if v, err := a.settingService.GetSubSupportUrl(); err == nil {
				subSupportUrl = v
			}
			subAnnounce := a.subAnnounce
			if v, err := a.settingService.GetSubAnnounce(); err == nil {
				subAnnounce = v
			}
			switch strings.ToLower(strings.TrimSpace(c.Query("theme"))) {
			case "classic", "modern", "aurora", "liquid-glass":
				theme = strings.ToLower(strings.TrimSpace(c.Query("theme")))
			}
			templateName := "subpage.html"
			switch theme {
			case "modern":
				templateName = "subpage_modern.html"
			case "aurora":
				templateName = "subpage_aurora.html"
			case "liquid-glass":
				templateName = "subpage_liquid_glass.html"
			}
			c.HTML(200, templateName, gin.H{
				"title":         "subscription.title",
				"cur_ver":       config.GetVersion(),
				"asset_ver":     config.GetAssetVersion(),
				"host":          page.Host,
				"base_path":     page.BasePath,
				"sId":           page.SId,
				"download":      page.Download,
				"upload":        page.Upload,
				"total":         page.Total,
				"used":          page.Used,
				"remained":      page.Remained,
				"expire":        page.Expire,
				"lastOnline":    page.LastOnline,
				"datepicker":    page.Datepicker,
				"downloadByte":  page.DownloadByte,
				"uploadByte":    page.UploadByte,
				"totalByte":     page.TotalByte,
				"subUrl":        page.SubUrl,
				"subJsonUrl":    page.SubJsonUrl,
				"subClashUrl":   page.SubClashUrl,
				"result":        page.Result,
				"configs":       page.Configs,
				"vpnCardsJson":  vpnCardsJSON,
				"smartDnsJson":  smartDnsJSON,
				"dnsBaseUrl":    dnsBaseUrl,
				"subTitle":      subTitle,
				"subSupportUrl": subSupportUrl,
				"subAnnounce":   subAnnounce,
				"subPageTheme":  theme,
			})
			return
		}

		// Add headers
		header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)

		if a.subEncrypt {
			c.String(200, base64.StdEncoding.EncodeToString([]byte(result)))
		} else {
			c.String(200, result)
		}
	}
}

// subConfig serves one client config file (an OpenVPN .ovpn or a WireGuard/AmneziaWG
// .conf) for the account behind the subId. The key names an inbound and variant; anything
// that does not resolve to a config this subscription owns is a flat 404, so the route
// says nothing about inbounds the caller has no subId for.
func (a *SUBController) subConfig(c *gin.Context) {
	subId := c.Param("subid")
	_, host, _, _ := a.subService.ResolveRequest(c)
	cfg, ok := a.subService.ConfigFile(subId, host, c.Param("key"))
	if !ok {
		c.String(404, "Not found")
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", cfg.Filename))
	c.Data(200, cfg.ContentType+"; charset=utf-8", []byte(cfg.Content))
}

// subJsons handles HTTP requests for JSON subscription configurations.
func (a *SUBController) subJsons(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	jsonSub, header, err := a.subJsonService.GetJson(subId, host)
	if err != nil || len(jsonSub) == 0 {
		c.String(400, "Error!")
	} else {
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)

		c.String(200, jsonSub)
	}
}

func (a *SUBController) subClashs(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	clashSub, header, err := a.subClashService.GetClash(subId, host)
	if err != nil || len(clashSub) == 0 {
		c.String(400, "Error!")
	} else {
		profileUrl := a.subProfileUrl
		if profileUrl == "" {
			profileUrl = fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
		}
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)
		c.Data(200, "application/yaml; charset=utf-8", []byte(clashSub))
	}
}

// ApplyCommonHeaders sets common HTTP headers for subscription responses including user info, update interval, and profile title.
func (a *SUBController) ApplyCommonHeaders(
	c *gin.Context,
	header,
	updateInterval,
	profileTitle string,
	profileSupportUrl string,
	profileUrl string,
	profileAnnounce string,
	profileEnableRouting bool,
	profileRoutingRules string,
) {
	c.Writer.Header().Set("Subscription-Userinfo", header)
	c.Writer.Header().Set("Profile-Update-Interval", updateInterval)

	//Basics
	if profileTitle != "" {
		c.Writer.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileTitle)))
	}
	if profileSupportUrl != "" {
		c.Writer.Header().Set("Support-Url", profileSupportUrl)
	}
	if profileUrl != "" {
		c.Writer.Header().Set("Profile-Web-Page-Url", profileUrl)
	}
	if profileAnnounce != "" {
		c.Writer.Header().Set("Announce", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileAnnounce)))
	}

	//Advanced (Happ)
	c.Writer.Header().Set("Routing-Enable", strconv.FormatBool(profileEnableRouting))
	if profileRoutingRules != "" {
		c.Writer.Header().Set("Routing", profileRoutingRules)
	}
}

func (a *SUBController) subDnsStatus(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	sd, err := a.smartDnsService.GetSubDnsStatus(subId, service.ExtractTrustedClientIP(c.Request), host, scheme, hostWithPort, a.subPath)
	if err != nil || sd == nil {
		c.JSON(404, gin.H{"success": false, "msg": "SmartDNS not available for this subscription"})
		return
	}
	c.JSON(200, gin.H{"success": true, "obj": sd})
}

func (a *SUBController) subDnsRegister(c *gin.Context) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	clientIP := service.ExtractTrustedClientIP(c.Request)
	_, err := a.smartDnsService.RegisterClientIPBySubId(subId, 0, clientIP, "sub", c.Request.UserAgent())
	if err != nil {
		code := "error"
		if errors.Is(err, service.ErrSmartDnsIpLimitReached) {
			code = "ip_limit_reached"
		}
		c.JSON(400, gin.H{"success": false, "code": code, "msg": err.Error()})
		return
	}
	sd, _ := a.smartDnsService.GetSubDnsStatus(subId, clientIP, host, scheme, hostWithPort, a.subPath)
	c.JSON(200, gin.H{"success": true, "obj": sd})
}

func (a *SUBController) subDnsRemove(c *gin.Context) {
	subId := c.Param("subid")
	var req struct {
		IP string `json:"ip" form:"ip"`
	}
	if err := c.ShouldBind(&req); err != nil || strings.TrimSpace(req.IP) == "" {
		c.JSON(400, gin.H{"success": false, "msg": "ip is required"})
		return
	}
	if err := a.smartDnsService.RemoveClientIPBySubId(subId, req.IP); err != nil {
		c.JSON(400, gin.H{"success": false, "msg": err.Error()})
		return
	}
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	sd, _ := a.smartDnsService.GetSubDnsStatus(subId, service.ExtractTrustedClientIP(c.Request), host, scheme, hostWithPort, a.subPath)
	c.JSON(200, gin.H{"success": true, "obj": sd})
}

func (a *SUBController) subDnsUpdate(c *gin.Context) {
	subId := c.Param("subid")
	clientIP := service.ExtractTrustedClientIP(c.Request)
	recs, err := a.smartDnsService.RegisterClientIPBySubId(subId, 0, clientIP, "ddns", c.Request.UserAgent())
	if err != nil {
		code := "error"
		if errors.Is(err, service.ErrSmartDnsIpLimitReached) {
			code = "ip_limit_reached"
		}
		c.JSON(400, gin.H{"success": false, "code": code, "ip": clientIP, "msg": err.Error()})
		return
	}
	c.JSON(200, gin.H{"success": true, "ip": clientIP, "obj": recs})
}
