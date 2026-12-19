package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
	"github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"
)

func seedGeoInspectBinForControllerTest(t *testing.T) {
	t.Helper()
	logger.InitLogger(logging.CRITICAL)
	dir := t.TempDir()
	t.Setenv("VPNUI_BIN_FOLDER", dir)
	t.Cleanup(func() {
		service.ClearGeoInspectCache()
	})
	_ = config.GetBinFolderPath()

	raw, err := proto.Marshal(&router.GeoSiteList{
		Entry: []*router.GeoSite{
			{
				CountryCode: "OPENAI",
				Domain: []*router.Domain{
					{Type: router.Domain_Full, Value: "chatgpt.com"},
					{Type: router.Domain_Domain, Value: "openai-padding-for-size-floor.example.com"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal GeoSiteList: %v", err)
	}
	if len(raw) < 64 {
		t.Fatalf("expected >= 64 bytes for fixture, got %d", len(raw))
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite_ctrl.dat"), raw, 0o600); err != nil {
		t.Fatalf("write geosite_ctrl.dat: %v", err)
	}
	service.ClearGeoInspectCache()
}

func callGeoInspectRoute(t *testing.T, user *model.User, urlPath string) entity.Msg {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("LOGIN_USER_ROW", user)
		c.Set("base_path", "/")
		c.Set("I18n", func(i18nType locale.I18nType, key string, keyParams ...string) string { return key })
		c.Next()
	})
	cg := r.Group("/panel/api/custom-geo")
	cg.Use(requireXrayOrOverviewManage())
	NewCustomGeoController(cg, nil)

	ib := r.Group("/panel/api/inbounds")
	read := requirePerm(model.PermAccessInbounds)
	ib.GET("/geo/files", read, handleGeoInspectFiles)
	ib.GET("/geo/categories", read, handleGeoInspectCategories)
	ib.GET("/geo/items", read, handleGeoInspectItems)

	req := httptest.NewRequest(http.MethodGet, urlPath, nil)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	var out entity.Msg
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	return out
}

func TestGeoInspectControllerPermissionsAndResponses(t *testing.T) {
	seedGeoInspectBinForControllerTest(t)

	xrayOnly := &model.User{Username: "xray", Enable: true, Permissions: model.PermXraySettings}
	inboundOnly := &model.User{Username: "inb", Enable: true, Permissions: model.PermAccessInbounds}
	noPerms := &model.User{Username: "none", Enable: true, Permissions: 0}

	// Custom-geo inspect requires Xray or OverviewManage, refuses inbound-only user.
	res := callGeoInspectRoute(t, inboundOnly, "/panel/api/custom-geo/inspect/files?kind=geosite")
	if res.Success || !strings.Contains(res.Msg, forbiddenKey) {
		t.Fatalf("expected forbidden for inboundOnly on custom-geo/inspect/files, got %+v", res)
	}

	res = callGeoInspectRoute(t, xrayOnly, "/panel/api/custom-geo/inspect/categories?file=geosite_ctrl.dat")
	if !res.Success {
		t.Fatalf("expected success for xrayOnly, got %+v", res)
	}

	// Inbounds geo inspect allows PermAccessInbounds (for SmartDNS form), refuses noPerms.
	res = callGeoInspectRoute(t, noPerms, "/panel/api/inbounds/geo/files?kind=geosite")
	if res.Success || !strings.Contains(res.Msg, forbiddenKey) {
		t.Fatalf("expected forbidden for noPerms on inbounds/geo/files, got %+v", res)
	}

	res = callGeoInspectRoute(t, inboundOnly, "/panel/api/inbounds/geo/items?file=geosite_ctrl.dat&category=openai&q=chatgpt")
	if !res.Success {
		t.Fatalf("expected success for inboundOnly on inbounds/geo/items, got %+v", res)
	}
	rawObj, err := json.Marshal(res.Obj)
	if err != nil {
		t.Fatalf("re-marshal obj: %v", err)
	}
	if !strings.Contains(string(rawObj), "chatgpt.com") {
		t.Fatalf("expected chatgpt.com in items response, got %s", string(rawObj))
	}
}
