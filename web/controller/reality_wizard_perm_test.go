package controller

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

func TestRealityWizardPermissions(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	gin.SetMode(gin.ReleaseMode)

	// Confirm the derived reseller mask cannot satisfy requireInboundModify.
	reseller := &model.User{Id: 2, Username: "reseller", Enable: true, IsReseller: true}
	if reseller.Can(model.PermCreateInbound) || reseller.Can(model.PermEditInbound) {
		t.Fatal("reseller must not hold createInbound or editInbound")
	}

	cases := []struct {
		name     string
		user     *model.User
		wantText string
		deny     bool
	}{
		{
			name:     "unauthenticated_denied",
			user:     nil,
			wantText: "pages.login.loginAgain",
			deny:     true,
		},
		{
			name:     "readonly_inbound_denied",
			user:     &model.User{Id: 3, Username: "viewer", Enable: true, Permissions: model.PermAccessInbounds},
			wantText: forbiddenKey,
			deny:     true,
		},
		{
			name: "create_inbound_allowed",
			user: &model.User{Id: 4, Username: "creator", Enable: true, Permissions: model.PermAccessInbounds | model.PermCreateInbound},
			deny: false,
		},
		{
			name: "edit_inbound_allowed",
			user: &model.User{Id: 5, Username: "editor", Enable: true, Permissions: model.PermAccessInbounds | model.PermEditInbound},
			deny: false,
		},
		{
			name: "super_admin_allowed",
			user: &model.User{Id: 1, Username: "root", Enable: true, IsSuperAdmin: true},
			deny: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := overviewCall(t, tc.user, http.MethodGet, "/panel/api/server/realityWizard/labStatus", "")
			if tc.deny {
				if !strings.Contains(body, tc.wantText) {
					t.Fatalf("expected denial %q, got body=%s", tc.wantText, body)
				}
				return
			}
			if strings.Contains(body, forbiddenKey) || strings.Contains(body, "pages.login.loginAgain") {
				t.Fatalf("expected request to pass middleware, got body=%s", body)
			}
		})
	}
}
