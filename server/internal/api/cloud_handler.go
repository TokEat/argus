package api

import (
	"strings"

	"github.com/TokEat/argus/server/internal/cloud"
	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// RequestActor is the authorization context used by cloud operations.
type RequestActor struct {
	TenantID string
	UserID   string
	Role     string
}

func requestActor(c *gin.Context) RequestActor {
	role := strings.TrimSpace(c.GetString("role"))
	if role == "" {
		role = "viewer"
	}
	return RequestActor{
		TenantID: currentTenantID(c),
		UserID:   strings.TrimSpace(c.GetString("user_id")),
		Role:     role,
	}
}

func (a RequestActor) IsAdmin() bool {
	return a.Role == "admin" || roleLevelForTenant(a.TenantID, a.Role) >= roleHierarchy["admin"]
}

type CloudProviderFactory func(*db.CloudAccount) (cloud.CloudProvider, error)
type CloudOSSFactory func(*db.CloudAccount) (cloud.OSSUploader, error)
type CloudPermissionChecker = cloud.PermissionChecker
type CloudCatalog = cloud.CatalogProvider
type CloudCatalogFactory = cloud.CatalogFactory

func defaultCloudCatalogFactory(accessKeyID, accessKeySecret, region string) (CloudCatalog, error) {
	return cloud.NewCatalog("aliyun", accessKeyID, accessKeySecret, region)
}

func defaultCloudPermissionCheck(accessKeyID, accessKeySecret, region string) (*cloud.PermissionCheckResult, error) {
	return cloud.CheckAccountPermissions("aliyun", accessKeyID, accessKeySecret, region)
}

// CloudHandler owns the dependencies used by Cloud API handlers.
type CloudHandler struct {
	DB              *gorm.DB
	AutoScaler      *cloud.AutoScaler
	ProviderFactory CloudProviderFactory
	OSSFactory      CloudOSSFactory
	PermissionCheck CloudPermissionChecker
	CatalogFactory  CloudCatalogFactory
	Setup           *CloudSetupService
	OSS             *CloudOSSService
}

func NewCloudHandler(store *gorm.DB, autoScaler *cloud.AutoScaler) *CloudHandler {
	handler := &CloudHandler{
		DB:              store,
		AutoScaler:      autoScaler,
		ProviderFactory: cloud.NewProviderFromAccount,
		OSSFactory:      cloud.NewOSSFromAccount,
		PermissionCheck: defaultCloudPermissionCheck,
		CatalogFactory:  defaultCloudCatalogFactory,
	}
	handler.rebuildServices()
	return handler
}

func (h *CloudHandler) normalize() *CloudHandler {
	if h == nil {
		return NewCloudHandler(db.DB, nil)
	}
	if h.DB == nil {
		h.DB = db.DB
	}
	if h.ProviderFactory == nil {
		h.ProviderFactory = cloud.NewProviderFromAccount
	}
	if h.OSSFactory == nil {
		h.OSSFactory = cloud.NewOSSFromAccount
	}
	if h.PermissionCheck == nil {
		h.PermissionCheck = defaultCloudPermissionCheck
	}
	if h.CatalogFactory == nil {
		h.CatalogFactory = defaultCloudCatalogFactory
	}
	h.rebuildServices()
	return h
}

func (h *CloudHandler) rebuildServices() {
	if h.Setup == nil {
		h.Setup = NewCloudSetupService(h.DB, h.ProviderFactory, h.OSSFactory)
	}
	if h.OSS == nil {
		h.OSS = NewCloudOSSService(h.OSSFactory, "./release")
	}
}

func (h *CloudHandler) setupService() *CloudSetupService {
	h.rebuildServices()
	h.Setup.DB = h.DB
	h.Setup.ProviderFactory = h.ProviderFactory
	h.Setup.CatalogFactory = h.CatalogFactory
	h.Setup.OSSFactory = h.OSSFactory
	return h.Setup
}

func (h *CloudHandler) ossService() *CloudOSSService {
	h.rebuildServices()
	h.OSS.OSSFactory = h.OSSFactory
	return h.OSS
}

func cloudRuntime() *CloudHandler {
	return routerRuntime().Cloud
}
