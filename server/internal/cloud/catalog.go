package cloud

import "fmt"

// RegionInfo 描述云厂商可用地域。
type RegionInfo struct {
	RegionID  string `json:"region_id"`
	LocalName string `json:"local_name"`
	Endpoint  string `json:"endpoint"`
}

// RegionDiscoverer 由支持全局地域列举的 CloudProvider 可选实现。
type RegionDiscoverer interface {
	DiscoverRegions() ([]RegionInfo, error)
}

// AvailableInstanceType 描述含库存状态的可用实例规格。
type AvailableInstanceType struct {
	ID       string  `json:"id"`
	CPU      int     `json:"cpu"`
	MemoryGB float64 `json:"memory_gb"`
	Family   string  `json:"family"`
	Status   string  `json:"status"`
}

// PriceInfo 描述实例规格的小时计费详情。
type PriceInfo struct {
	InstancePrice  float64 `json:"instance_price"`
	BandwidthPrice float64 `json:"bandwidth_price"`
	TotalHourly    float64 `json:"total_hourly"`
	Currency       string  `json:"currency"`
	SpotPrice      float64 `json:"spot_price"`
	SpotDiscount   float64 `json:"spot_discount"`
	PriceUnit      string  `json:"price_unit"`
}

// CatalogProvider 提供云规格库存与实时计价查询能力。
type CatalogProvider interface {
	QueryPrice(instanceType, spotStrategy string) (*PriceInfo, error)
	QueryAvailableInstanceTypes(spotStrategy string) ([]AvailableInstanceType, error)
}

// CatalogFactory 按凭证与地域创建 CatalogProvider。
type CatalogFactory func(akID, akSecret, region string) (CatalogProvider, error)

// PolicyInfo 描述云账号绑定的单条权限策略。
type PolicyInfo struct {
	PolicyName     string `json:"policy_name"`
	PolicyType     string `json:"policy_type"`
	Description    string `json:"description"`
	AttachSource   string `json:"attach_source"`
	DefaultVersion string `json:"default_version,omitempty"`
	PolicyDocument string `json:"policy_document,omitempty"`
}

// RequiredPermission 描述一键配置所需的单条云权限。
type RequiredPermission struct {
	ActionPattern string `json:"action_pattern"`
	Description   string `json:"description"`
	Category      string `json:"category"`
	Satisfied     bool   `json:"satisfied"`
}

// PermissionCheckResult 汇总云凭证身份与权限策略检查结果。
type PermissionCheckResult struct {
	AccountID           string               `json:"account_id"`
	IdentityArn         string               `json:"identity_arn"`
	IdentityType        string               `json:"identity_type"`
	UserName            string               `json:"user_name,omitempty"`
	Policies            []PolicyInfo         `json:"policies"`
	RequiredPermissions []RequiredPermission `json:"required_permissions"`
	CanOneClickSetup    bool                 `json:"can_one_click_setup"`
	MissingPermissions  []string             `json:"missing_permissions"`
}

// PermissionChecker 检查指定云凭证是否具备弹性调度所需权限。
type PermissionChecker func(akID, akSecret, region string) (*PermissionCheckResult, error)

var (
	catalogFactories   = make(map[string]CatalogFactory)
	permissionCheckers = make(map[string]PermissionChecker)
)

// RegisterCatalogFactory 注册云厂商目录与价格查询工厂。
func RegisterCatalogFactory(providerName string, factory CatalogFactory) {
	factoryMu.Lock()
	defer factoryMu.Unlock()
	catalogFactories[providerName] = factory
}

// RegisterPermissionChecker 注册云厂商权限自检函数。
func RegisterPermissionChecker(providerName string, checker PermissionChecker) {
	factoryMu.Lock()
	defer factoryMu.Unlock()
	permissionCheckers[providerName] = checker
}

// NewCatalog 创建指定云厂商的 CatalogProvider（空名称默认 aliyun）。
func NewCatalog(providerName, akID, akSecret, region string) (CatalogProvider, error) {
	if providerName == "" {
		providerName = "aliyun"
	}
	factoryMu.RLock()
	factory, ok := catalogFactories[providerName]
	factoryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported cloud catalog provider: %s", providerName)
	}
	return factory(akID, akSecret, region)
}

// CheckAccountPermissions 执行指定云厂商的凭证权限自检（空名称默认 aliyun）。
func CheckAccountPermissions(providerName, akID, akSecret, region string) (*PermissionCheckResult, error) {
	if providerName == "" {
		providerName = "aliyun"
	}
	factoryMu.RLock()
	checker, ok := permissionCheckers[providerName]
	factoryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported cloud permission checker: %s", providerName)
	}
	return checker(akID, akSecret, region)
}
