package aliyun

import (
	"context"
	"fmt"

	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/cloud"

	ecs "github.com/alibabacloud-go/ecs-20140526/v4/client"
	"github.com/alibabacloud-go/tea/tea"
)

// isFatalCloudError 判断是否为账户级致命错误（不应重试）
func isFatalCloudError(errMsg string) bool {
	fatalKeywords := []string{
		"NotEnoughBalance",             // 余额不足
		"RealNameAuthenticationError",  // 未实名认证
		"Forbidden",                    // 权限不足
		"QuotaExceeded",                // 配额超限
		"MaxSpotInstanceCountExceeded", // 抢占式实例配额超限
		"OperationDenied.RiskControl",  // 风控
	}
	for _, kw := range fatalKeywords {
		if strings.Contains(errMsg, kw) {
			return true
		}
	}
	return false
}

// generateFallbackTypes 根据原始规格生成同族更新代的替代规格列表。
// 例如 ecs.c6.large → [ecs.c7.large, ecs.c8y.large, ecs.c8i.large, ecs.c7a.large]
func generateFallbackTypes(instanceType string) []string {
	// 解析规格：ecs.<family><generation>.<size>
	// 例如 ecs.c6.large → family=c, gen=6, size=large
	parts := strings.Split(instanceType, ".")
	if len(parts) != 3 || parts[0] != "ecs" {
		return nil
	}

	familyGen := parts[1] // e.g. "c6", "g6", "r6", "c7a", "c8y"
	size := parts[2]      // e.g. "large", "xlarge", "2xlarge"

	// 提取基础系列前缀（字母部分）
	family := ""
	for _, ch := range familyGen {
		if ch >= 'a' && ch <= 'z' {
			family += string(ch)
		} else {
			break
		}
	}
	if family == "" {
		return nil
	}

	// 主流计算/通用/内存系列的代际升级路径
	// 排除 e (经济型，有镜像限制)、t (突发型，CPU 受限)、s (共享型，性能不稳定)
	upgradeMap := map[string][]string{
		"c": {"c7", "c8y", "c8i", "c7a", "c8a"}, // 计算型
		"g": {"g7", "g8y", "g8i", "g7a", "g8a"}, // 通用型
		"r": {"r7", "r8y", "r8i", "r7a", "r8a"}, // 内存型
	}

	candidates, ok := upgradeMap[family]
	if !ok {
		// 未知系列，尝试递增代际号
		gen := ""
		for _, ch := range familyGen {
			if ch >= '0' && ch <= '9' {
				gen += string(ch)
			}
		}
		if gen == "" {
			return nil
		}
		// 简单尝试 +1, +2 代
		genNum := 0
		fmt.Sscanf(gen, "%d", &genNum)
		return []string{
			fmt.Sprintf("ecs.%s%d.%s", family, genNum+1, size),
			fmt.Sprintf("ecs.%s%d.%s", family, genNum+2, size),
		}
	}

	var fallbacks []string
	for _, cand := range candidates {
		fb := fmt.Sprintf("ecs.%s.%s", cand, size)
		if fb != instanceType { // 跳过自身
			fallbacks = append(fallbacks, fb)
		}
	}
	return fallbacks
}

// queryAvailableZones 查询指定实例规格在当前地域下有库存的可用区列表
func (p *ECSProvider) queryAvailableZones(instanceType, spotStrategy string) ([]string, error) {
	destRes := "InstanceType"
	req := &ecs.DescribeAvailableResourceRequest{
		RegionId:            tea.String(p.regionId),
		DestinationResource: tea.String(destRes),
		InstanceChargeType:  tea.String("PostPaid"),
		InstanceType:        tea.String(instanceType),
		NetworkCategory:     tea.String("vpc"),
	}
	if spotStrategy != "" && spotStrategy != "NoSpot" {
		req.SpotStrategy = tea.String(spotStrategy)
	}

	res, err := p.client.DescribeAvailableResource(req)
	if err != nil {
		return nil, fmt.Errorf("DescribeAvailableResource: %w", err)
	}

	var zones []string
	if res.Body != nil && res.Body.AvailableZones != nil {
		for _, az := range res.Body.AvailableZones.AvailableZone {
			if az.ZoneId == nil {
				continue
			}
			// 接受有库存的可用区（WithStock / ClosedWithStock 均表示仍可购买）
			status := ""
			if az.StatusCategory != nil {
				status = *az.StatusCategory
			}
			if status == "WithStock" || status == "ClosedWithStock" || status == "" {
				zones = append(zones, *az.ZoneId)
			}
		}
	}
	return zones, nil
}

// pickAvailableCIDR 在 VPC 内挑选一个不冲突的 CIDR 块
func (p *ECSProvider) pickAvailableCIDR(vpcID string) string {
	// 查询已有 VSwitch 的 CIDR，避免冲突
	used := make(map[string]bool)
	vswReq := &ecs.DescribeVSwitchesRequest{
		RegionId: tea.String(p.regionId),
		VpcId:    tea.String(vpcID),
		PageSize: tea.Int32(50),
	}
	vswRes, err := p.client.DescribeVSwitches(vswReq)
	if err == nil && vswRes.Body != nil && vswRes.Body.VSwitches != nil {
		for _, vsw := range vswRes.Body.VSwitches.VSwitch {
			if vsw.CidrBlock != nil {
				used[*vsw.CidrBlock] = true
			}
		}
	}

	// 从 10.0.2.0/24 开始尝试（10.0.0.0 和 10.0.1.0 可能已被默认 VSwitch 占用）
	for i := 2; i < 255; i++ {
		cidr := fmt.Sprintf("10.0.%d.0/24", i)
		if !used[cidr] {
			return cidr
		}
	}
	return "10.0.128.0/24" // 最终兜底
}

func containsZone(zones []string, zone string) bool {
	for _, z := range zones {
		if z == zone {
			return true
		}
	}
	return false
}

// WaitReady 等待实例进入 Running 状态，支持 context 取消以防 goroutine 泄漏。
func (p *ECSProvider) WaitReady(ctx context.Context, instanceID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("context cancelled while waiting for instance %s: %w", instanceID, ctx.Err())
		case <-ticker.C:
			if time.Now().After(deadline) {
				return fmt.Errorf("timeout waiting for instance %s to be running", instanceID)
			}
			req := &ecs.DescribeInstancesRequest{
				RegionId:    tea.String(p.regionId),
				InstanceIds: tea.String(fmt.Sprintf(`["%s"]`, instanceID)),
			}
			res, err := p.client.DescribeInstances(req)
			if err != nil {
				return err
			}
			if len(res.Body.Instances.Instance) > 0 {
				status := *res.Body.Instances.Instance[0].Status
				if status == "Running" {
					return nil
				}
			}
		}
	}
}

func (p *ECSProvider) GetInstanceIP(instanceID string) (string, error) {
	req := &ecs.DescribeInstancesRequest{
		RegionId:    tea.String(p.regionId), // 修复：补充 RegionId 防止跨区域查询失败
		InstanceIds: tea.String(fmt.Sprintf(`["%s"]`, instanceID)),
	}
	res, err := p.client.DescribeInstances(req)
	if err != nil {
		return "", err
	}
	if len(res.Body.Instances.Instance) == 0 {
		return "", fmt.Errorf("instance not found")
	}

	inst := res.Body.Instances.Instance[0]
	if len(inst.PublicIpAddress.IpAddress) > 0 {
		return *inst.PublicIpAddress.IpAddress[0], nil
	}
	return "", fmt.Errorf("no public IP found")
}

func (p *ECSProvider) RebootInstance(instanceID string) error {
	req := &ecs.RebootInstanceRequest{
		InstanceId: tea.String(instanceID),
		ForceStop:  tea.Bool(true), // 强制重启，防止 Agent 假死导致 graceful shutdown 卡住
	}
	_, err := p.client.RebootInstance(req)
	if err != nil {
		return fmt.Errorf("RebootInstance error: %w", err)
	}
	return nil
}

func (p *ECSProvider) TerminateInstance(instanceID string) error {
	req := &ecs.DeleteInstancesRequest{
		RegionId:   tea.String(p.regionId),
		InstanceId: []*string{tea.String(instanceID)},
		Force:      tea.Bool(true),
	}
	_, err := p.client.DeleteInstances(req)
	return err
}

// ListInstances 带分页的实例列表查询，修复默认只返回前 10 条的问题。
func (p *ECSProvider) ListInstances(tags map[string]string) ([]*cloud.Instance, error) {
	var tagFilters []*ecs.DescribeInstancesRequestTag
	for k, v := range tags {
		tagFilters = append(tagFilters, &ecs.DescribeInstancesRequestTag{
			Key:   tea.String(k),
			Value: tea.String(v),
		})
	}

	var allInstances []*cloud.Instance
	pageNumber := int32(1)
	const pageSize = int32(100) // 阿里云单页最大值

	for {
		req := &ecs.DescribeInstancesRequest{
			RegionId:   tea.String(p.regionId),
			Tag:        tagFilters,
			PageSize:   tea.Int32(pageSize),
			PageNumber: tea.Int32(pageNumber),
		}
		res, err := p.client.DescribeInstances(req)
		if err != nil {
			return nil, err
		}

		for _, inst := range res.Body.Instances.Instance {
			ip := ""
			if len(inst.PublicIpAddress.IpAddress) > 0 {
				ip = *inst.PublicIpAddress.IpAddress[0]
			}
			allInstances = append(allInstances, &cloud.Instance{
				ID:     *inst.InstanceId,
				Status: *inst.Status,
				IP:     ip,
			})
		}

		// 检查是否还有更多页
		totalCount := *res.Body.TotalCount
		if int32(len(allInstances)) >= totalCount {
			break
		}
		pageNumber++
	}

	return allInstances, nil
}

// PriceInfo 实例价格查询结果
type PriceInfo = cloud.PriceInfo

// QueryPrice 查询实例规格的按量付费价格
func (p *ECSProvider) QueryPrice(instanceType, spotStrategy string) (*PriceInfo, error) {
	isSpot := spotStrategy != "" && spotStrategy != "NoSpot"

	// 不同地域支持的系统盘类型不同，按优先级尝试
	diskCategories := []string{"cloud_essd", "cloud_ssd", "cloud_efficiency"}
	var res *ecs.DescribePriceResponse
	var lastErr error

	for _, diskCat := range diskCategories {
		req := &ecs.DescribePriceRequest{
			RegionId:                tea.String(p.regionId),
			ResourceType:            tea.String("instance"),
			InstanceType:            tea.String(instanceType),
			PriceUnit:               tea.String("Hour"),
			InstanceNetworkType:     tea.String("vpc"),
			InternetChargeType:      tea.String("PayByTraffic"),
			InternetMaxBandwidthOut: tea.Int32(100),
		}
		req.SystemDisk = &ecs.DescribePriceRequestSystemDisk{
			Category: tea.String(diskCat),
		}

		// 竞价实例价格查询：必须同时传 SpotStrategy 和 SpotDuration
		if isSpot {
			req.SpotStrategy = tea.String(spotStrategy)
			req.SpotDuration = tea.Int32(0) // 0 = 无保护期，最便宜
		}

		var err error
		res, err = p.client.DescribePrice(req)
		if err != nil {
			if strings.Contains(err.Error(), "SystemDiskCategory") {
				lastErr = err
				continue // 尝试下一种盘类型
			}
			return nil, fmt.Errorf("DescribePrice: %w", err)
		}
		break // 成功
	}

	if res == nil {
		return nil, fmt.Errorf("DescribePrice: 所有磁盘类型均不支持: %w", lastErr)
	}

	info := &PriceInfo{
		Currency:  "CNY",
		PriceUnit: "Hour",
	}

	if res.Body != nil && res.Body.PriceInfo != nil && res.Body.PriceInfo.Price != nil {
		price := res.Body.PriceInfo.Price
		if price.TradePrice != nil {
			info.TotalHourly = float64(*price.TradePrice)
		}
		if price.OriginalPrice != nil {
			info.InstancePrice = float64(*price.OriginalPrice)
		}
		if price.DiscountPrice != nil {
			discount := float64(*price.DiscountPrice)
			if info.InstancePrice > 0 {
				info.SpotDiscount = (discount / info.InstancePrice) * 100
			}
		}
		if price.Currency != nil {
			info.Currency = *price.Currency
		}
	}

	// 竞价模式：查竞价历史均价作为最准确的实时价格
	if isSpot {
		spotReq := &ecs.DescribeSpotPriceHistoryRequest{
			RegionId:     tea.String(p.regionId),
			InstanceType: tea.String(instanceType),
			NetworkType:  tea.String("vpc"),
		}
		spotRes, err := p.client.DescribeSpotPriceHistory(spotReq)
		if err == nil && spotRes.Body != nil && spotRes.Body.SpotPrices != nil && len(spotRes.Body.SpotPrices.SpotPriceType) > 0 {
			// 取最新一条竞价价格
			latest := spotRes.Body.SpotPrices.SpotPriceType[len(spotRes.Body.SpotPrices.SpotPriceType)-1]
			if latest.SpotPrice != nil {
				info.SpotPrice = float64(*latest.SpotPrice)
			}
			if latest.OriginPrice != nil && info.SpotPrice > 0 {
				info.SpotDiscount = (1 - info.SpotPrice/float64(*latest.OriginPrice)) * 100
				info.InstancePrice = float64(*latest.OriginPrice)
			}
		}

		// 核心：竞价价格覆盖 TotalHourly，保证前端显示正确
		if info.SpotPrice > 0 {
			info.TotalHourly = info.SpotPrice
		}
	}

	return info, nil
}
