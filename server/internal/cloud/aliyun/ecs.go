package aliyun

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/cloud"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	ecs "github.com/alibabacloud-go/ecs-20140526/v4/client"
	"github.com/alibabacloud-go/tea/tea"
)

func init() {
	cloud.RegisterProviderFactory("aliyun", func(akID, akSecret, region string) (cloud.CloudProvider, error) {
		return NewECSProvider(akID, akSecret, region)
	})
	cloud.RegisterCatalogFactory("aliyun", func(akID, akSecret, region string) (cloud.CatalogProvider, error) {
		return NewECSProvider(akID, akSecret, region)
	})
	cloud.RegisterPermissionChecker("aliyun", CheckPermissions)
}

type ECSProvider struct {
	client   *ecs.Client
	regionId string
	akID     string
	akSecret string
}

func NewECSProvider(accessKeyId, accessKeySecret, regionId string) (*ECSProvider, error) {
	// 当 regionId 为空时，使用全局 Endpoint 用于 DescribeRegions 等不依赖地域的查询
	endpoint := "ecs.aliyuncs.com"
	if regionId != "" {
		endpoint = fmt.Sprintf("ecs.%s.aliyuncs.com", regionId)
	}
	config := &openapi.Config{
		AccessKeyId:     tea.String(accessKeyId),
		AccessKeySecret: tea.String(accessKeySecret),
		Endpoint:        tea.String(endpoint),
	}
	client, err := ecs.NewClient(config)
	if err != nil {
		return nil, err
	}
	return &ECSProvider{
		client:   client,
		regionId: regionId,
		akID:     accessKeyId,
		akSecret: accessKeySecret,
	}, nil
}

// RegionInfo 可用地域信息
type RegionInfo = cloud.RegionInfo

// DiscoverRegions 查询阿里云所有可用 Region
func (p *ECSProvider) DiscoverRegions() ([]RegionInfo, error) {
	req := &ecs.DescribeRegionsRequest{
		AcceptLanguage: tea.String("zh-CN"),
	}
	res, err := p.client.DescribeRegions(req)
	if err != nil {
		return nil, fmt.Errorf("DescribeRegions error: %w", err)
	}

	var regions []RegionInfo
	if res.Body != nil && res.Body.Regions != nil {
		for _, r := range res.Body.Regions.Region {
			regionID := ""
			if r.RegionId != nil {
				regionID = *r.RegionId
			}
			localName := ""
			if r.LocalName != nil {
				localName = *r.LocalName
			}
			endpoint := ""
			if r.RegionEndpoint != nil {
				endpoint = *r.RegionEndpoint
			}
			regions = append(regions, RegionInfo{
				RegionID:  regionID,
				LocalName: localName,
				Endpoint:  endpoint,
			})
		}
	}

	return regions, nil
}

// CreateInstance 创建云实例。优先使用配置的抢占式保留时长（保护期）；
// 若保护期库存不足，自动降级为无保护期抢占式，避免因保护期无库存而创建失败。
func (p *ECSProvider) CreateInstance(cfg cloud.InstanceConfig) (*cloud.Instance, error) {
	spotDuration := cfg.SpotDuration
	if spotDuration < 0 {
		spotDuration = 0
	}
	if spotDuration > 6 {
		spotDuration = 6
	}
	durationsToTry := []int32{spotDuration}
	if spotDuration > 0 && cfg.SpotStrategy != "NoSpot" {
		durationsToTry = append(durationsToTry, 0) // 保护期无库存时退回无保护期抢占式
	}

	var lastErr error
	for _, spotDur := range durationsToTry {
		if spotDur < spotDuration {
			log.Printf("[ECS] 保留时长 %dh 全部无库存，退回无保护期(0h)抢占式重试", spotDuration)
		}
		inst, err := p.createInstanceWithSpotDuration(cfg, spotDur)
		if err == nil {
			return inst, nil
		}
		lastErr = err
		// 账户级致命错误（余额不足/权限等）不再降级重试
		if isFatalCloudError(err.Error()) {
			return nil, err
		}
	}
	return nil, lastErr
}

func (p *ECSProvider) createInstanceWithSpotDuration(cfg cloud.InstanceConfig, spotDur int32) (*cloud.Instance, error) {
	// 自动选择支持该实例规格的可用区 VSwitch + 规格降级，防止 InvalidResourceType.NotSupported
	resolvedVSwitch, resolvedType, err := p.resolveCompatibleVSwitch(cfg)
	if err != nil {
		return nil, fmt.Errorf("resolve compatible VSwitch: %w", err)
	}
	if resolvedType != cfg.InstanceType {
		log.Printf("[ECS] 实例规格从 %s 自动降级为 %s（原规格无库存）", cfg.InstanceType, resolvedType)
	}
	// 用解析后的 VSwitch 作为后续换区的参考
	referenceVSwitch := resolvedVSwitch

	// 构建标签列表
	var tagList []*ecs.RunInstancesRequestTag
	for k, v := range cfg.Tags {
		tagList = append(tagList, &ecs.RunInstancesRequestTag{
			Key:   tea.String(k),
			Value: tea.String(v),
		})
	}

	// 确定竞价策略（默认使用抢占式实例，节省 70-90%）
	spotStrategy := "SpotAsPriceGo"
	spotPriceLimit := float32(0)
	if cfg.MaxPrice > 0 {
		spotStrategy = cfg.SpotStrategy
		spotPriceLimit = float32(cfg.MaxPrice)
	} else if cfg.SpotStrategy != "" {
		spotStrategy = cfg.SpotStrategy
	}

	// 尝试创建实例，NoStock 时自动换区重试
	typesToTry := []string{resolvedType}
	if resolvedType == cfg.InstanceType {
		// 如果没有降级过，准备降级候选
		typesToTry = append(typesToTry, generateFallbackTypes(resolvedType)...)
	}

	var lastErr error
	for _, instType := range typesToTry {
		// 查询该规格的所有可用区
		zones, _ := p.queryAvailableZones(instType, cfg.SpotStrategy)
		if len(zones) == 0 {
			continue
		}

		for _, zone := range zones {
			// 获取该可用区的 VSwitch
			vsw, err := p.getOrCreateVSwitchForZone(zone, referenceVSwitch)
			if err != nil {
				log.Printf("[ECS] 获取 zone=%s 的 VSwitch 失败: %v, 跳过", zone, err)
				continue
			}

			req := &ecs.RunInstancesRequest{
				RegionId:                tea.String(cfg.Region),
				ImageId:                 tea.String(cfg.ImageID),
				InstanceType:            tea.String(instType),
				SecurityGroupId:         tea.String(cfg.SecurityGroup),
				VSwitchId:               tea.String(vsw),
				UserData:                tea.String(cfg.UserData),
				InstanceChargeType:      tea.String("PostPaid"),
				InternetChargeType:      tea.String("PayByTraffic"),
				InternetMaxBandwidthOut: tea.Int32(100),
				Amount:                  tea.Int32(1),
				SpotStrategy:            tea.String(spotStrategy),
			}
			req.SystemDisk = &ecs.RunInstancesRequestSystemDisk{
				Category: tea.String("cloud_essd"),
			}
			// 抢占式保留时长（保护期）：spotDur=0 表示无保护期
			if spotStrategy != "NoSpot" && spotStrategy != "" {
				req.SpotDuration = tea.Int32(spotDur)
			}
			if spotPriceLimit > 0 {
				req.SpotPriceLimit = tea.Float32(spotPriceLimit)
			}
			if len(tagList) > 0 {
				req.Tag = tagList
			}

			res, err := p.client.RunInstances(req)
			if err != nil {
				errMsg := err.Error()

				// NotMatch（镜像不兼容）→ 自动查找兼容镜像重试一次
				if strings.Contains(errMsg, "NotMatch") {
					log.Printf("[ECS] %s 镜像不兼容，尝试查找兼容镜像...", instType)
					compatImage := p.findCompatibleImage(instType)
					if compatImage != "" && compatImage != *req.ImageId {
						log.Printf("[ECS] 找到兼容镜像 %s，重试...", compatImage)
						req.ImageId = tea.String(compatImage)
						res2, err2 := p.client.RunInstances(req)
						if err2 == nil && res2 != nil && res2.Body != nil &&
							res2.Body.InstanceIdSets != nil && len(res2.Body.InstanceIdSets.InstanceIdSet) > 0 {
							res = res2
							err = nil
							goto success
						}
						// 兼容镜像也失败
						if err2 != nil {
							log.Printf("[ECS] 兼容镜像 %s 也失败: %v", compatImage, err2)
							// 账户级致命错误 → 立即终止
							if isFatalCloudError(err2.Error()) {
								return nil, fmt.Errorf("RunInstances error: %w", err2)
							}
						}
					}
					lastErr = err
					continue
				}

				// 账户级致命错误（余额不足、权限不够等）→ 立即终止，不要重试
				if isFatalCloudError(errMsg) {
					return nil, fmt.Errorf("RunInstances error: %w", err)
				}

				// NoStock / NotSupported / DiskCategory → 换区/换规格重试
				if strings.Contains(errMsg, "NoStock") ||
					strings.Contains(errMsg, "NotSupported") ||
					strings.Contains(errMsg, "SystemDiskCategory") ||
					strings.Contains(errMsg, "LessThanImageSize") {
					log.Printf("[ECS] %s 在 zone=%s 不兼容(%s)，尝试下一个...", instType, zone, errMsg[:min(len(errMsg), 80)])
					lastErr = err
					continue
				}
				// 其他错误直接返回
				return nil, fmt.Errorf("RunInstances error: %w", err)
			}

		success:

			if len(res.Body.InstanceIdSets.InstanceIdSet) == 0 {
				return nil, fmt.Errorf("no instance ID returned")
			}

			instanceID := *res.Body.InstanceIdSets.InstanceIdSet[0]
			if instType != cfg.InstanceType {
				log.Printf("[ECS] 实例 %s 使用替代规格 %s 在 zone=%s 创建成功", instanceID, instType, zone)
			}

			return &cloud.Instance{
				ID:        instanceID,
				Status:    "Pending",
				CreatedAt: time.Now(),
			}, nil
		}
	}

	if lastErr != nil {
		return nil, fmt.Errorf("所有可用区和规格均无库存: %w", lastErr)
	}
	return nil, fmt.Errorf("所有可用区和规格均无库存，请更换地域")
}

// getOrCreateVSwitchForZone 获取指定可用区的 VSwitch（优先复用已有的）
func (p *ECSProvider) getOrCreateVSwitchForZone(zone, referenceVSwitch string) (string, error) {
	// 先查 referenceVSwitch 的所在区域
	vswReq := &ecs.DescribeVSwitchesRequest{
		RegionId:  tea.String(p.regionId),
		VSwitchId: tea.String(referenceVSwitch),
	}
	vswRes, err := p.client.DescribeVSwitches(vswReq)
	if err != nil {
		return referenceVSwitch, nil
	}

	currentVPC := ""
	currentZone := ""
	if vswRes.Body != nil && vswRes.Body.VSwitches != nil && len(vswRes.Body.VSwitches.VSwitch) > 0 {
		if vswRes.Body.VSwitches.VSwitch[0].VpcId != nil {
			currentVPC = *vswRes.Body.VSwitches.VSwitch[0].VpcId
		}
		if vswRes.Body.VSwitches.VSwitch[0].ZoneId != nil {
			currentZone = *vswRes.Body.VSwitches.VSwitch[0].ZoneId
		}
	}

	// 如果 referenceVSwitch 就在目标可用区，直接用
	if currentZone == zone {
		return referenceVSwitch, nil
	}

	// 在同 VPC 查找目标可用区的 VSwitch
	if currentVPC != "" {
		allReq := &ecs.DescribeVSwitchesRequest{
			RegionId: tea.String(p.regionId),
			VpcId:    tea.String(currentVPC),
			PageSize: tea.Int32(50),
		}
		allRes, err := p.client.DescribeVSwitches(allReq)
		if err == nil && allRes.Body != nil && allRes.Body.VSwitches != nil {
			for _, v := range allRes.Body.VSwitches.VSwitch {
				if v.ZoneId != nil && *v.ZoneId == zone {
					return *v.VSwitchId, nil
				}
			}
		}

		// 没有就自动创建
		createReq := &ecs.CreateVSwitchRequest{
			RegionId:    tea.String(p.regionId),
			VpcId:       tea.String(currentVPC),
			ZoneId:      tea.String(zone),
			CidrBlock:   tea.String(p.pickAvailableCIDR(currentVPC)),
			VSwitchName: tea.String(fmt.Sprintf("argus-auto-%s", zone)),
		}
		createRes, err := p.client.CreateVSwitch(createReq)
		if err != nil {
			return "", fmt.Errorf("创建 VSwitch 失败 (zone=%s): %w", zone, err)
		}
		newID := *createRes.Body.VSwitchId
		// 等待可用
		for i := 0; i < 10; i++ {
			time.Sleep(2 * time.Second)
			checkReq := &ecs.DescribeVSwitchesRequest{RegionId: tea.String(p.regionId), VSwitchId: tea.String(newID)}
			checkRes, _ := p.client.DescribeVSwitches(checkReq)
			if checkRes != nil && checkRes.Body != nil && checkRes.Body.VSwitches != nil && len(checkRes.Body.VSwitches.VSwitch) > 0 {
				if *checkRes.Body.VSwitches.VSwitch[0].Status == "Available" {
					return newID, nil
				}
			}
		}
		return newID, nil
	}

	return referenceVSwitch, nil
}

// resolveCompatibleVSwitch 查询可用区库存，确保所选 VSwitch 的可用区支持指定实例规格。
// 如果配置的 VSwitch 所在可用区不支持，则自动在同 VPC 下查找兼容的 VSwitch。
// 如果整个地域都没有该规格的库存，则自动尝试同族更新代的规格。
// 返回 (vSwitchID, resolvedInstanceType, error)
func (p *ECSProvider) resolveCompatibleVSwitch(cfg cloud.InstanceConfig) (string, string, error) {
	if cfg.VSwitch == "" {
		return "", "", fmt.Errorf("VSwitch is required")
	}

	// 1. 查询哪些可用区有该实例规格的库存，若无库存则尝试同族降级
	instanceType := cfg.InstanceType
	availableZones, err := p.queryAvailableZones(instanceType, cfg.SpotStrategy)
	if err != nil {
		log.Printf("[ECS] DescribeAvailableResource failed, using configured VSwitch as-is: %v", err)
		return cfg.VSwitch, instanceType, nil
	}

	// 如果首选规格无库存，尝试同族更新代的规格
	if len(availableZones) == 0 {
		fallbacks := generateFallbackTypes(instanceType)
		for _, fb := range fallbacks {
			log.Printf("[ECS] 规格 %s 无库存，尝试同族替代: %s", instanceType, fb)
			zones, err := p.queryAvailableZones(fb, cfg.SpotStrategy)
			if err != nil {
				continue
			}
			if len(zones) > 0 {
				log.Printf("[ECS] 替代规格 %s 在 %d 个可用区有库存", fb, len(zones))
				instanceType = fb
				availableZones = zones
				break
			}
		}
	}

	if len(availableZones) == 0 {
		tried := append([]string{cfg.InstanceType}, generateFallbackTypes(cfg.InstanceType)...)
		return "", "", fmt.Errorf("实例规格 %s（及同族替代 %s）在地域 %s 下均无库存，请更换规格或地域",
			cfg.InstanceType, strings.Join(tried[1:], "/"), cfg.Region)
	}

	// 2. 查询配置的 VSwitch 所在可用区
	vswReq := &ecs.DescribeVSwitchesRequest{
		RegionId:  tea.String(p.regionId),
		VSwitchId: tea.String(cfg.VSwitch),
	}
	vswRes, err := p.client.DescribeVSwitches(vswReq)
	if err != nil {
		return cfg.VSwitch, instanceType, nil
	}

	if vswRes.Body != nil && vswRes.Body.VSwitches != nil && len(vswRes.Body.VSwitches.VSwitch) > 0 {
		currentZone := ""
		currentVPC := ""
		if vswRes.Body.VSwitches.VSwitch[0].ZoneId != nil {
			currentZone = *vswRes.Body.VSwitches.VSwitch[0].ZoneId
		}
		if vswRes.Body.VSwitches.VSwitch[0].VpcId != nil {
			currentVPC = *vswRes.Body.VSwitches.VSwitch[0].VpcId
		}

		// 如果当前 VSwitch 的可用区有库存，直接使用
		if containsZone(availableZones, currentZone) {
			return cfg.VSwitch, instanceType, nil
		}

		log.Printf("[ECS] VSwitch %s 所在可用区 %s 不支持 %s，正在查找兼容的可用区...",
			cfg.VSwitch, currentZone, instanceType)

		// 3. 在同 VPC 下查找位于兼容可用区的 VSwitch
		if currentVPC != "" {
			allVswReq := &ecs.DescribeVSwitchesRequest{
				RegionId: tea.String(p.regionId),
				VpcId:    tea.String(currentVPC),
				PageSize: tea.Int32(50),
			}
			allVswRes, err := p.client.DescribeVSwitches(allVswReq)
			if err == nil && allVswRes.Body != nil && allVswRes.Body.VSwitches != nil {
				for _, vsw := range allVswRes.Body.VSwitches.VSwitch {
					zone := ""
					if vsw.ZoneId != nil {
						zone = *vsw.ZoneId
					}
					if containsZone(availableZones, zone) {
						log.Printf("[ECS] 自动切换到兼容 VSwitch %s (可用区: %s)", *vsw.VSwitchId, zone)
						return *vsw.VSwitchId, instanceType, nil
					}
				}
			}

			// 4. 同 VPC 下没有兼容 VSwitch，自动创建一个
			targetZone := availableZones[0]
			log.Printf("[ECS] 同 VPC 下无兼容 VSwitch，在可用区 %s 自动创建...", targetZone)
			createReq := &ecs.CreateVSwitchRequest{
				RegionId:    tea.String(p.regionId),
				VpcId:       tea.String(currentVPC),
				ZoneId:      tea.String(targetZone),
				CidrBlock:   tea.String(p.pickAvailableCIDR(currentVPC)),
				VSwitchName: tea.String(fmt.Sprintf("argus-auto-%s", targetZone)),
			}
			createRes, err := p.client.CreateVSwitch(createReq)
			if err != nil {
				return "", "", fmt.Errorf("自动创建兼容 VSwitch 失败 (zone=%s): %w", targetZone, err)
			}
			newVSwitchID := *createRes.Body.VSwitchId
			log.Printf("[ECS] 自动创建 VSwitch %s (zone=%s) 成功", newVSwitchID, targetZone)

			// 等待 VSwitch 可用
			for i := 0; i < 10; i++ {
				time.Sleep(2 * time.Second)
				checkReq := &ecs.DescribeVSwitchesRequest{
					RegionId:  tea.String(p.regionId),
					VSwitchId: tea.String(newVSwitchID),
				}
				checkRes, _ := p.client.DescribeVSwitches(checkReq)
				if checkRes != nil && checkRes.Body != nil && checkRes.Body.VSwitches != nil && len(checkRes.Body.VSwitches.VSwitch) > 0 {
					if *checkRes.Body.VSwitches.VSwitch[0].Status == "Available" {
						return newVSwitchID, instanceType, nil
					}
				}
			}
			return newVSwitchID, instanceType, nil
		}
	}

	return cfg.VSwitch, instanceType, nil
}

// findCompatibleImage 查找与指定实例规格兼容的公共 Ubuntu/Linux 镜像。
// 用于 ecs.e 等有严格镜像限制的经济型实例。
func (p *ECSProvider) findCompatibleImage(instanceType string) string {
	// 先尝试带 InstanceType 过滤查询
	imageId := p.searchPublicImage(instanceType)
	if imageId != "" {
		return imageId
	}
	// 不带 InstanceType 过滤再试一次（某些地域/规格不支持此过滤）
	return p.searchPublicImage("")
}

func (p *ECSProvider) searchPublicImage(instanceType string) string {
	req := &ecs.DescribeImagesRequest{
		RegionId:        tea.String(p.regionId),
		ImageOwnerAlias: tea.String("system"),
		OSType:          tea.String("linux"),
		Status:          tea.String("Available"),
		PageSize:        tea.Int32(100),
	}
	if instanceType != "" {
		req.InstanceType = tea.String(instanceType)
	}

	res, err := p.client.DescribeImages(req)
	if err != nil {
		log.Printf("[ECS] DescribeImages 查询失败 (instanceType=%s): %v", instanceType, err)
		return ""
	}
	if res.Body == nil || res.Body.Images == nil || len(res.Body.Images.Image) == 0 {
		log.Printf("[ECS] DescribeImages 无结果 (instanceType=%s, region=%s)", instanceType, p.regionId)
		return ""
	}

	log.Printf("[ECS] DescribeImages 返回 %d 个镜像 (instanceType=%s)", len(res.Body.Images.Image), instanceType)

	// 优先找 Ubuntu 22.04/20.04，其次 Alibaba Cloud Linux、Debian
	keywords := []string{"ubuntu_22", "ubuntu_20", "ubuntu", "alinux3", "alinux", "debian"}
	for _, kw := range keywords {
		for _, img := range res.Body.Images.Image {
			if img.ImageId == nil {
				continue
			}
			imgId := strings.ToLower(*img.ImageId)
			osName := ""
			if img.OSName != nil {
				osName = strings.ToLower(*img.OSName)
			}
			imgName := ""
			if img.ImageName != nil {
				imgName = strings.ToLower(*img.ImageName)
			}
			if strings.Contains(imgId, kw) || strings.Contains(osName, kw) || strings.Contains(imgName, kw) {
				log.Printf("[ECS] 找到兼容镜像: %s (name=%s, os=%s)", *img.ImageId, imgName, osName)
				return *img.ImageId
			}
		}
	}

	// 兜底：取第一个
	first := res.Body.Images.Image[0]
	if first.ImageId != nil {
		log.Printf("[ECS] 使用兜底镜像: %s", *first.ImageId)
		return *first.ImageId
	}
	return ""
}
