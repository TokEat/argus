package api

import (
	"net"

	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/shared/proto/go/scanpolicy"
)

type invalidTarget struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

func classifyTargets(targets []string, mode taskTargetMode) (valid []string, invalid []invalidTarget, summary taskTargetSummary) {
	summary = taskTargetSummary{Mode: string(mode), Total: len(targets)}
	for _, target := range targets {
		switch detectDirectTargetType(target) {
		case "ip":
			summary.IPs++
		case "ip_port":
			summary.IPPorts++
		case "cidr":
			summary.CIDRs++
		case "ip_range":
			summary.IPRanges++
		case "domain":
			summary.Domains++
		case "domain_port":
			summary.DomainPorts++
		case "url":
			summary.URLs++
		default:
			invalid = append(invalid, invalidTarget{Target: target, Reason: "无法识别的目标格式"})
			continue
		}
		valid = append(valid, target)
	}
	return valid, invalid, summary
}

func detectDirectTargetType(input string) string {
	switch {
	case isIPv6(input):
		return ""
	case isIPv4(input):
		return "ip"
	case isIPRange(input):
		return "ip_range"
	case isCIDR(input):
		return "cidr"
	case isIPPort(input):
		return "ip_port"
	case isDomainPort(input):
		return "domain_port"
	case isDomain(input):
		return "domain"
	case isURL(input):
		return "url"
	default:
		return ""
	}
}

func isIPv4(str string) bool {
	for i := 0; i < len(str); i++ {
		if str[i] == '.' {
			return net.ParseIP(str) != nil
		}
	}
	return false
}

func isIPv6(str string) bool {
	for i := 0; i < len(str); i++ {
		if str[i] == ':' {
			return net.ParseIP(str) != nil
		}
	}
	return false
}

func isCIDR(str string) bool {
	_, _, err := net.ParseCIDR(str)
	return err == nil
}

func isIPPort(str string) bool {
	if !strings.Contains(str, ":") {
		return false
	}
	parts := strings.Split(str, ":")
	if len(parts) != 2 {
		return false
	}
	return isIPv4(parts[0]) && isPort(parts[1])
}

func isPort(str string) bool {
	port, err := strconv.Atoi(str)
	return err == nil && port > 0 && port < 65536
}

var (
	domainRootString = `[a-z]{2,5}`
	domainRegx       = regexp.MustCompile(`^([a-zA-Z0-9][-a-zA-Z0-9]{0,62}(?:\.[a-zA-Z0-9][-a-zA-Z0-9]{0,62})*\.(?:` + domainRootString + `))$`)
	urlDomainRegx    = regexp.MustCompile(`^([a-zA-Z0-9][-_a-zA-Z0-9]{0,62}(?:\.[a-zA-Z0-9][-_a-zA-Z0-9]{0,62})*\.(?:` + domainRootString + `))$`)
)

func stringContainsCTLByte(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < ' ' || b == 0x7f {
			return true
		}
	}
	return false
}

func isDomain(str string) bool {
	if stringContainsCTLByte(str) {
		return false
	}
	return domainRegx.MatchString(str)
}

func isDomainPort(str string) bool {
	parts := strings.Split(str, ":")
	if len(parts) != 2 {
		return false
	}
	return isDomain(parts[0]) && isPort(parts[1])
}

func isIPRange(str string) bool {
	parts := strings.Split(str, "-")
	return len(parts) == 2 && isIPv4(strings.TrimSpace(parts[0])) && isIPv4(strings.TrimSpace(parts[1]))
}

func isProtocol(str string) bool {
	ok, _ := regexp.MatchString("^[-a-z0-9A-Z]{1,20}$", str)
	return ok
}

func isNetloc(str string) bool {
	return isDomain(str) || isIPv4(str)
}

func isNetlocPort(str string) bool {
	parts := strings.Split(str, ":")
	if len(parts) != 2 {
		return false
	}
	return isNetloc(parts[0]) && isPort(parts[1])
}

func isHostPath(str string) bool {
	index := strings.Index(str, "/")
	if index == -1 {
		return false
	}
	host := str[:index]
	if strings.Contains(host, ":") {
		return isNetlocPort(host)
	}
	return isNetloc(host)
}

func isURLDomain(str string) bool {
	if stringContainsCTLByte(str) {
		return false
	}
	return urlDomainRegx.MatchString(str)
}

func isURLNetloc(str string) bool {
	if str == "" || strings.Contains(str, "@") {
		return false
	}
	if isNetloc(str) || isURLDomain(str) {
		return true
	}
	parts := strings.Split(str, ":")
	if len(parts) != 2 {
		return false
	}
	return (isIPv4(parts[0]) || isURLDomain(parts[0])) && isPort(parts[1])
}

func isURL(str string) bool {
	if stringContainsCTLByte(str) {
		return false
	}
	index := strings.Index(str, "://")
	if index == -1 {
		return false
	}
	protocol := str[:index]
	if !isProtocol(protocol) {
		return false
	}
	rest := str[index+3:]
	if slash := strings.Index(rest, "/"); slash >= 0 {
		rest = rest[:slash]
	}
	return isURLNetloc(rest)
}

// ============================================================================
// 批次聚合工具函数
//
// 激进档默认批大小：
//   - URL/Domain 类：32
//   - IP/CIDR/IPRange/IP:Port 类：64
//   - OSINT 查询：32
// ============================================================================

// targetBatchGroup 表示同一类型目标的一个批次
type targetBatchGroup struct {
	TargetType   string   // 目标类型标识 (ip, url, domain, osint, ...)
	SelectorJSON string   // 标签路由选择器 JSON
	Targets      []string // 该批次内的目标列表
}

// batchSizeForTargetType 按每类目标的扫描开销返回批大小（越重的类型批越小），
// 让每批在超时内跑完、避免因批过大超时后反复二分拆分重试。
func batchSizeForTargetType(targetType string) int {
	switch targetType {
	case "url":
		return 50 // http_probe + dir_brute + gopoc 爆破
	case "domain":
		return 50 // 子域枚举 + CDN + web，最重
	case "domain_port":
		return 200 // 指定 host:port，无子域枚举
	case "ip":
		return 50 // 端口扫描 + 协议识别 + gopoc 爆破，占用很大
	case "ip_port":
		return 200 // 直接协议识别 + web
	case "cidr", "ip_range":
		return 2 // 每条下游展开成几百个 IP（/24≈256），批要极小
	default:
		// osint, unknown 等：osint 为搜索查询数，每条又炸出大量主机
		return 100
	}
}

// selectorForTargetType 返回给定目标类型对应的节点选择器 JSON
func selectorForTargetType(targetType string) string {
	switch targetType {
	case "url":
		return `{"target_type": "url"}`
	case "ip", "cidr", "ip_range", "ip_port":
		return `{"target_type": "ip"}`
	case "domain", "domain_port":
		return `{"target_type": "domain"}`
	case "osint":
		return `{"target_type": "osint"}`
	default:
		return "{}"
	}
}

// groupAndBatchTargets 将目标按类型分组后切批，返回 targetBatchGroup 列表
// 对于 direct 模式：按 detectDirectTargetType 分组
// Task targets are always direct scan targets. Provider queries are Server-only.
func groupAndBatchTargets(targets []string, targetMode taskTargetMode) []targetBatchGroup {
	// Direct 模式：按目标类型分组
	grouped := make(map[string][]string) // targetType -> targets
	groupOrder := make([]string, 0)      // 保持稳定顺序
	for _, target := range targets {
		typ := detectDirectTargetType(target)
		if typ == "" {
			typ = "unknown"
		}
		if _, exists := grouped[typ]; !exists {
			groupOrder = append(groupOrder, typ)
		}
		grouped[typ] = append(grouped[typ], target)
	}

	var batches []targetBatchGroup
	for _, typ := range groupOrder {
		selectorJSON := selectorForTargetType(typ)
		batches = append(batches, batchTargetsOfType(grouped[typ], typ, selectorJSON)...)
	}
	return batches
}

// batchTargetsOfType 将同一类型的目标按批大小切分
func batchTargetsOfType(targets []string, targetType, selectorJSON string) []targetBatchGroup {
	batchSize := batchSizeForTargetType(targetType)
	chunks := chunkSlice(targets, batchSize)
	batches := make([]targetBatchGroup, 0, len(chunks))
	for _, chunk := range chunks {
		batches = append(batches, targetBatchGroup{
			TargetType:   targetType,
			SelectorJSON: selectorJSON,
			Targets:      chunk,
		})
	}
	return batches
}

// chunkSlice 将字符串切片按指定大小切分
func chunkSlice(items []string, size int) [][]string {
	if size <= 0 {
		size = 1
	}
	var chunks [][]string
	for i := 0; i < len(items); i += size {
		end := i + size
		if end > len(items) {
			end = len(items)
		}
		chunks = append(chunks, items[i:end])
	}
	return chunks
}

// dispatchFreeSlots sums max(0, Capacity-RunningTasks) over alive,
// selector-matching agents. It bounds how finely controller-push fan-out
// subdivides targets so the push uses the currently-free capacity instead of
// emitting a couple of oversized batches.
func dispatchFreeSlots(rules db.AgentSelectorRules) int {
	var nodes []db.Node
	if err := db.DB.Where("status = ?", "Alive").Find(&nodes).Error; err != nil {
		return 0
	}
	nowMilli := time.Now().UnixMilli()
	free := 0
	for i := range nodes {
		n := &nodes[i]
		if nowMilli-n.LastBeat >= dispatchLivenessWindowMillis {
			continue
		}
		matched, _ := db.NodeMatchesSelectorRules(nil, rules, n.Tags)
		if !matched {
			continue
		}
		if slot := n.Capacity - n.RunningTasks; slot > 0 {
			free += slot
		}
	}
	return free
}

// groupAndBatchTargetsForDispatch wraps the pure groupAndBatchTargets with
// controller-push fan-out: when the effective strategy is controller_push and
// free agent slots exist, each type's targets are re-chunked to roughly
// ceil(n/freeSlots) so the push fans out across alive agents. The legacy
// agent-claim path (or no free slots) returns the pure grouping unchanged.
// Coverage reuse keys on per-target WorkKey at claim time, so re-chunking
// never changes scan content identity.
func groupAndBatchTargetsForDispatch(targets []string, targetMode taskTargetMode, strategy scanpolicy.DispatchStrategy, freeSlots int) []targetBatchGroup {
	base := groupAndBatchTargets(targets, targetMode)
	if strategy != scanpolicy.DispatchStrategyControllerPush || freeSlots <= 0 {
		return base
	}
	countByType := make(map[string]int)
	for _, t := range targets {
		typ := detectDirectTargetType(t)
		if typ == "" {
			typ = "unknown"
		}
		countByType[typ]++
	}
	out := make([]targetBatchGroup, 0, len(base))
	for _, g := range base {
		size := batchSizeForTargetType(g.TargetType)
		if n := countByType[g.TargetType]; n > 0 {
			if chunk := (n + freeSlots - 1) / freeSlots; chunk < size {
				size = chunk
			}
		}
		if size < 1 {
			size = 1
		}
		for _, chunk := range chunkSlice(g.Targets, size) {
			out = append(out, targetBatchGroup{
				TargetType:   g.TargetType,
				SelectorJSON: g.SelectorJSON,
				Targets:      chunk,
			})
		}
	}
	return out
}

// batchProfile 描述一次聚合操作的批次概况
type batchProfile struct {
	TotalTargets  int            `json:"total_targets"`
	TotalBatches  int            `json:"total_batches"`
	BatchesByType map[string]int `json:"batches_by_type"` // targetType -> batch count
	BatchSize     map[string]int `json:"batch_size"`      // targetType -> configured batch size
}
