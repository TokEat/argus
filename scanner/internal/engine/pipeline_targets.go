package engine

import (
	"net"
	"strconv"
	"strings"

	"github.com/TokEat/argus/scanner/internal/scanner/portscan"
	"github.com/TokEat/argus/scanner/internal/scanner/web"
	"github.com/TokEat/argus/scanner/utils"
	"github.com/projectdiscovery/gologger"
)

func mergeProductHits(dst map[string][]string, src map[string][]string) map[string][]string {
	if dst == nil {
		dst = make(map[string][]string)
	}
	for target, fingers := range src {
		existing := dst[target]
		for _, finger := range fingers {
			if utils.GetItemInArray(existing, finger) == -1 {
				existing = append(existing, finger)
			}
		}
		if len(existing) > 0 {
			dst[target] = existing
		}
	}
	return dst
}

func buildDirProbeURLs(aliveURLs []string, dirDB map[string][]string) []string {
	checkURLs := make([]string, 0, len(aliveURLs)*len(dirDB))
	for rawPath := range dirDB {
		path := strings.TrimSpace(rawPath)
		if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
			continue
		}
		for _, rawBaseURL := range aliveURLs {
			baseURL := strings.TrimSpace(rawBaseURL)
			if baseURL == "" {
				continue
			}
			checkURLs = append(checkURLs, strings.TrimRight(baseURL, "/")+path)
		}
	}
	return utils.RemoveDuplicateElement(checkURLs)
}

// probeDomainsForHost returns the domains bound to an IPv4 hostPort according
// to the CDN-classification IP→domain mapping. Domain-form probing keeps web
// assets in the imported domain shape; it is disabled by NoDomainProbe and
// never applies to non-IPv4 endpoints such as direct domain:port inputs.
func probeDomainsForHost(ctx *ScanContext, cfg Config, hostPort string) []string {
	if ctx == nil || cfg.NoDomainProbe {
		return nil
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil || !utils.IsIPv4(host) {
		return nil
	}
	ctx.IPDomainMapLock.Lock()
	defer ctx.IPDomainMapLock.Unlock()
	if len(ctx.IPDomainMap[host]) == 0 {
		return nil
	}
	return utils.RemoveDuplicateElement(append([]string(nil), ctx.IPDomainMap[host]...))
}

// buildHTTPProbeURLs turns protocol-identified host:port services into HTTP
// probe targets. An open ip:port with bound domains is probed only as
// scheme://domain:port so the resolved IP form never duplicates the request;
// unbound hosts keep the legacy scheme://ip:port form.
func buildHTTPProbeURLs(ctx *ScanContext, cfg Config, ipPortMap map[string]string) []string {
	var urls []string
	for hostPort, service := range ipPortMap {
		domains := probeDomainsForHost(ctx, cfg, hostPort)
		if len(domains) > 0 {
			if _, port, portErr := net.SplitHostPort(hostPort); portErr == nil {
				for _, domain := range domains {
					urls = append(urls, web.ProbeURLs(domain+":"+port, service)...)
				}
				continue
			}
		}
		urls = append(urls, web.ProbeURLs(hostPort, service)...)
	}
	return urls
}

// filterDomainIPs 决定哪些「域名解析 IP」进入存活探测与端口扫描：
//   - NoResolvedIPScan=true：完全跳过（域名仅按 域名:端口 形式盲探）；
//   - AllowLocalAreaDomain=false（默认）：跳过私网/回环地址，避免把
//     解析到内网的域名当作扫描目标；开启后才纳入扫描。
func filterDomainIPs(ips []string, cfg Config) []string {
	if cfg.NoResolvedIPScan {
		return nil
	}
	var out []string
	for _, raw := range ips {
		if !cfg.AllowLocalAreaDomain && utils.IsLocalIP(raw) {
			continue
		}
		out = append(out, raw)
	}
	return out
}

// buildDomainProbeURLs turns domain-classified targets into domain-form
// HTTP(S) probe targets. These domains skip IP port scanning (CDN domains by
// policy, other domains when NoResolvedIPScan is set), so the candidate ports
// follow the task's configured scan ports (cfg.Ports) — the same set an IP
// target would have its open ports discovered from — parsed with the same
// rules as the TCP port scanner (portscan.ParsePort). TLS-typical ports get
// an https:// attempt, the rest http://, so each port is probed exactly once.
func buildDomainProbeURLs(cfg Config, domains []string) []string {
	ports := portscan.ParsePort(cfg.Ports)
	if len(ports) == 0 || len(domains) == 0 {
		return nil
	}
	var urls []string
	for _, rawDomain := range domains {
		domain := strings.TrimSpace(rawDomain)
		if domain == "" {
			continue
		}
		for _, port := range ports {
			portStr := strconv.Itoa(port)
			service := "http"
			if web.TLSLikelyPort(portStr) {
				service = "https"
			}
			urls = append(urls, web.ProbeURLs(domain+":"+portStr, service)...)
		}
	}
	return urls
}

// cdnHostSet lowercases CDN-classified domains into a hostname lookup set
// used by the web runtime to tag emitted assets as "cdn".
func cdnHostSet(domains []string) map[string]struct{} {
	if len(domains) == 0 {
		return nil
	}
	hosts := make(map[string]struct{}, len(domains))
	for _, rawDomain := range domains {
		domain := strings.ToLower(strings.TrimSpace(rawDomain))
		if domain == "" {
			continue
		}
		hosts[domain] = struct{}{}
	}
	return hosts
}

// suppressSafedogTargets drops fingerprint targets whose resolved host served
// a Safedog interstitial page. Domain-form rootURLs do not contain the
// resolved IP, so matching combines substring checks against entity.IP with a
// URLMap reverse lookup keyed by URLEntity.IP.
func suppressSafedogTargets(ctx *ScanContext, resultMap map[string][]string) {
	targetsByIP := make(map[string][]string)
	for rootURL, entity := range currentPipelineURLMap(ctx) {
		if entity.IP == "" {
			continue
		}
		targetsByIP[entity.IP] = append(targetsByIP[entity.IP], rootURL)
	}
	for _, entity := range currentPipelineURLMap(ctx) {
		for _, path := range entity.WebPaths {
			title := strings.ToLower(path.Title)
			if !strings.Contains(title, "当前网络访问异常") && !strings.Contains(title, "请验证是否真人访问") {
				continue
			}
			for target := range resultMap {
				if strings.Contains(target, entity.IP) || utils.GetItemInArray(targetsByIP[entity.IP], target) != -1 {
					delete(resultMap, target)
					gologger.AuditTimeLogger("[WAF] %s 标题 Safedog → 跳过 Nuclei", target)
				}
			}
		}
	}
}
