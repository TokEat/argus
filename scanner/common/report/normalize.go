package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/TokEat/argus/scanner/ddout"
	"github.com/TokEat/argus/scanner/structs"
	nucleiOutput "github.com/projectdiscovery/nuclei/v3/pkg/output"
)

func normalizeMessage(message structs.OutputMessage) reportItem {
	switch message.Type {
	case "IPAlive":
		return reportItem{Category: categoryAssets, Type: message.Type, TypeLabel: "存活主机", Endpoint: message.IP, IP: message.IP, Location: message.City, Details: message.AdditionalMsg}
	case "Path":
		return reportItem{Category: categoryOther, Type: message.Type, TypeLabel: "路径", Endpoint: message.IP, IP: message.IP, Details: joinDetails(message.AdditionalMsg, strings.Join(cleanValues(message.IPs), " -> "))}
	case "Topo":
		return reportItem{Category: categoryOther, Type: message.Type, TypeLabel: "拓扑", Endpoint: firstNonEmpty(message.AdditionalMsg, strings.Join(cleanValues(message.IPs), " -> ")), Details: message.AdditionalMsg}
	case "Domain", "DNS-SubFinder", "DNS-Brute", "CDN-Domain", "RealIP":
		return reportItem{Category: categoryAssets, Type: message.Type, TypeLabel: "域名", Endpoint: message.Domain, Location: message.City, Details: joinDetails(strings.Join(cleanValues(message.IPs), ", "), message.AdditionalMsg)}
	case "PortScan", "Protocol", "Nmap":
		port := servicePort(message)
		return reportItem{Category: categoryServices, Type: message.Type, TypeLabel: "开放端口", Endpoint: endpoint(message.IP, port), IP: message.IP, Port: port, Transport: ddout.ServiceTag(message.Transport, message.Protocol), Protocol: message.Protocol, Location: message.City, Details: message.AdditionalMsg}
	case "Web", "Domain-Bind":
		return reportItem{Category: categoryWeb, Type: message.Type, TypeLabel: typeLabel(message.Type), Endpoint: message.URI, Link: safeHTTPURL(message.URI), IP: message.IP, Port: message.Port, Status: message.Web.Status, Title: message.Web.Title, Certificate: strings.TrimSpace(message.Web.Cert), Location: message.City, Fingerprints: cleanValues(message.Finger), Details: message.AdditionalMsg}
	case "Finger", "Active-Finger":
		return reportItem{Category: categoryFingerprints, Type: message.Type, TypeLabel: typeLabel(message.Type), Endpoint: message.URI, Link: safeHTTPURL(message.URI), IP: message.IP, Port: message.Port, Status: message.Web.Status, Title: message.Web.Title, Location: message.City, Fingerprints: cleanValues(message.Finger), Details: message.AdditionalMsg}
	case "Nuclei":
		return normalizeNuclei(message)
	case "GoPoc":
		return normalizeGoPoc(message.GoPoc)
	default:
		return reportItem{Category: categoryOther, Type: message.Type, TypeLabel: typeLabel(message.Type), Endpoint: firstNonEmpty(message.URI, endpoint(message.IP, message.Port), message.Domain), Link: safeHTTPURL(message.URI), IP: message.IP, Port: message.Port, Protocol: message.Protocol, Status: message.Web.Status, Title: message.Web.Title, Location: message.City, Fingerprints: cleanValues(message.Finger), Details: joinDetails(strings.Join(cleanValues(message.IPs), ", "), message.AdditionalMsg, message.Show)}
	}
}

func normalizeNuclei(message structs.OutputMessage) reportItem {
	var event nucleiOutput.ResultEvent
	if err := json.Unmarshal([]byte(message.Nuclei), &event); err != nil {
		name, severity := nucleiFallback(message)
		view := &vulnerabilityView{
			Engine: "Nuclei", Name: name, TemplateID: name,
			Severity: severity, SeverityClass: severityClass(severity),
			Target: firstNonEmpty(message.URI, message.Show), Link: safeHTTPURL(message.URI),
			Description: "结构化 Nuclei 证据无法解析，以下为原始输出。",
			Metadata:    message.Nuclei,
		}
		return reportItem{Category: categoryVulnerabilities, Type: "Nuclei", TypeLabel: "Nuclei", Endpoint: view.Target, Link: view.Link, Vulnerability: view}
	}
	severity := strings.ToUpper(strings.TrimSpace(event.Info.SeverityHolder.Severity.String()))
	if severity == "" || severity == "UNKNOWN" {
		_, severity = nucleiFallback(message)
	}
	target := firstNonEmpty(event.Matched, event.URL, event.Host, message.URI)
	view := &vulnerabilityView{
		Engine: "Nuclei", Name: firstNonEmpty(event.Info.Name, event.TemplateID, "Nuclei finding"),
		TemplateID: event.TemplateID, Severity: severity, SeverityClass: severityClass(severity),
		Target: target, Link: safeHTTPURL(target), Description: event.Info.Description,
		Impact: event.Info.Impact, Remediation: event.Info.Remediation,
		Authors: event.Info.Authors.String(), Tags: event.Info.Tags.String(),
		Matcher: firstNonEmpty(event.MatcherName, event.ExtractorName), Additional: event.Error,
		Extracted: cleanValues(event.ExtractedResults),
	}
	if event.Info.Reference != nil {
		for _, reference := range event.Info.Reference.ToSlice() {
			if reference = strings.TrimSpace(reference); reference != "" {
				view.References = append(view.References, linkView{Label: reference, URL: safeHTTPURL(reference)})
			}
		}
	}
	metadata := make(map[string]any, 3)
	if len(event.Info.Metadata) > 0 {
		metadata["template"] = event.Info.Metadata
	}
	if len(event.Metadata) > 0 {
		metadata["result"] = event.Metadata
	}
	if event.Info.Classification != nil {
		metadata["classification"] = event.Info.Classification
	}
	if interaction := event.Interaction; interaction != nil {
		interactionMetadata := map[string]any{
			"protocol":       interaction.Protocol,
			"unique-id":      interaction.UniqueID,
			"full-id":        interaction.FullId,
			"q-type":         interaction.QType,
			"smtp-from":      interaction.SMTPFrom,
			"remote-address": interaction.RemoteAddress,
			"timestamp":      interaction.Timestamp.UTC().Format(time.RFC3339Nano),
		}
		if len(interaction.AsnInfo) > 0 {
			interactionMetadata["asn-info"] = interaction.AsnInfo
		}
		metadata["interaction"] = interactionMetadata
	}
	if len(metadata) > 0 {
		if encoded, err := marshalReadableJSON(metadata); err == nil {
			view.Metadata = encoded
		}
	}
	if len(event.Packet) > 0 {
		indexes := make([]int, 0, len(event.Packet))
		for index := range event.Packet {
			indexes = append(indexes, index)
		}
		sort.Ints(indexes)
		for sequence, index := range indexes {
			pair := event.Packet[index]
			view.Exchanges = append(view.Exchanges, exchangeView{Label: fmt.Sprintf("证据 %d", sequence+1), Request: pair.Request, Response: pair.Response})
		}
		if (event.Request != "" || event.Response != "") && !containsExchange(view.Exchanges, event.Request, event.Response) {
			view.Exchanges = append(view.Exchanges, exchangeView{Label: "主请求与响应", Request: event.Request, Response: event.Response})
		}
	} else if event.Request != "" || event.Response != "" {
		view.Exchanges = append(view.Exchanges, exchangeView{Label: "请求与响应", Request: event.Request, Response: event.Response})
	}
	if interaction := event.Interaction; interaction != nil && (interaction.RawRequest != "" || interaction.RawResponse != "") {
		if !containsExchange(view.Exchanges, interaction.RawRequest, interaction.RawResponse) {
			view.Exchanges = append(view.Exchanges, exchangeView{Label: "OAST interaction", Request: interaction.RawRequest, Response: interaction.RawResponse})
		}
	}
	if event.CURLCommand != "" {
		view.Exchanges = append(view.Exchanges, exchangeView{Label: "复现命令", Request: event.CURLCommand})
	}
	return reportItem{Category: categoryVulnerabilities, Type: "Nuclei", TypeLabel: "Nuclei", Endpoint: target, Link: view.Link, IP: event.IP, Port: event.Port, Protocol: event.Scheme, Vulnerability: view}
}

func marshalReadableJSON(value any) (string, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buffer.String(), "\n"), nil
}

func containsExchange(exchanges []exchangeView, request, response string) bool {
	for _, exchange := range exchanges {
		if exchange.Request == request && exchange.Response == response {
			return true
		}
	}
	return false
}

func normalizeGoPoc(result structs.GoPocsResultType) reportItem {
	severity := strings.ToUpper(strings.TrimSpace(result.Security))
	if severity == "" {
		severity = "UNKNOWN"
	}
	view := &vulnerabilityView{
		Engine: "GoPoc", Name: firstNonEmpty(result.PocName, "GoPoc finding"),
		TemplateID: result.PocName, Severity: severity, SeverityClass: severityClass(severity),
		Target: result.Target, Link: safeHTTPURL(result.Target), Description: result.Description,
		Additional: result.ShowMsg,
	}
	for index, exchange := range result.Exchanges {
		if exchange.Request == "" && exchange.Response == "" {
			continue
		}
		label := strings.TrimSpace(exchange.Label)
		if label == "" {
			label = fmt.Sprintf("GoPoc exchange %d", index+1)
		}
		if encoding := strings.TrimSpace(exchange.Encoding); encoding != "" {
			label += " · " + encoding
		}
		if !containsExchange(view.Exchanges, exchange.Request, exchange.Response) {
			view.Exchanges = append(view.Exchanges, exchangeView{Label: label, Request: exchange.Request, Response: exchange.Response})
		}
	}
	if (result.InfoLeft != "" || result.InfoRight != "") && !containsExchange(view.Exchanges, result.InfoLeft, result.InfoRight) {
		view.Exchanges = append(view.Exchanges, exchangeView{Label: "验证证据", Request: result.InfoLeft, Response: result.InfoRight})
	}
	return reportItem{Category: categoryVulnerabilities, Type: "GoPoc", TypeLabel: "GoPoc", Endpoint: result.Target, Link: view.Link, Details: result.ShowMsg, Vulnerability: view}
}

func (counts *Counts) add(item reportItem) {
	counts.Records++
	switch item.Category {
	case categoryAssets:
		counts.Assets++
	case categoryServices:
		counts.Services++
	case categoryWeb:
		counts.Web++
	case categoryFingerprints:
		counts.Fingerprints++
	case categoryVulnerabilities:
		counts.Vulnerabilities++
		severity := "UNKNOWN"
		if item.Vulnerability != nil {
			severity = strings.ToUpper(item.Vulnerability.Severity)
		}
		switch severity {
		case "CRITICAL":
			counts.Critical++
		case "HIGH":
			counts.High++
		case "MEDIUM":
			counts.Medium++
		case "LOW":
			counts.Low++
		case "INFO":
			counts.Info++
		default:
			counts.Unknown++
		}
	default:
		counts.Other++
	}
}

func typeLabel(value string) string {
	switch value {
	case "Web":
		return "Web 服务"
	case "Domain-Bind":
		return "域名绑定"
	case "Finger":
		return "被动指纹"
	case "Active-Finger":
		return "主动指纹"
	case "":
		return "其他"
	default:
		return value
	}
}

func nucleiFallback(message structs.OutputMessage) (string, string) {
	name := "Nuclei finding"
	severity := "UNKNOWN"
	text := strings.TrimSpace(message.Show)
	if strings.HasPrefix(text, "[") {
		if end := strings.Index(text, "]"); end > 1 {
			name = text[1:end]
			text = strings.TrimSpace(text[end+1:])
		}
		if strings.HasPrefix(text, "[") {
			if end := strings.Index(text, "]"); end > 1 {
				severity = strings.ToUpper(strings.TrimSpace(text[1:end]))
			}
		}
	}
	var minimal struct {
		TemplateID string `json:"template-id"`
		Severity   string `json:"severity"`
	}
	if json.Unmarshal([]byte(message.Nuclei), &minimal) == nil {
		name = firstNonEmpty(minimal.TemplateID, name)
		severity = strings.ToUpper(firstNonEmpty(minimal.Severity, severity))
	}
	return name, severity
}

func severityClass(value string) string {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICAL":
		return "severity-critical"
	case "HIGH":
		return "severity-high"
	case "MEDIUM":
		return "severity-medium"
	case "LOW":
		return "severity-low"
	case "INFO":
		return "severity-info"
	default:
		return "severity-unknown"
	}
}

func safeHTTPURL(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	return value
}

func servicePort(message structs.OutputMessage) string {
	return strings.TrimSuffix(strings.TrimSpace(message.Port), "/udp")
}

func endpoint(host, port string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return port
	}
	if port == "" {
		return host
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return net.JoinHostPort(host, port)
}

func cleanValues(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			seen[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(seen))
	for value := range seen {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func joinDetails(values ...string) string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return strings.Join(result, "\n")
}
