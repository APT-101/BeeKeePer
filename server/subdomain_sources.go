package server

// 被动多源聚合（subfinder 精髓的免费源子集）——crt.sh 冗余兜底。
// 免费无 key：hackertarget / rapiddns / crt.sh（主源）。
// 每源独立超时与降级——单源失败不影响整体。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// fetchHackerTarget hackertarget API（https://api.hackertarget.com/hostsearch/?q=domain）
// 返回 host,ip 行——免费限频（每天数十次/源 IP）。
func fetchHackerTarget(ctx context.Context, rootDomain string) (names []string, resolveHints map[string]string, err error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", rootDomain)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "NS5-AssetCollector/1.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("hackertarget HTTP %d", resp.StatusCode)
	}
	resolveHints = map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		parts := strings.Split(strings.TrimSpace(line), ",")
		if len(parts) >= 2 && strings.Contains(parts[0], ".") {
			host := strings.Trim(strings.TrimSpace(parts[0]), ".")
			if host == rootDomain || strings.HasSuffix(host, "."+rootDomain) {
				names = append(names, host)
				resolveHints[host] = strings.TrimSpace(parts[1])
			}
		}
	}
	return names, resolveHints, nil
}

// fetchRapidDNS rapiddns.io（https://rapiddns.io/subdomain/domain?full=1）
// HTML 表格——正则提取域名列。免费无 key。
var rapidDNSDomainRe = regexp.MustCompile(`<td>([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+)</td>`)

func fetchRapidDNS(ctx context.Context, rootDomain string) (names []string, err error) {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	url := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", rootDomain)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; NS5-AssetCollector/1.0)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rapiddns HTTP %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	for _, m := range rapidDNSDomainRe.FindAllStringSubmatch(string(body), -1) {
		host := m[1]
		if host != rootDomain && strings.HasSuffix(host, "."+rootDomain) {
			names = append(names, host)
		}
	}
	return names, nil
}

// fetchAlienVaultOTX passive DNS（https://otx.alienvault.com/api/v1/indicators/domain/<d>/passive_dns）
// 免费 API（无 key 可低频用）。JSON：passive_dns[].hostname。
func fetchAlienVaultOTX(ctx context.Context, rootDomain string) (names []string, err error) {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns?limit=500", rootDomain)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NS5-AssetCollector/1.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("otx HTTP %d", resp.StatusCode)
	}
	var out struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if jerr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); jerr != nil {
		return nil, jerr
	}
	seen := map[string]bool{}
	for _, e := range out.PassiveDNS {
		h := strings.Trim(strings.TrimSpace(e.Hostname), ".")
		if h != "" && (h == rootDomain || strings.HasSuffix(h, "."+rootDomain)) && !seen[h] {
			seen[h] = true
			names = append(names, h)
		}
	}
	return names, nil
}
