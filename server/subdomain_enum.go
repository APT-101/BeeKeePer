package server

// P1-通道② 子域枚举引擎（被动收集——确定性，零 LLM）。
// 设计：docs/架构（资产收集中心）·通道②。
//
// 三手段组合：
//   ① 证书透明日志（crt.sh JSON API）——历史签发记录（零凭据高覆盖）
//   ② DNS 字典爆破（内嵌常用子域前缀 × 并发查询）——补内部域
//   ③ 泛解析防护（随机子域预检——命中则该域标记 wildcard，爆破结果按记录值区分）
//
// 结果 → AssetStore.UpsertSubdomain 落库（管道终点复用）→
// linkHostAssets 自动连边 → enrich 可选异步补全。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// subdomainWords 常用子域前缀字典（首版 ~200 词条——P1 覆盖主流命名；
// 可迭代扩充：资产收集页后续支持自定义字典）。
var subdomainWords = []string{
	"www", "mail", "smtp", "pop", "imap", "webmail", "mx", "ns", "dns",
	"api", "gateway", "gw", "admin", "manage", "manager", "console",
	"portal", "sso", "auth", "login", "oauth", "id", "identity", "cas",
	"vpn", "proxy", "node", "relay", "hub", "gw1", "gw2",
	"test", "dev", "uat", "sit", "stage", "staging", "pre", "prod",
	"demo", "sandbox", "beta", "alpha", "gray", "canary",
	"internal", "intranet", "corp", "office", "oa", "erp", "crm",
	"git", "gitlab", "github", "svn", "jenkins", "ci", "cd", "build",
	"wiki", "docs", "confluence", "jira", "wiki2", "help", "support",
	"ftp", "sftp", "file", "files", "share", "nas", "backup", "bak",
	"db", "mysql", "redis", "cache", "mq", "rabbit", "kafka", "es",
	"monitor", "grafana", "prometheus", "kibana", "zabbix", "nagios",
	"log", "logs", "audit", "report", "bi", "stats", "metrics",
	"app", "h5", "m", "mobile", "wap", "ios", "android",
	"static", "cdn", "img", "images", "image", "assets", "res",
	"upload", "download", "dl", "files2", "storage", "oss", "s3",
	"shop", "mall", "pay", "payment", "trade", "order", "cart",
	"hr", "ehr", "resume", "recruit", "zap", "zapier", "n8n",
	"chat", "im", "msg", "message", "notify", "push", "sms",
	"search", "so", "find", "query", "index",
	"oa2", "eoffice", "seeyon", "weaver", "workflow",
	"ops", "deploy", "release", "kube", "k8s", "docker", "registry",
	"ai", "llm", "ml", "model", "train", "gpu",
}

// enumSubdomainResult 单个发现子域的结果。
type enumSubdomainResult struct {
	Subdomain   string `json:"subdomain"`
	RecordType  string `json:"record_type"` // A / CNAME
	RecordValue string `json:"record_value"`
	Source      string `json:"source"` // crtsh | dns_brute
}

// subdomainEnumReport 枚举运行报告。
type subdomainEnumReport struct {
	RootDomain    string                `json:"root_domain"`
	Wildcard      bool                  `json:"wildcard"`       // 泛解析域（爆破结果按记录值区分）
	WildcardValue string                `json:"wildcard_value"` // 泛解析的兜底 IP
	Discovered    []enumSubdomainResult `json:"discovered"`
	FromCRT       int                   `json:"from_ctrtsh"` // crt.sh 命中数
	FromBrute     int                   `json:"from_brute"`  // DNS 爆破命中数
	Errors        []string              `json:"errors,omitempty"`
}

// fetchCRTSubdomains ① 证书透明日志查询（crt.sh）。
// 超时退避：crt.sh 限流常见——30s 超时 + 单次重试；失败不致命（爆破兜底）。
func fetchCRTSubdomains(ctx context.Context, rootDomain string) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json&limit=5000", rootDomain)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NS5-AssetCollector/1.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// 重试一次（crt.sh 间歇限流）
		time.Sleep(2 * time.Second)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh HTTP %d", resp.StatusCode)
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		// name_value 可能含多行（SAN 域名）与通配符
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.Trim(strings.TrimSpace(name), ".")
			name = strings.TrimPrefix(name, "*.")
			if name == "" || !strings.HasSuffix(name, "."+rootDomain) || name == rootDomain {
				continue
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out, nil
}

// resolveSubdomains 并发 DNS 解析（A/CNAME 记录）。
// 返回有解析的子域 → 记录映射；并发度受限（防目标方感知——每次查询间隔控制）。
func resolveSubdomains(ctx context.Context, domains []string, workers int, qps time.Duration) map[string]enumSubdomainResult {
	if workers <= 0 || workers > 20 {
		workers = 10
	}
	type job struct{ idx, domain string }
	type done struct{ res enumSubdomainResult }
	jobs := make(chan job)
	results := make(chan done)
	var wg sync.WaitGroup
	// resolver：走系统 DNS（与 enrich 同源——容器/宿主的 per-link DNS）
	resolver := net.DefaultResolver
	ctx2, cancel := context.WithCancel(ctx)
	defer cancel()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx2.Err() != nil {
					return
				}
				// qps 控制：每次查询前等待（默认 100ms → ~10 QPS——低调不触发告警）
				time.Sleep(qps)
				addrs, err := resolver.LookupHost(ctx2, j.domain)
				if err != nil || len(addrs) == 0 {
					continue
				}
				// CNAME 优先展示（链路信息更有价值）
				recordType, value := "A", addrs[0]
				if cname, cerr := resolver.LookupCNAME(ctx2, j.domain); cerr == nil && cname != "" && cname != j.domain+"." {
					recordType, value = "CNAME", strings.TrimSuffix(cname, ".")
				}
				results <- done{res: enumSubdomainResult{
					Subdomain: j.domain, RecordType: recordType, RecordValue: value,
				}}
			}
		}()
	}
	out := map[string]enumSubdomainResult{}
	go func() {
		for r := range results {
			out[r.res.Subdomain] = r.res
		}
		wg.Wait()
		close(results)
	}()
	go func() {
		defer close(jobs)
		for _, d := range domains {
			jobs <- job{domain: d}
		}
	}()
	wg.Wait()
	// 等 results 消费完（goroutine 已 close）
	time.Sleep(100 * time.Millisecond)
	return out
}

// checkWildcard ③ 泛解析检测：随机子域有解析 = 泛解析域。
// 返回 (isWildcard, 兜底Value)——爆破阶段据此按记录值区分真假。
func checkWildcard(ctx context.Context, rootDomain string) (bool, string) {
	probe := fmt.Sprintf("ns5-wildcard-check-%d.%s", time.Now().UnixNano()%100000, rootDomain)
	addrs, err := net.DefaultResolver.LookupHost(ctx, probe)
	if err != nil || len(addrs) == 0 {
		return false, ""
	}
	return true, addrs[0]
}

// runSubdomainEnum 枚举主流程：crt.sh + 爆破 + 泛解析防护 → 报告。
// qps 每次查询间隔（默认 100ms）；brute 控制是否跑字典爆破。
func (s *Server) runSubdomainEnum(ctx context.Context, rootDomain string, brute bool) (*subdomainEnumReport, error) {
	rootDomain = strings.Trim(strings.TrimSpace(strings.ToLower(rootDomain)), ".")
	if rootDomain == "" || !strings.Contains(rootDomain, ".") {
		return nil, fmt.Errorf("无效根域：%q", rootDomain)
	}
	report := &subdomainEnumReport{RootDomain: rootDomain}

	// ① 被动多源聚合（subfinder 精髓——四源并行，单源失败不致命）：
	//    crt.sh（主源）+ hackertarget + rapiddns + alienvault OTX
	type srcResult struct {
		vals []string
		err  error
	}
	crtCh := make(chan srcResult, 1)
	htCh := make(chan srcResult, 1)
	htHintCh := make(chan map[string]string, 1)
	rdCh := make(chan srcResult, 1)
	otxCh := make(chan srcResult, 1)
	go func() {
		v, e := fetchCRTSubdomains(ctx, rootDomain)
		crtCh <- srcResult{vals: v, err: e}
	}()
	go func() {
		v, hints, e := fetchHackerTarget(ctx, rootDomain)
		htCh <- srcResult{vals: v, err: e}
		htHintCh <- hints
	}()
	go func() {
		v, e := fetchRapidDNS(ctx, rootDomain)
		rdCh <- srcResult{vals: v, err: e}
	}()
	go func() {
		v, e := fetchAlienVaultOTX(ctx, rootDomain)
		otxCh <- srcResult{vals: v, err: e}
	}()
	crtRes := <-crtCh
	htRes := <-htCh
	htHints := <-htHintCh
	rdRes := <-rdCh
	otxRes := <-otxCh

	if crtRes.err != nil {
		report.Errors = append(report.Errors, "crt.sh: "+crtRes.err.Error())
	}
	passiveNames := crtRes.vals
	passiveNames = append(passiveNames, htRes.vals...)
	passiveNames = append(passiveNames, rdRes.vals...)
	passiveNames = append(passiveNames, otxRes.vals...)
	report.FromCRT = len(passiveNames)
	if len(passiveNames) == 0 {
		report.Errors = append(report.Errors, "全部被动源无结果（crt.sh 限流常见）——DNS 爆破兜底")
	}

	// ③ 泛解析预检（爆破前）
	report.Wildcard, report.WildcardValue = checkWildcard(ctx, rootDomain)
	if report.Wildcard {
		report.Errors = append(report.Errors,
			fmt.Sprintf("检测到泛解析（*.%s → %s）——字典爆破结果将按记录值过滤兜底 IP", rootDomain, report.WildcardValue))
	}

	// ② DNS 爆破（被动源结果 + 字典候选统一验证——解析确认才算发现）
	candidates := map[string]bool{}
	for _, n := range passiveNames {
		candidates[n] = true // 被动源结果也要解析验证（历史记录可能已失效）
	}
	if brute {
		for _, w := range subdomainWords {
			candidates[w+"."+rootDomain] = true
		}
	}
	var toResolve []string
	for d := range candidates {
		toResolve = append(toResolve, d)
	}
	resolved := resolveSubdomains(ctx, toResolve, 10, 100*time.Millisecond)

	// 归并（被动源标注来源 passive；爆破来源按记录值过滤泛解析兜底）
	passiveSet := map[string]bool{}
	for _, n := range passiveNames {
		passiveSet[n] = true
	}
	// hackertarget 的 host→ip 提示可补充解析结果（它给的即权威解析）
	for host, ip := range htHints {
		if ip == "" {
			continue
		}
		if _, ok := resolved[host]; !ok {
			resolved[host] = enumSubdomainResult{
				Subdomain: host, RecordType: "A", RecordValue: ip,
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range resolved {
		if seen[r.Subdomain] {
			continue
		}
		// 泛解析过滤：A 记录值 == 兜底 IP 且来源非被动 → 大概率泛解析假阳性
		if report.Wildcard && r.RecordType == "A" && r.RecordValue == report.WildcardValue {
			if !passiveSet[r.Subdomain] {
				continue // 字典爆破命中但解析到兜底 IP——丢弃
			}
		}
		seen[r.Subdomain] = true
		r.Source = "passive"
		if !passiveSet[r.Subdomain] {
			r.Source = "dns_brute"
		}
		report.Discovered = append(report.Discovered, r)
	}
	// 排序（稳定输出）
	sort.Slice(report.Discovered, func(i, j int) bool {
		return report.Discovered[i].Subdomain < report.Discovered[j].Subdomain
	})
	report.FromBrute = len(report.Discovered) - countSource(report.Discovered, "passive")
	return report, nil
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func countSource(list []enumSubdomainResult, source string) int {
	n := 0
	for _, r := range list {
		if r.Source == source {
			n++
		}
	}
	return n
}
