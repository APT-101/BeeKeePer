package server

// P2-通道① 云平台资产同步——阿里云（纯 HTTP RPC 签名，无 SDK 依赖）。
// 设计：docs/资产收集中心架构 ·通道①。
//
// 数据源（只读 API——最小权限 RAM）：
//   DescribeDomains            → 域名列表（云解析托管的根域）
//   DescribeDomainRecords     → 每根域的解析记录（子域 + 记录值）→ subdomain 资产
//   DescribeInstances (ECS)   → 公网 IP 实例 → ip 资产
//   DescribeLoadBalancers(SLB)→ 负载均衡公网 IP → ip 资产（绑域名）
//
// 阿里云 RPC 签名（V1 HMAC-SHA1——RPC API 通用）：
//   CanonicalizedQueryString（参数按 key 排序 URL 编码拼接）+ 派生 StringToSign
//   → Authorization: ACS AccessKeyId:Signature
// 凭据：credential_vault（kind=cloud_aliyun——username=AccessKeyId secret=AccessKeySecret）。

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	aliyunDNSHost   = "https://alidns.aliyuncs.com"
	aliyunECSHost   = "https://ecs.aliyuncs.com"
	aliyunSLBHost   = "https://slb.aliyuncs.com"
	aliyunAPIVer    = "2015-01-09"
	aliyunECSVer    = "2014-05-26"
	aliyunSLBVer    = "2014-05-15"
)

// aliyunCred 阿里云凭据。
type aliyunCred struct {
	AccessKeyID     string
	AccessKeySecret string
}

// aliyunSignV1 RPC V1 签名（HMAC-SHA1）。
func aliyunSignV1(method, canonicalQuery, secret string) string {
	// percentEncode：RFC3986（+ → %20，* → %2A，~ 保留）
	stringToSign := method + "&" + percentEncode("/") + "&" + percentEncode(canonicalQuery)
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// percentEncode 阿里云要求的 URL 编码形态。
func percentEncode(s string) string {
	s = url.QueryEscape(s)
	s = strings.ReplaceAll(s, "+", "%20")
	s = strings.ReplaceAll(s, "*", "%2A")
	s = strings.ReplaceAll(s, "%7E", "~")
	return s
}

// aliyunCallRPC 执行一次已签名 RPC 调用（返回 JSON body）。
func aliyunCallRPC(ctx context.Context, cred aliyunCred, host, action, apiVersion string, extra map[string]string) (json.RawMessage, error) {
	params := map[string]string{
		"Action":           action,
		"Format":           "JSON",
		"Version":          apiVersion,
		"AccessKeyId":      cred.AccessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   fmt.Sprintf("ns5-%d", time.Now().UnixNano()),
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	for k, v := range extra {
		params[k] = v
	}
	// CanonicalizedQueryString：key 排序 + percentEncode 拼接
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		pairs = append(pairs, percentEncode(k)+"="+percentEncode(params[k]))
	}
	canonicalQuery := strings.Join(pairs, "&")
	signature := aliyunSignV1("GET", canonicalQuery, cred.AccessKeySecret)

	reqURL := host + "/?" + canonicalQuery + "&Signature=" + percentEncode(signature)
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NS5-AssetCollector/1.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("阿里云 %s HTTP %d: %s", action, resp.StatusCode, truncateStr(string(body), 200))
	}
	return body, nil
}

// aliyunFetchDomains 域名列表（DescribeDomains——分页）。
func aliyunFetchDomains(ctx context.Context, cred aliyunCred) (domains []string, err error) {
	page := 1
	for {
		body, err := aliyunCallRPC(ctx, cred, aliyunDNSHost, "DescribeDomains", aliyunAPIVer,
			map[string]string{"PageNumber": fmt.Sprint(page), "PageSize": "100"})
		if err != nil {
			return nil, err
		}
		var resp struct {
			Domains struct {
				Domain []struct {
					DomainName string `json:"DomainName"`
				} `json:"Domain"`
				TotalCount int `json:"TotalCount"`
			} `json:"Domains"`
		}
		if jerr := json.Unmarshal(body, &resp); jerr != nil {
			return nil, jerr
		}
		for _, d := range resp.Domains.Domain {
			domains = append(domains, d.DomainName)
		}
		if page*100 >= resp.Domains.TotalCount {
			break
		}
		page++
	}
	return domains, nil
}

// aliyunFetchDomainRecords 单域解析记录（DescribeDomainRecords——子域来源）。
type aliyunRecord struct {
	DomainName string // 完整记录名（RR.DomainName）
	Type       string // A / CNAME / MX …
	Value      string
	RR         string // 主机记录前缀
}

func aliyunFetchDomainRecords(ctx context.Context, cred aliyunCred, domain string) (records []aliyunRecord, err error) {
	page := 1
	for {
		body, err := aliyunCallRPC(ctx, cred, aliyunDNSHost, "DescribeDomainRecords", aliyunAPIVer,
			map[string]string{"DomainName": domain, "PageNumber": fmt.Sprint(page), "PageSize": "500"})
		if err != nil {
			return nil, err
		}
		var resp struct {
			DomainRecords struct {
				Record []struct {
					RR         string `json:"RR"`
					Type       string `json:"Type"`
					Value      string `json:"Value"`
					DomainName string `json:"DomainName"`
				} `json:"Record"`
				TotalCount int `json:"TotalCount"`
			} `json:"DomainRecords"`
		}
		if jerr := json.Unmarshal(body, &resp); jerr != nil {
			return nil, jerr
		}
		for _, r := range resp.DomainRecords.Record {
			full := r.RR + "." + r.DomainName
			if r.RR == "@" {
				full = r.DomainName
			}
			records = append(records, aliyunRecord{DomainName: full, Type: r.Type, Value: r.Value, RR: r.RR})
		}
		if page*500 >= resp.DomainRecords.TotalCount {
			break
		}
		page++
	}
	return records, nil
}

// aliyunFetchECSIPs ECS 公网 IP（DescribeInstances——Running + 公网）。
type aliyunInstance struct {
	InstanceName string
	PublicIP     []string
	Region       string
}

func aliyunFetchECSIPs(ctx context.Context, cred aliyunCred, regions []string) (instances []aliyunInstance, err error) {
	for _, region := range regions {
		page := 1
		for {
			body, err := aliyunCallRPC(ctx, cred, aliyunECSHost, "DescribeInstances", aliyunECSVer,
				map[string]string{"RegionId": region, "PageNumber": fmt.Sprint(page), "PageSize": "100", "Status": "Running"})
			if err != nil {
				return nil, fmt.Errorf("region %s: %w", region, err)
			}
			var resp struct {
				Instances struct {
					Instance []struct {
						InstanceName string   `json:"InstanceName"`
						PublicIP     struct {
							IPAddress []string `json:"IpAddress"`
						} `json:"PublicIpAddress"`
					} `json:"Instance"`
					TotalCount int `json:"TotalCount"`
				} `json:"Instances"`
			}
			if jerr := json.Unmarshal(body, &resp); jerr != nil {
				return nil, jerr
			}
			for _, i := range resp.Instances.Instance {
				if len(i.PublicIP.IPAddress) > 0 {
					instances = append(instances, aliyunInstance{
						InstanceName: i.InstanceName,
						PublicIP:     i.PublicIP.IPAddress,
						Region:       region,
					})
				}
			}
			if page*100 >= resp.Instances.TotalCount {
				break
			}
			page++
		}
	}
	return instances, nil
}

// truncateStr 辅助（错误信息截断）。
func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
