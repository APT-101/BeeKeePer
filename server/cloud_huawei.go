package server

// 华为云资产同步客户端（P3-通道①扩展——与阿里云/腾讯云同管道）。
// 纯 HTTP 签名（HWS AK/SK——X-Security-Token 签名链），无 SDK 依赖。
//
// 数据源（只读）：
//   DNS 服务（dns 服务产品）: ListPublicZones → 公网 Zone（根域）
//                             ListRecordSetsByZone → 解析记录（子域）
//   ECS: ListServersDetails → 公网 IP（EIP/SysIdx）
//
// 签名（华为云 API 签名——HMAC-SHA256 签名密钥派生）：
//   SigningKey = HexEncode(HMAC-SHA256(SK, Date))（ISO 日期 yyyymmdd）
//   CanonicalRequest（方法/URI/查询排序/headers 排序/signed headers/载荷 SHA256）
//   StringToSign = "SDK-HMAC-SHA256\n" + Timestamp + "\n" + CanonicalRequest
//   Authorization: SDK-HMAC-SHA256 Access=AK, SignedHeaders=..., Signature=HexHMAC(SigningKey, StringToSign)

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// huaweiCred 华为云凭据。
type huaweiCred struct {
	AccessKey string
	SecretKey string
}

// huaweiCall HWS 签名调用（GET 形态——DNS/ECS List 接口标准）。
// host: dns.myhuaweicloud.com | ecs.myhuaweicloud.com（区域变体传全 host）
func huaweiCall(ctx context.Context, cred huaweiCred, host, path string, query url.Values) (json.RawMessage, error) {
	if query == nil {
		query = url.Values{}
	}
	// 排序查询串（canonical）
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qParts []string
	for _, k := range keys {
		for _, v := range query[k] {
			qParts = append(qParts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	canonicalQuery := strings.Join(qParts, "&")

	ts := time.Now().UTC().Format("20060102T150405Z")
	date := ts[:8]

	// CanonicalRequest（GET 无 body）
	contentHash := sha256hex([]byte(""))
	canonicalHeaders := fmt.Sprintf("content-type:application/json\nhost:%s\nx-sdk-date:%s\n", host, ts)
	signedHeaders := "content-type;host;x-sdk-date"
	canonicalURI := path
	canonicalReq := strings.Join([]string{
		"GET", canonicalURI, canonicalQuery, canonicalHeaders, signedHeaders, contentHash,
	}, "\n")

	// SigningKey + StringToSign
	signingKey := hex.EncodeToString(hmacSHA256([]byte(cred.SecretKey), []byte(date)))
	strToSign := "SDK-HMAC-SHA256\n" + ts + "\n" + canonicalReq
	signature := hex.EncodeToString(hmacSHA256([]byte(signingKey), []byte(strToSign)))

	authorization := fmt.Sprintf(
		"SDK-HMAC-SHA256 Access=%s, SignedHeaders=%s, Signature=%s",
		cred.AccessKey, signedHeaders, signature)

	reqURL := fmt.Sprintf("https://%s%s", host, path)
	if canonicalQuery != "" {
		reqURL += "?" + canonicalQuery
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sdk-Date", ts)
	req.Header.Set("Authorization", authorization)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("华为云 %s HTTP %d: %s", path, resp.StatusCode, truncateStr(string(raw), 200))
	}
	return raw, nil
}

// huaweiFetchZones ListPublicZones（公网根域——分页）。
func huaweiFetchZones(ctx context.Context, cred huaweiCred) (domains []string, err error) {
	offset := 0
	const limit = 100
	for {
		q := url.Values{}
		q.Set("limit", fmt.Sprint(limit))
		q.Set("offset", fmt.Sprint(offset))
		q.Set("search_mode", "equal")
		raw, err := huaweiCall(ctx, cred, "dns.myhuaweicloud.com", "/v2/zones", q)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Zones []struct {
				Name string `json:"name"` // "example.com."
			} `json:"zones"`
			Metadata struct {
				TotalCount int `json:"total_count"`
			} `json:"metadata"`
		}
		if jerr := json.Unmarshal(raw, &resp); jerr != nil {
			return nil, jerr
		}
		for _, z := range resp.Zones {
			name := strings.TrimSuffix(z.Name, ".")
			domains = append(domains, name)
		}
		if offset+limit >= resp.Metadata.TotalCount {
			break
		}
		offset += limit
	}
	return domains, nil
}

// huaweiFetchRecords ListRecordSetsByZone（单 Zone 解析——zone id 先查）。
func huaweiFetchRecords(ctx context.Context, cred huaweiCred, domain string) (records []aliyunRecord, err error) {
	// ① zone id（name 精确查）
	q := url.Values{}
	q.Set("name", domain)
	q.Set("search_mode", "equal")
	q.Set("limit", "1")
	raw, err := huaweiCall(ctx, cred, "dns.myhuaweicloud.com", "/v2/zones", q)
	if err != nil {
		return nil, err
	}
	var zoneResp struct {
		Zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"zones"`
	}
	if jerr := json.Unmarshal(raw, &zoneResp); jerr != nil || len(zoneResp.Zones) == 0 {
		return nil, fmt.Errorf("zone %s 未找到", domain)
	}
	zoneID := zoneResp.Zones[0].ID

	// ② recordsets 分页
	offset := 0
	const limit = 500
	for {
		rq := url.Values{}
		rq.Set("limit", fmt.Sprint(limit))
		rq.Set("offset", fmt.Sprint(offset))
		raw, err := huaweiCall(ctx, cred, "dns.myhuaweicloud.com", "/v2/zones/"+zoneID+"/recordsets", rq)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Recordsets []struct {
				Name   string   `json:"name"`   // "www.example.com."
				Type    string   `json:"type"`  // A / CNAME
				Records []string `json:"records"`
			} `json:"recordsets"`
			Metadata struct {
				TotalCount int `json:"total_count"`
			} `json:"metadata"`
		}
		if jerr := json.Unmarshal(raw, &resp); jerr != nil {
			return nil, jerr
		}
		for _, rs := range resp.Recordsets {
			name := strings.TrimSuffix(rs.Name, ".")
			// 华为云 recordset name 是全名（www.example.com）——根域行跳过
			if name == domain {
				continue
			}
			for _, v := range rs.Records {
				rr := strings.TrimSuffix(name, "."+domain)
				records = append(records, aliyunRecord{DomainName: name, Type: rs.Type, Value: v, RR: rr})
			}
		}
		if offset+limit >= resp.Metadata.TotalCount {
			break
		}
		offset += limit
	}
	return records, nil
}

// huaweiFetchECSIPs ListServersDetails（ECS 公网 IP——区域端点）。
func huaweiFetchECSIPs(ctx context.Context, cred huaweiCred, regions []string) (instances []aliyunInstance, err error) {
	for _, region := range regions {
		host := fmt.Sprintf("ecs.%s.myhuaweicloud.com", region)
		page := 1
		for {
			q := url.Values{}
			q.Set("limit", "100")
			if page > 1 {
				q.Set("offset", fmt.Sprint((page-1)*100))
			}
			raw, err := huaweiCall(ctx, cred, host, "/v1/{project_id}/cloudservers/detail", q)
			if err != nil {
				// 区域端点需要 project_id 的形态在部分区域不同——记录警告跳过
				return nil, fmt.Errorf("region %s: %w", region, err)
			}
			var resp struct {
				Servers []struct {
					Name string `json:"name"`
					Addresses map[string][]struct {
						Addr    string `json:"addr"`
						OSEXTIPStype string `json:"OS-EXT-IPS:type"` // fixed | floating
					} `json:"addresses"`
				} `json:"servers"`
				TotalCount int `json:"total_count"`
			}
			if jerr := json.Unmarshal(raw, &resp); jerr != nil {
				return nil, jerr
			}
			for _, s := range resp.Servers {
				for _, nets := range s.Addresses {
					for _, a := range nets {
						if a.OSEXTIPStype == "floating" { // 公网浮动 IP
							instances = append(instances, aliyunInstance{
								InstanceName: s.Name, PublicIP: []string{a.Addr}, Region: region,
							})
						}
					}
				}
			}
			if page*100 >= resp.TotalCount {
				break
			}
			page++
		}
	}
	return instances, nil
}
