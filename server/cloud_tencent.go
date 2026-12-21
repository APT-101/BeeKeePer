package server

// 腾讯云资产同步客户端（P3-通道①扩展——与阿里云同管道）。
// 纯 HTTP 签名（TC3-HMAC-SHA256），无 SDK 依赖。
//
// 数据源（只读）：
//   DNSPod（dnspod 产品）: DescribeDomainList → 根域列表
//                          DescribeRecordList → 解析记录（子域）
//   CVM: DescribeInstances → 公网 IP
//
// 签名（TC3 签名 V3）：
//   CanonicalRequest（POST JSON + content-type + canonical headers + signed headers）
//   → StringToSign（TC3 + timestamp + credential scope + hash(CanonicalRequest)）
//   → 派生密钥链 HMAC-SHA256（Date→Service→"tc3_request"）
//   → Authorization: TC3-HMAC-SHA256 Credential=... SignedHeaders=... Signature=...

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// tencentCred 腾讯云凭据。
type tencentCred struct {
	SecretID  string
	SecretKey string
}

// tencentCall TC3 签名调用（POST JSON——腾讯云标准形态）。
// service: "dnspod" | "cvm"；host: dnspod.api.qcloud.com | cvm.tencentcloudapi.com
func tencentCall(ctx context.Context, cred tencentCred, service, host, action, version string, payload any, region string) (json.RawMessage, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	date := time.Unix(ts, 0).UTC().Format("2006-01-02")

	// ① CanonicalRequest
	payloadHash := sha256hex(body)
	canonicalHeaders := fmt.Sprintf("content-type:application/json\nhost:%s\n", host)
	signedHeaders := "content-type;host"
	canonicalReq := strings.Join([]string{
		"POST", "/", "", canonicalHeaders, signedHeaders, payloadHash,
	}, "\n")

	// ② StringToSign
	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	strToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		fmt.Sprint(ts),
		credentialScope,
		sha256hex([]byte(canonicalReq)),
	}, "\n")

	// ③ 派生密钥链 + 签名
	sd := hmacSHA256([]byte("TC3"+cred.SecretKey), []byte(date))
	sd = hmacSHA256(sd, []byte(service))
	sd = hmacSHA256(sd, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256(sd, []byte(strToSign)))

	authorization := fmt.Sprintf(
		"TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cred.SecretID, credentialScope, signedHeaders, signature)

	url := fmt.Sprintf("https://%s", host)
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", authorization)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", version)
	if region != "" {
		req.Header.Set("X-TC-Region", region)
	}
	req.Header.Set("X-TC-Timestamp", fmt.Sprint(ts))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("腾讯云 %s HTTP %d: %s", action, resp.StatusCode, truncateStr(string(raw), 200))
	}
	// Response.Error 形态检查（腾讯云 200 也可能带业务错误）
	var env struct {
		Response struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	if jerr := json.Unmarshal(raw, &env); jerr == nil && env.Response.Error != nil {
		return nil, fmt.Errorf("腾讯云 %s: %s (%s)", action, env.Response.Error.Message, env.Response.Error.Code)
	}
	return raw, nil
}

// 辅助：sha256 hex / hmac-sha256。
func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// tencentFetchDomains DNSPod DescribeDomainList（根域——分页）。
func tencentFetchDomains(ctx context.Context, cred tencentCred) (domains []string, err error) {
	offset := 0
	const limit = 100
	for {
		raw, err := tencentCall(ctx, cred, "dnspod", "dnspod.api.qcloud.com",
			"DescribeDomainList", "2021-03-23",
			map[string]any{"Limit": limit, "Offset": offset}, "")
		if err != nil {
			return nil, err
		}
		var resp struct {
			Response struct {
				DomainList []struct {
					Name string `json:"Name"`
				} `json:"DomainList"`
				TotalCount int `json:"TotalCount"`
			} `json:"Response"`
		}
		if jerr := json.Unmarshal(raw, &resp); jerr != nil {
			return nil, jerr
		}
		for _, d := range resp.Response.DomainList {
			domains = append(domains, d.Name)
		}
		if offset+limit >= resp.Response.TotalCount {
			break
		}
		offset += limit
	}
	return domains, nil
}

// tencentFetchRecords DNSPod DescribeRecordList（单域解析记录——子域来源）。
func tencentFetchRecords(ctx context.Context, cred tencentCred, domain string) (records []aliyunRecord, err error) {
	offset := 0
	const limit = 500
	for {
		raw, err := tencentCall(ctx, cred, "dnspod", "dnspod.api.qcloud.com",
			"DescribeRecordList", "2021-03-23",
			map[string]any{"Domain": domain, "Limit": limit, "Offset": offset}, "")
		if err != nil {
			return nil, err
		}
		var resp struct {
			Response struct {
				RecordList []struct {
					Name  string `json:"Name"`  // 子域前缀（RR）
					Type  string `json:"Type"`  // A / CNAME
					Value string `json:"Value"`
				} `json:"RecordList"`
				RecordCountInfo struct {
					TotalCount int `json:"TotalCount"`
				} `json:"RecordCountInfo"`
			} `json:"Response"`
		}
		if jerr := json.Unmarshal(raw, &resp); jerr != nil {
			return nil, jerr
		}
		for _, r := range resp.Response.RecordList {
			full := r.Name + "." + domain
			if r.Name == "@" || r.Name == "" {
				full = domain
			}
			records = append(records, aliyunRecord{DomainName: full, Type: r.Type, Value: r.Value, RR: r.Name})
		}
		if offset+limit >= resp.Response.RecordCountInfo.TotalCount {
			break
		}
		offset += limit
	}
	return records, nil
}

// tencentFetchCVMIPs CVM DescribeInstances（Running + 公网 IP——多区域）。
func tencentFetchCVMIPs(ctx context.Context, cred tencentCred, regions []string) (instances []aliyunInstance, err error) {
	for _, region := range regions {
		page := 0
		const limit = 100
		for {
			raw, err := tencentCall(ctx, cred, "cvm", "cvm.tencentcloudapi.com",
				"DescribeInstances", "2017-03-12",
				map[string]any{
					"Limit": limit, "Offset": page * limit,
					"Filters": []map[string]any{{"Name": "instance-state", "Values": []string{"RUNNING"}}},
				}, region)
			if err != nil {
				return nil, fmt.Errorf("region %s: %w", region, err)
			}
			var resp struct {
				Response struct {
					InstanceSet []struct {
						InstanceName string `json:"InstanceName"`
						PublicIP     []string `json:"PublicIpAddresses"`
					} `json:"InstanceSet"`
					TotalCount int `json:"TotalCount"`
				} `json:"Response"`
			}
			if jerr := json.Unmarshal(raw, &resp); jerr != nil {
				return nil, jerr
			}
			for _, i := range resp.Response.InstanceSet {
				if len(i.PublicIP) > 0 {
					instances = append(instances, aliyunInstance{
						InstanceName: i.InstanceName,
						PublicIP:     i.PublicIP,
						Region:       region,
					})
				}
			}
			if (page+1)*limit >= resp.Response.TotalCount {
				break
			}
			page++
		}
	}
	return instances, nil
}

// sortStrings 辅助（保持 import 完整性——sort 未直接用则不引入）。
var _ = sort.Strings
