package server

// P2-通道① 云平台同步——同步编排层（aliyun 客户端 → assets 落库）。
// 流程：凭据（vault 取 cloud_aliyun）→ 域名+记录+IP 拉取 → Upsert 落库 → 账本。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// runAliyunSync 阿里云资产同步主流程。
// regions：ECS 查询区域（默认华东：cn-hangzhou cn-shanghai cn-shenzhen cn-beijing）。
func (s *Server) runAliyunSync(ctx context.Context, cred aliyunCred, regions []string) (map[string]any, error) {
	as := s.assetStore()
	if as == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	if len(regions) == 0 {
		regions = []string{"cn-hangzhou", "cn-shanghai", "cn-beijing", "cn-shenzhen"}
	}
	result := map[string]any{
		"domains": 0, "records": 0, "public_ips": 0,
		"assets_upserted": 0, "regions": regions,
	}
	discovered, updated := 0, 0
	ids := []int64{}
	var warnings []string

	// ① 域名列表（根域）
	domains, err := aliyunFetchDomains(ctx, cred)
	if err != nil {
		return nil, fmt.Errorf("拉取域名列表失败: %w", err)
	}
	result["domains"] = len(domains)

	// ② 每域解析记录 → subdomain 落库
	recordCount := 0
	for _, domain := range domains {
		// 根域本体
		if rid, uerr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); uerr == nil && rid > 0 {
			ids = append(ids, rid)
		}
		records, rerr := aliyunFetchDomainRecords(ctx, cred, domain)
		if rerr != nil {
			warnings = append(warnings, domain+": "+rerr.Error())
			continue
		}
		for _, r := range records {
			// 只登记可解析类型（A/CNAME——MX/TXT 等资产价值低）
			if r.Type != "A" && r.Type != "CNAME" {
				continue
			}
			if r.RR == "@" {
				continue // 根域已登记
			}
			recordCount++
			id, uerr := as.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain:      r.DomainName,
				RecordType:  r.Type,
				RecordValue: []string{r.Value},
			})
			if uerr != nil {
				continue
			}
			ids = append(ids, id)
			discovered++
		}
	}
	result["records"] = recordCount

	// ③ ECS 公网 IP → ip 资产
	instances, err := aliyunFetchECSIPs(ctx, cred, regions)
	if err != nil {
		warnings = append(warnings, "ECS: "+err.Error())
	}
	ipCount := 0
	for _, inst := range instances {
		for _, ip := range inst.PublicIP {
			ipCount++
			if id, uerr := as.UpsertIP(db.UpsertIPReq{IP: ip}); uerr == nil && id > 0 {
				ids = append(ids, id)
				discovered++
			}
		}
	}
	result["public_ips"] = ipCount
	result["assets_upserted"] = len(ids)
	result["discovered"] = discovered
	result["updated"] = updated
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return result, nil
}

// ---------- HTTP handler ----------

// handleCloudAliyunSync POST /api/assets/collect/cloud/aliyun
// body: {"credential_name": "aliyun-main", "regions": ["cn-hangzhou"]}
// 凭据从 vault 取（kind=cloud_aliyun——username=AK secret=SK）。
func (s *Server) handleCloudAliyunSync(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		CredentialName string   `json:"credential_name"`
		Regions        []string `json:"regions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(req.CredentialName) == "" {
		writeErr(w, 400, "credential_name 不能为空（先在凭据库创建 cloud_aliyun 类型的凭据——用户名=AccessKeyId，密钥=AccessKeySecret）")
		return
	}

	// 凭据取用（vault 解密——复用现有通道）
	credVal, err := s.credentialByName(r.Context(), req.CredentialName)
	if err != nil {
		writeErr(w, 404, "凭据不存在或读取失败: "+err.Error())
		return
	}
	cred := aliyunCred{AccessKeyID: credVal.Username, AccessKeySecret: credVal.Secret}

	// 账本
	params, _ := json.Marshal(map[string]any{
		"credential_name": req.CredentialName,
		"regions":         req.Regions,
	})
	collID, _ := as.StartAssetCollection(r.Context(), "cloud_aliyun", actorName(r), params)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	result, err := s.runAliyunSync(ctx, cred, req.Regions)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if ids, ok := result["assets_upserted"].(int); ok && collID > 0 {
		_ = as.FinishAssetCollection(r.Context(), collID, result["discovered"].(int), result["updated"].(int), nil)
		_ = ids
	}
	writeJSON(w, 200, map[string]any{
		"collection_id": collID,
		"result":        result,
	})
}

// credentialByName 凭据名 → 解密凭据（vault 解密通道的服务层复用——
// 与 toolGetCredential 同源：pg.GetCredential + vaultKey + decVaultSecret）。
type plainCredential struct {
	Username string
	Secret   string
}

func (s *Server) credentialByName(ctx context.Context, name string) (*plainCredential, error) {
	c, err := s.m.pg.GetCredential(ctx, name)
	if err != nil {
		return nil, err
	}
	key, kerr := s.vaultKey()
	if kerr != nil {
		return nil, kerr
	}
	secret, derr := decVaultSecret(key, c.Secret)
	if derr != nil {
		return nil, derr
	}
	return &plainCredential{Username: c.Username, Secret: string(secret)}, nil
}
