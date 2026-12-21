package server

// 腾讯云/华为云同步编排（P3-通道①扩展——runAliyunSync 同款结构）。
// 凭据复用 vault kind（cloud_tencent / 新增 cloud_huawei），直传模式同阿里云。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// runTencentSync 腾讯云同步（结构对齐 runAliyunSync）。
func (s *Server) runTencentSync(ctx context.Context, cred tencentCred, regions []string, companyName string) (map[string]any, error) {
	as := s.assetStore()
	if as == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	if len(regions) == 0 {
		regions = []string{"ap-guangzhou", "ap-shanghai", "ap-beijing", "ap-shenzhen"}
	}
	result := map[string]any{"domains": 0, "records": 0, "public_ips": 0, "assets_upserted": 0, "regions": regions}
	discovered := 0
	ids := []int64{}
	var warnings []string

	// 企业归因
	var companyID *int64
	if companyName != "" && s.companyStore() != nil {
		cid, _, cerr := s.companyStore().UpsertCompany(companyName, "")
		if cerr == nil {
			companyID = &cid
			result["company_id"] = cid
			result["company_name"] = companyName
		}
	}

	// ① 根域列表
	domains, err := tencentFetchDomains(ctx, cred)
	if err != nil {
		return nil, fmt.Errorf("拉取域名列表失败: %w", err)
	}
	result["domains"] = len(domains)

	// ② 每域记录 → subdomain
	recordCount := 0
	for _, domain := range domains {
		if rid, uerr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); uerr == nil && rid > 0 {
			ids = append(ids, rid)
		}
		if companyID != nil {
			if added, _, _, _ := s.companyStore().AddScope(*companyID, []string{domain}, "腾讯云同步"); added > 0 {
				if rid, uerr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); uerr == nil && rid > 0 {
					ids = append(ids, rid)
				}
			}
		}
		records, rerr := tencentFetchRecords(ctx, cred, domain)
		if rerr != nil {
			warnings = append(warnings, domain+": "+rerr.Error())
			continue
		}
		for _, r := range records {
			if r.Type != "A" && r.Type != "CNAME" {
				continue
			}
			if r.RR == "@" || r.RR == "" {
				continue
			}
			recordCount++
			id, uerr := as.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain: r.DomainName, RecordType: r.Type, RecordValue: []string{r.Value},
			})
			if uerr != nil {
				continue
			}
			ids = append(ids, id)
			discovered++
		}
	}
	result["records"] = recordCount

	// ③ CVM 公网 IP
	instances, err := tencentFetchCVMIPs(ctx, cred, regions)
	if err != nil {
		warnings = append(warnings, "CVM: "+err.Error())
	}
	ipCount := 0
	for _, inst := range instances {
		for _, ip := range inst.PublicIP {
			ipCount++
			if companyID != nil {
				s.companyStore().AddScope(*companyID, []string{ip}, "腾讯云同步-CVM")
			}
			if id, uerr := as.UpsertIP(db.UpsertIPReq{IP: ip}); uerr == nil && id > 0 {
				ids = append(ids, id)
				discovered++
			}
		}
	}
	result["public_ips"] = ipCount
	result["assets_upserted"] = len(ids)
	result["discovered"] = discovered
	result["updated"] = 0
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return result, nil
}

// runHuaweiSync 华为云同步（结构对齐——zone→recordsets→ECS）。
func (s *Server) runHuaweiSync(ctx context.Context, cred huaweiCred, regions []string, companyName string) (map[string]any, error) {
	as := s.assetStore()
	if as == nil {
		return nil, fmt.Errorf("数据库不可用")
	}
	if len(regions) == 0 {
		regions = []string{"cn-north-4", "cn-east-3", "cn-south-1", "cn-east-2"}
	}
	result := map[string]any{"domains": 0, "records": 0, "public_ips": 0, "assets_upserted": 0, "regions": regions}
	discovered := 0
	ids := []int64{}
	var warnings []string

	var companyID *int64
	if companyName != "" && s.companyStore() != nil {
		cid, _, cerr := s.companyStore().UpsertCompany(companyName, "")
		if cerr == nil {
			companyID = &cid
			result["company_id"] = cid
			result["company_name"] = companyName
		}
	}

	// ① 公网 Zone 列表
	domains, err := huaweiFetchZones(ctx, cred)
	if err != nil {
		return nil, fmt.Errorf("拉取 Zone 列表失败: %w", err)
	}
	result["domains"] = len(domains)

	// ② 每 zone recordsets → subdomain
	recordCount := 0
	for _, domain := range domains {
		if rid, uerr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); uerr == nil && rid > 0 {
			ids = append(ids, rid)
		}
		if companyID != nil {
			if added, _, _, _ := s.companyStore().AddScope(*companyID, []string{domain}, "华为云同步"); added > 0 {
				if rid, uerr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); uerr == nil && rid > 0 {
					ids = append(ids, rid)
				}
			}
		}
		records, rerr := huaweiFetchRecords(ctx, cred, domain)
		if rerr != nil {
			warnings = append(warnings, domain+": "+rerr.Error())
			continue
		}
		for _, r := range records {
			if r.Type != "A" && r.Type != "CNAME" {
				continue
			}
			recordCount++
			id, uerr := as.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain: r.DomainName, RecordType: r.Type, RecordValue: []string{r.Value},
			})
			if uerr != nil {
				continue
			}
			ids = append(ids, id)
			discovered++
		}
	}
	result["records"] = recordCount

	// ③ ECS 公网浮动 IP
	instances, err := huaweiFetchECSIPs(ctx, cred, regions)
	if err != nil {
		warnings = append(warnings, "ECS: "+err.Error())
	}
	ipCount := 0
	for _, inst := range instances {
		for _, ip := range inst.PublicIP {
			ipCount++
			if companyID != nil {
				s.companyStore().AddScope(*companyID, []string{ip}, "华为云同步-ECS")
			}
			if id, uerr := as.UpsertIP(db.UpsertIPReq{IP: ip}); uerr == nil && id > 0 {
				ids = append(ids, id)
				discovered++
			}
		}
	}
	result["public_ips"] = ipCount
	result["assets_upserted"] = len(ids)
	result["discovered"] = discovered
	result["updated"] = 0
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return result, nil
}

// ---------- HTTP handlers（直传模式对齐阿里云——统一 /cloud/{platform}）----------

// handleCloudTencentSync POST /api/assets/collect/cloud/tencent
func (s *Server) handleCloudTencentSync(w http.ResponseWriter, r *http.Request) {
	s.handleCloudPlatform(w, r, "tencent")
}

// handleCloudHuaweiSync POST /api/assets/collect/cloud/huawei
func (s *Server) handleCloudHuaweiSync(w http.ResponseWriter, r *http.Request) {
	s.handleCloudPlatform(w, r, "huawei")
}

// handleCloudPlatform 云平台同步统一入口（阿里/腾讯/华为——直传+凭据名双模式）。
func (s *Server) handleCloudPlatform(w http.ResponseWriter, r *http.Request, platform string) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		CredentialName  string   `json:"credential_name"`
		AccessKeyID     string   `json:"access_key_id"`
		AccessKeySecret string   `json:"access_key_secret"`
		Regions         []string `json:"regions"`
		CompanyName     string   `json:"company_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}

	// 凭据解析（直传/凭据名/SK 留空回落——三平台统一）
	ak := strings.TrimSpace(req.AccessKeyID)
	sk := req.AccessKeySecret
	credName := strings.TrimSpace(req.CredentialName)
	if ak != "" && sk == "" {
		credName = "cloud-direct-" + ak
	}
	if ak == "" || sk == "" {
		if credName == "" {
			writeErr(w, 400, "请填写 AccessKeyId 与 AccessKeySecret（或 credential_name）")
			return
		}
		pc, err := s.credentialByName(r.Context(), credName)
		if err != nil {
			writeErr(w, 404, "凭据不存在或读取失败: "+err.Error())
			return
		}
		if ak == "" {
			ak = pc.Username
		}
		if sk == "" {
			sk = pc.Secret
		}
	}
	if ak == "" || sk == "" {
		writeErr(w, 400, "凭据不完整（AK/SK 均缺失）")
		return
	}

	// 直传代存（cloud_tencent / cloud_huawei kind）
	vaultKind := "cloud_" + platform
	if req.AccessKeySecret != "" {
		s.saveCloudCredIfAbsent(r.Context(), "cloud-direct-"+ak, vaultKind, ak, req.AccessKeySecret)
	}

	params, _ := json.Marshal(map[string]any{"mode": "direct_form", "platform": platform, "regions": req.Regions})
	collID, _ := as.StartAssetCollection(r.Context(), "cloud_"+platform, actorName(r), params)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	var result map[string]any
	var err error
	switch platform {
	case "tencent":
		result, err = s.runTencentSync(ctx, tencentCred{SecretID: ak, SecretKey: sk}, req.Regions, strings.TrimSpace(req.CompanyName))
	case "huawei":
		result, err = s.runHuaweiSync(ctx, huaweiCred{AccessKey: ak, SecretKey: sk}, req.Regions, strings.TrimSpace(req.CompanyName))
	default:
		writeErr(w, 400, "未知平台: "+platform)
		return
	}
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if collID > 0 {
		d, _ := result["discovered"].(int)
		u, _ := result["updated"].(int)
		_ = as.FinishAssetCollection(r.Context(), collID, d, u, nil)
	}
	writeJSON(w, 200, map[string]any{"collection_id": collID, "result": result})
}
