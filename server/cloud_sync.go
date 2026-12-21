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
// companyName：企业归因——非空时自动建企业并把同步的根域挂 scope（子域/IP
// 经根域 scope 自动归属；不传则回落现有 ICP/company_scope 归属链）。
func (s *Server) runAliyunSync(ctx context.Context, cred aliyunCred, regions []string, companyName string) (map[string]any, error) {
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

	// ①-b 企业归因准备：companyName 非空 → 建企业 + 根域挂 scope（子域/IP 自动归属）
	var companyID *int64
	companyScopeDomains := map[string]bool{}
	if companyName != "" && s.companyStore() != nil {
		cs := s.companyStore()
		cid, _, cerr := cs.UpsertCompany(companyName, "")
		if cerr != nil {
			warnings = append(warnings, "企业创建失败: "+cerr.Error())
		} else {
			companyID = &cid
			result["company_id"] = cid
			result["company_name"] = companyName
		}
	}

	// ② 每域解析记录 → subdomain 落库
	recordCount := 0
	for _, domain := range domains {
		// 根域本体（挂企业——explicit）
		var dreq = db.UpsertRootDomainReq{Domain: domain}
		if companyID != nil {
			// 根域先落库再补 scope（scope 挂上后 UpsertRootDomain 的 ICP 归属链会命中）
			if rid, uerr := as.UpsertRootDomain(dreq); uerr == nil && rid > 0 {
				ids = append(ids, rid)
			}
			if added, _, _, _ := s.companyStore().AddScope(*companyID, []string{domain}, "阿里云同步"); added > 0 {
				companyScopeDomains[domain] = true
			}
			// scope 挂上后重跑归属（根域自身也归属企业）
			if rid, uerr := as.UpsertRootDomain(dreq); uerr == nil && rid > 0 {
				ids = append(ids, rid)
			}
		} else {
			if rid, uerr := as.UpsertRootDomain(dreq); uerr == nil && rid > 0 {
				ids = append(ids, rid)
			}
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
			// 子域 Upsert：根域 scope 已挂 → resolveCompanyWithICP 命中企业（无需显式传）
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

	// ③ ECS 公网 IP → ip 资产（scope 内 IP 归属企业——非 scope 的走 ICP 链）
	instances, err := aliyunFetchECSIPs(ctx, cred, regions)
	if err != nil {
		warnings = append(warnings, "ECS: "+err.Error())
	}
	ipCount := 0
	for _, inst := range instances {
		for _, ip := range inst.PublicIP {
			ipCount++
			// scope 域名下的 IP 挂 scope（归属链闭环——域名→解析IP 桥接）
			if companyID != nil {
				if added, _, _, _ := s.companyStore().AddScope(*companyID, []string{ip}, "阿里云同步-ECS"); added > 0 {
					_ = added
				}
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
	result["updated"] = updated
	result["scope_domains"] = len(companyScopeDomains)
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return result, nil
}

// ---------- HTTP handler ----------

// handleCloudAliyunSync POST /api/assets/collect/cloud/aliyun
// body: {"credential_name": "aliyun-main", "regions": [...]}  —— 凭据名模式（vault 已有凭据）
//   或 {"access_key_id": "LTAI...", "access_key_secret": "...", "regions": [...]}  —— 直传模式
//   （直传 = 表单三字段直接提交：后端用完自动代存 vault——加密留存下次免填；
//    secret 为空时回落 vault 查找已存密钥——AK 预填/SK 留空的续用场景）
func (s *Server) handleCloudAliyunSync(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		// 凭据名模式
		CredentialName string `json:"credential_name"`
		// 直传模式（表单三字段）
		AccessKeyID     string   `json:"access_key_id"`
		AccessKeySecret string   `json:"access_key_secret"`
		Regions         []string `json:"regions"`
		// 企业归因（可选——传了自动建企业挂 scope；缺省回落 ICP/scope 归属链）
		CompanyName string `json:"company_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}

	// 凭据解析：三种形态（直传双字段 / 凭据名 / AK+vault 存密钥）
	cred := aliyunCred{AccessKeyID: strings.TrimSpace(req.AccessKeyID), AccessKeySecret: req.AccessKeySecret}
	vaultCredName := strings.TrimSpace(req.CredentialName)
	if cred.AccessKeyID != "" && cred.AccessKeySecret == "" {
		// AK 预填 + SK 留空 → 按命名约定查 vault（cloud-direct-<AK 前缀>）
		vaultCredName = "cloud-direct-" + cred.AccessKeyID
	}
	if cred.AccessKeyID == "" || cred.AccessKeySecret == "" {
		if vaultCredName == "" {
			writeErr(w, 400, "请填写 AccessKeyId 与 AccessKeySecret（或 credential_name）")
			return
		}
		pc, err := s.credentialByName(r.Context(), vaultCredName)
		if err != nil {
			writeErr(w, 404, "凭据不存在或读取失败: "+err.Error())
			return
		}
		if cred.AccessKeyID == "" {
			cred.AccessKeyID = pc.Username
		}
		if cred.AccessKeySecret == "" {
			cred.AccessKeySecret = pc.Secret
		}
	}
	if cred.AccessKeyID == "" || cred.AccessKeySecret == "" {
		writeErr(w, 400, "凭据不完整（AK/SK 均缺失）")
		return
	}

	// 直传模式：代存 vault（加密留存——幂等：存在即跳过，secret 更新需删除重建）
	if req.AccessKeySecret != "" {
		s.saveCloudCredIfAbsent(r.Context(), "cloud-direct-"+cred.AccessKeyID, "cloud_aliyun", cred.AccessKeyID, req.AccessKeySecret)
	}

	// 账本
	params, _ := json.Marshal(map[string]any{
		"mode":    "direct_form",
		"regions": req.Regions,
	})
	collID, _ := as.StartAssetCollection(r.Context(), "cloud_aliyun", actorName(r), params)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	result, err := s.runAliyunSync(ctx, cred, req.Regions, strings.TrimSpace(req.CompanyName))
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if collID > 0 {
		d, _ := result["discovered"].(int)
		u, _ := result["updated"].(int)
		_ = as.FinishAssetCollection(r.Context(), collID, d, u, nil)
	}
	writeJSON(w, 200, map[string]any{
		"collection_id": collID,
		"result":        result,
	})
}

// saveCloudCredIfAbsent 直传凭据代存（幂等——已存在跳过；加密 AES-256-GCM）。
func (s *Server) saveCloudCredIfAbsent(ctx context.Context, name, kind, username, secret string) {
	if _, err := s.m.pg.GetCredential(ctx, name); err == nil {
		return // 已存在（幂等——secret 更新走凭据管理页删除重建）
	}
	key, err := s.vaultKey()
	if err != nil {
		return // 加密不可用——静默跳过（本次同步不受影响）
	}
	sealed, err := encVaultSecret(key, []byte(secret))
	if err != nil {
		return
	}
	if _, err := s.m.pg.PutCredential(ctx, &db.Credential{
		Name: name, Kind: kind, Username: username, Secret: sealed,
		Notes: "云同步表单直传（自动代存）",
	}); err != nil {
		// 代存失败不阻塞同步（审计降级）
		_ = err
	}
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
