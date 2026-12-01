# 技术审计法：敏感数据 / 文件操作 / SSRF / 反序列化 / 业务逻辑

## 敏感数据审计法

1. **硬编码**：`code_scan_secret` 结果逐条确认（有效凭据 vs 测试占位符 vs 已删除的 key）；
   额外人工搜：`.env` 提交进仓库、`config` 文件里的连接串、注释里的密码、Dockerfile ENV。
2. **加密误用**：MD5/SHA1 存密码、ECB 模式、固定 IV、`Math.random` 生成 token/key、
   自研加密。正确基准：bcrypt/argon2/scrypt 存密码；AES-GCM 加密；CSPRNG 生成随机。
3. **日志与响应泄露**：密码/token/身份证号 打进 logcat/logger；API 响应返回 password 字段
   或整行用户记录（`to_dict` 未做字段过滤）。

## 文件操作审计法

1. **路径穿越**：sink（`open`/`os.path.join`/`File(path)`/`send_file`）的路径参数来自用户输入；
   防护检查：`os.path.abspath` 后 startswith 校验（注意 symlink 绕过）、`secure_filename`。
2. **任意文件上传**：扩展名白名单 vs 黑名单；Content-Type 校验可伪造；
   上传目录可执行（.php/.jsp 落在 webroot）；双扩展名（x.php.jpg）。
3. **任意文件下载/删除**：下载接口的 path 参数；删除接口未限制目录。

## SSRF / URL 审计法

1. **sink**：`requests.get(user_url)`/`urllib`/`HttpClient.send`/`curl_exec`/`fetch`。
2. **防护绕过**（有防护时逐条测）：
   - 域名白名单 → DNS rebinding / 子域名接管 / `@` 符号绕过（`http://trusted@evil`）
   - 内网 IP 黑名单 → 十进制 IP / IPv6 / `0.0.0.0` / `169.254.169.254` 云元数据
   - 重定向跟随（`allow_redirects=True`）→ 跳到内网
3. **云元数据是高价值目标**：`169.254.169.254/latest/meta-data`。

## 反序列化审计法

1. **入口**：`pickle.loads`/`yaml.load(非 safe)`/`ObjectInputStream`/`JSON.parse` 进 eval/
   `unserialize`（PHP）/`eval(json)`。
2. **gadget 可达性**：classpath 里有利用链（commons-collections 等）→ critical；无 → 仍标 high。

## 业务逻辑审计法（纯人工，无扫描器）

1. **支付/金额**：金额/数量从客户端提交而非服务端计算；负数/0/超小数；
   优惠券叠加/重复使用；并发竞态（同一请求重放）。
2. **流程跳跃**：多步流程直接跳到最后一步（参数里带 step/state 可改）。
3. **限流与重放**：敏感操作无幂等键，重放生效。
4. **时间与竞态**：TOCTOU（先检查后使用，检查与使用之间有窗口）。

## 产出要求

逻辑类漏洞 severity 偏保守（业务影响大才 high）；detail 写清业务场景与利用条件。
