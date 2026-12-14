# 技术审计法：访问控制（IDOR / 越权矩阵）与认证会话

扫描器对这两类几乎全盲——**纯人工审计层**，是 AI 审计的核心价值区。

## IDOR / 越权审计法

1. **枚举所有带资源 ID 的接口**：路由表里 grep `/:\w+`（路径参数）与 body 里的 `id/user_id/order_id/account_id/file_id/doc_id`。
2. **对每个接口回答三个问题**：
   - 取资源时 WHERE 条件是否绑定了**当前会话用户**（`WHERE id=? AND owner_id=session.user`）？
   - 还是不带 owner 条件、仅凭 id 直取（`WHERE id=?`）→ IDOR 实锤点。
   - 写操作（update/delete）是否同样校验归属？
3. **权限角色矩阵**：路由 → 需要的角色（admin/user/anonymous）列表化；找：应属 admin 的路由未挂中间件、中间件注册顺序错误（先路由后鉴权）、角色检查在 handler 内部但可被参数绕过。
4. **框架陷阱**：
   - 路由注册顺序（通配路由吞掉鉴权路由）。
   - `@login_required` 装饰器漏标。
   - GraphQL resolver 缺字段级鉴权。
   - ORM 关联对象直取（`user.orders.find(id)` vs `Order.find(id)`）。

## 认证 / 会话审计法

1. **登录逻辑**：查询用户后再比对密码 vs SQL 拼接比对；密码比对用恒等比较还是 `hmac.compareDigest`；**用户不存在与密码错误的返回差异**（用户枚举）。
2. **JWT**：`alg` 是否可被 header 指定（none/HS256-RS256 混淆）；签名校验是否真的执行；`exp` 是否校验；secret 是否硬编码/弱。
3. **会话**：登录后 session id 是否轮换（会话固定）；登出是否销毁服务端会话；cookie 的 HttpOnly/Secure/SameSite。
4. **密码重置**：token 是否可预测（时间戳/用户 id）；重置接口是否验证 token 与用户的绑定（拿 A 的 token 重置 B）。
5. **注册/敏感操作**：是否有验证码/限流；手机号/邮箱未验证即可占用。

## authz_matrix 确定性差分工具（首选原语）

越权审计的**首选原语**是 authz_matrix 工具（确定性差分，非 LLM 目测）：同一请求以每个身份（role_a 主凭据头 / role_b 第二账号 / anonymous 匿名）确定性回放，比较响应差分——低权身份得到与授权者同等成功的响应即为越权实锤。差分判定由响应确定性得出（状态码 + 长度比 0.85-1.18 + 哈希），LLM 只做编排（选目标、供凭据、解读登记）。

使用流程：
1. 对带对象 id 的资源接口调用 authz_matrix（url/method/role_a_headers[/role_b_headers]）。
2. verdict 显示越权实锤 → report_finding（vulnclass=bola/broken-access-control，差分表作 evidence）。
3. update_finding set_state=confirmed 理由='authz_matrix 确定性差分'——差分即实锤，无需层三再验。
4. POST/PUT/PATCH 回放会真的执行动作（最多 3 次）——状态变更类接口慎用或用 GET 等价端点。

## 产出要求

越权类 finding 必须给出：接口路径、缺失的校验代码位置（file:line）、
利用步骤（"登录普通用户 → GET /api/orders/123 → 返回他人订单"）。
authz_matrix 差分实锤的 finding 附差分表（三身份×状态码×判定）。
有阶段三时附动态验证响应。
