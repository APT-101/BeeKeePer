# 技术审计法：注入类（SQL / 命令 / 模板 / 表达式）

对扫描器报的注入线索做 source→sink 确认，并独立追踪扫描器漏掉的注入点。

## SQL 注入确认清单

1. **sink 定位**：搜索 `query(`/`execute(`/`raw(`/`f"SELECT`/`+ " WHERE`/字符串拼接进 ORM 的 `raw` 通道。
2. **source 反向追踪**：sink 的 SQL 语句参数是否直接引用 HTTP 输入（`request.args`/`req.query`/`@RequestParam`/`c.QueryParam`/JSON body 字段）。
3. **防护检查**（有防护=误报，剔除）：
   - 参数化查询（`?`/`$1`/ORM 绑定参数）——确认用户输入不在表名/列名/ORDER BY 里（这些通常不走参数化）。
   - ORM 层：GORM `Where("x = ?", v)` 安全，`Where(fmt.Sprintf(...))` 不安全。
4. **变形确认**：ORDER BY/GROUP BY/LIMIT 子句注入（参数化不覆盖）——这是最高频的漏报点。
5. 二阶注入：payload 先入库，另一处读出后未防护直接使用。

## 命令注入确认清单

1. **sink**：`os.system`/`subprocess(shell=True)`/`exec`/`Runtime.exec`/`child_process.exec`（注意 exec vs execFile：exec 走 shell）/反引号。
2. **source**：文件名/参数/环境变量/headers 进入命令字符串。
3. **防护**：白名单校验（`re.fullmatch('[a-z0-9-]+')`）= 安全；黑名单/`shlex.quote` 遗漏 = 可绕。
4. **变形**：`subprocess.run([...], shell=False)` 安全；`|`、`;`、`$()` 进入单字符串命令不安全。

## 模板/表达式注入（SSTI）

1. **sink**：`render_template_string`/`Template(...).render`/`Velocity.evaluate`/`SpelExpressionParser`/`freemarker`。
2. **确认**：用户输入是否作为模板**主体**（而非变量值）渲染。payload：`{{7*7}}` → 49 即实锤。

## 产出要求

每个确证漏洞的 finding detail 必须含：sink file:line、完整 source→sink 数据流、
绕过/确认 payload、（若做了阶段三）动态验证响应。
