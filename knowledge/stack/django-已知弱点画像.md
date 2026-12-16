# Django 已知弱点画像

## 适用条件
目标识别为 Django（DEBUG 页面指纹 / `X-Frame-Options` + `/admin/` 路由 / `csrftoken` cookie）。

## 常见弱点
- DEBUG=True：/admin/ 登录页报错信息泄露路径与设置；`?format=json` 等调试响应
- SECRET_KEY 泄露（.env / settings.py 可读）→ session 伪造 + 签名 cookie 伪造
-ALLOWED_HOSTS=* → Host header 注入（密码重置投毒）
- /static/ 目录列表 → 源码/备份泄露
- 默认 admin 路径未改 + 弱口令（admin/admin）

## 验证方法
- DEBUG：构造 404 页面查看是否泄露堆栈
- SECRET_KEY：泄露后用 django-session-craft 伪造 session
- admin 弱口令：admin/admin、admin/password123

## 误报特征
- `X-Frame-Options` 单独出现不足以判定 Django（Spring Security 也有）
- /admin/ 路径可能是自定义后台，非 Django admin（看登录页特征）
