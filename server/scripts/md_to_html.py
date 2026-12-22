#!/usr/bin/env python3
# md_to_html.py —— Markdown → 专业安全报告 HTML（自包含：内联 CSS + logo base64）
# 设计目标：商业渗透报告观感——表格/代码块/CVSS 等级徽章/打印友好（PDF 打印即得）
import sys
import base64
import re

CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif;
  color: #1a2b33; line-height: 1.75; font-size: 14px;
  max-width: 960px; margin: 0 auto; padding: 48px 40px; background: #fff;
}
h1 { font-size: 26px; color: #1F4E5F; margin: 40px 0 16px; border-bottom: 3px solid #1F4E5F; padding-bottom: 8px; }
h2 { font-size: 20px; color: #1F4E5F; margin: 32px 0 12px; border-left: 5px solid #1F4E5F; padding-left: 10px; }
h3 { font-size: 17px; color: #2c5f73; margin: 24px 0 10px; }
h4 { font-size: 15px; color: #3a7086; margin: 20px 0 8px; }
p { margin: 8px 0; }
.logo { text-align: center; margin-bottom: 24px; }
.logo img { max-width: 260px; max-height: 90px; }
table { border-collapse: collapse; width: 100%; margin: 14px 0; font-size: 12.5px; page-break-inside: avoid; }
th { background: #1F4E5F; color: #fff; padding: 8px 10px; text-align: left; font-weight: 600; }
td { padding: 7px 10px; border: 1px solid #c5d6dd; }
tr:nth-child(even) td { background: #F2F7F9; }
code { font-family: Consolas, "Courier New", monospace; font-size: 12px; background: #f5f5f5; padding: 1px 5px; border-radius: 3px; }
pre { background: #f5f5f5; border: 1px solid #e0e0e0; border-radius: 6px; padding: 14px; margin: 12px 0; overflow-x: auto; page-break-inside: avoid; }
pre code { background: none; padding: 0; font-size: 12px; line-height: 1.6; }
blockquote {
  background: #FFF8E1; border-left: 4px solid #e0a800; color: #8a6d1a;
  padding: 10px 14px; margin: 12px 0; border-radius: 0 4px 4px 0; font-style: italic;
}
a { color: #1F6E8C; text-decoration: none; border-bottom: 1px dotted #1F6E8C; }
hr { border: none; border-top: 1px dashed #c5d6dd; margin: 24px 0; }
ul, ol { padding-left: 24px; margin: 8px 0; }
li { margin: 4px 0; }
strong { color: #124354; }
/* CVSS 等级徽章着色（风险等级行） */
.lvl-critical { color: #b3001b; font-weight: 700; }
.lvl-high { color: #d9534f; font-weight: 700; }
.lvl-medium, .lvl-med { color: #e8980e; font-weight: 700; }
.lvl-low { color: #3c9d6e; font-weight: 700; }
/* 打印（PDF）优化 */
@media print {
  body { padding: 0; max-width: none; }
  pre { white-space: pre-wrap; word-break: break-all; }
  table { font-size: 11px; }
  h1, h2, h3, table, pre { page-break-after: avoid; }
  a { color: #1a2b33; }
}
@page { margin: 18mm 16mm; }
"""

def esc(t):
    return t.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

def inline(t):
    t = esc(t)
    # 链接 [text](url)
    t = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'<a href="\2" target="_blank">\1</a>', t)
    # 粗体
    t = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', t)
    # 行内代码
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    # 等级徽章（**风险等级**：严重（CVSS 9.3）——行内着色）
    t = re.sub(r'(严重|critical)', r'<span class="lvl-critical">\1</span>', t, flags=re.I)
    t = re.sub(r'(高危|high)', r'<span class="lvl-high">\1</span>', t, flags=re.I)
    t = re.sub(r'(中危|medium)', r'<span class="lvl-medium">\1</span>', t, flags=re.I)
    t = re.sub(r'(低危|low)', r'<span class="lvl-low">\1</span>', t, flags=re.I)
    return t

def convert(md_path, out_path, logo_path=None):
    md = open(md_path, encoding='utf-8').read()
    lines = md.split('\n')
    out = []
    i = 0
    in_code = False
    code_buf = []
    para_buf = []
    table_buf = []

    def flush_para():
        if para_buf:
            out.append('<p>' + ' '.join(inline(x) for x in para_buf) + '</p>')
            para_buf.clear()

    def flush_table():
        if not table_buf:
            return
        rows = []
        for tl in table_buf:
            core = tl.strip().strip('|').strip()
            if re.match(r'^[\s\-:|]+$', core) and '-' in core:
                continue
            cells = [c.strip() for c in tl.strip().strip('|').split('|')]
            rows.append([inline(c) for c in cells])
        if rows:
            ncols = max(len(r) for r in rows)
            rows = [r + [''] * (ncols - len(r)) for r in rows]
            h = '<tr>' + ''.join(f'<th>{c}</th>' for c in rows[0]) + '</tr>'
            body = ''.join('<tr>' + ''.join(f'<td>{c}</td>' for c in r) for r in rows[1:])
            out.append(f'<table>{h}{body}</table>')
        table_buf.clear()

    while i < len(lines):
        line = lines[i]
        s = line.strip()
        if s.startswith('```'):
            if in_code:
                out.append('<pre><code>' + esc('\n'.join(code_buf)) + '</code></pre>')
                code_buf.clear()
                in_code = False
            else:
                flush_para(); flush_table()
                in_code = True
            i += 1
            continue
        if in_code:
            code_buf.append(line)
            i += 1
            continue
        if not s:
            flush_para(); flush_table()
            i += 1
            continue
        m = re.match(r'^(#{1,4})\s+(.*)$', line)
        if m:
            flush_para(); flush_table()
            lvl = len(m.group(1))
            out.append(f'<h{lvl}>{inline(m.group(2))}</h{lvl}>')
            i += 1
            continue
        if re.match(r'^---+\s*$', s):
            flush_para(); flush_table()
            out.append('<hr>')
            i += 1
            continue
        if s.startswith('|') and not s.startswith('|#'):
            flush_para()
            table_buf.append(s)
            i += 1
            continue
        if re.match(r'^[-*]\s+', s):
            flush_para(); flush_table()
            items = []
            while i < len(lines) and re.match(r'^[-*]\s+', lines[i].strip()):
                items.append('<li>' + inline(re.sub(r'^[-*]\s+', '', lines[i].strip())) + '</li>')
                i += 1
            out.append('<ul>' + ''.join(items) + '</ul>')
            continue
        if s.startswith('>'):
            flush_para(); flush_table()
            quote = []
            while i < len(lines) and lines[i].strip().startswith('>'):
                quote.append(lines[i].strip().lstrip('> '))
                i += 1
            out.append('<blockquote>' + ' '.join(inline(x) for x in quote) + '</blockquote>')
            continue
        para_buf.append(line)
        i += 1
    flush_para(); flush_table()

    # logo（base64 内嵌——自包含单文件）
    logo_html = ''
    if logo_path:
        try:
            ext = 'png' if logo_path.lower().endswith('.png') else 'jpeg'
            b64 = base64.b64encode(open(logo_path, 'rb').read()).decode()
            logo_html = f'<div class="logo"><img src="data:image/{ext};base64,{b64}" alt="logo"/></div>'
        except Exception as e:
            print(f'logo 嵌入失败: {e}', file=sys.stderr)

    html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>安全测试报告</title>
<style>{CSS}</style>
</head>
<body>
{logo_html}
{''.join(out)}
</body>
</html>'''
    open(out_path, 'w', encoding='utf-8').write(html)
    print(f'HTML 导出完成: {out_path}')

if __name__ == '__main__':
    args = sys.argv[1:]
    md = args[0]
    out = args[1] if len(args) > 1 else md.replace('.md', '.html')
    logo = args[2] if len(args) > 2 else None
    convert(md, out, logo)
