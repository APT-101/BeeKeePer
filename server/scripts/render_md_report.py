#!/usr/bin/env python3
# NS-5 Markdown 报告渲染引擎（MD 路线 P1）
# 用法: render_md_report.py <template.md> <data.json> <output.md>
#
# 占位符体系：
#   {{key}}         —— meta 参数直替换
#   {{LLM:slot}}    —— 叙述章节（LLM 生成——data.llm_sections[slot] 由 Go 侧预生成）
#   {{TABLE:name}}  —— 表格（data.tables[name] 二维数组 → Markdown 表）
#   {{finding_count}} —— 特殊计数字段
import json
import sys

def md_table(rows):
    """二维数组 → Markdown 表（首行为表头）。"""
    if not rows:
        return "（无数据）"
    out = []
    out.append('| ' + ' | '.join(str(c) for c in rows[0]) + ' |')
    out.append('|' + '|'.join(['---'] * len(rows[0])) + '|')
    for r in rows[1:]:
        # 补齐列数
        padded = list(r) + [''] * (len(rows[0]) - len(r))
        out.append('| ' + ' | '.join(str(c).replace('|', '\\|').replace('\n', ' ') for c in padded) + ' |')
    return '\n'.join(out)

def render(template_path, data_path, output_path):
    data = json.load(open(data_path, encoding='utf-8'))
    tpl = open(template_path, encoding='utf-8').read()

    meta = data.get('meta', {}) or {}
    llm = data.get('llm_sections', {}) or {}
    tables = data.get('tables', {}) or {}

    out = tpl
    # ① meta 占位符
    for k, v in meta.items():
        out = out.replace('{{' + k + '}}', str(v))
    # ② 特殊计数
    out = out.replace('{{finding_count}}', str(data.get('finding_count', 0)))
    # ③ LLM 叙述章节
    for slot, content in llm.items():
        out = out.replace('{{LLM:' + slot + '}}', str(content))
    # ④ 表格
    for name, rows in tables.items():
        out = out.replace('{{TABLE:' + name + '}}', md_table(rows or []))
    # ⑤ 未填充占位符清理（LLM 失败降级——留引导文字而非裸占位符）
    import re
    def _llm_fallback(m):
        slot = m.group(1)
        hints = {
            'product_intro': '（本节由测试人员在导出的 Word 中补充产品简介。）',
            'test_env': '（本节由测试人员补充测试环境说明。）',
            'test_analysis': '（本节由测试人员补充测试分析。）',
            'special_analysis': '（本节由测试人员补充专项测试分析。）',
            'summary': '（本节由测试人员补充整体总结。）',
        }
        return hints.get(slot, '（待补充）')
    out = re.sub(r'\{\{LLM:([a-z_]+)\}\}', _llm_fallback, out)
    out = re.sub(r'\{\{TABLE:([a-z_]+)\}\}', '（无数据）', out)
    out = re.sub(r'\{\{[a-z_]+\}\}', '', out)

    open(output_path, 'w', encoding='utf-8').write(out)
    print(f'MD 渲染完成: {output_path}')

if __name__ == '__main__':
    if len(sys.argv) != 4:
        print('用法: render_md_report.py <template.md> <data.json> <output.md>', file=sys.stderr)
        sys.exit(1)
    render(sys.argv[1], sys.argv[2], sys.argv[3])
