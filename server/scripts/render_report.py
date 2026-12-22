#!/usr/bin/env python3
# NS-5 报告渲染内核（P1）——docx 母版 + 占位符替换 + 表格填充 + logo 注入
# 用法: render_report.py <template.docx> <data.json> <output.docx>
#
# data.json 形态:
# {
#   "meta": {"project": "XX项目", "product": "XX产品", "company": "客户公司",
#            "version": "V1.0", "date": "2026-12-21", "testers": "张三",
#            "reviewer": "李四", "start_time": "...", "end_time": "..."},
#   "logo": "/path/to/company.png",       # 可选——封面/页眉 logo 替换
#   "tables": {                            # 表格填充（按表格序号 1-based）
#     "3": [["模块A","1.0","https://...","备注"], ...],       # 测试对象表
#     "5": [["Nmap","端口扫描","开源","7.94"], ...],          # 测试工具表
#     "6": [["2026.12.01","2026.12.05","Web 渗透","NS-5"]],   # 测试执行表
#     "8": [[1,"SQL注入","Web 渗透","高危","待修复"], ...],    # 遗留问题表
#     "9": [[1,"通讯矩阵","通过","中",""]],                   # 附件结论表
#   },
#   "sections": {"1": "本报告针对...测试背景正文...", ...}     # 可选——章节正文替换
# }
import json
import sys
import copy
import re

from docx import Document
from docx.shared import Inches

def render(template_path, data_path, output_path):
    data = json.load(open(data_path, encoding='utf-8'))
    doc = Document(template_path)

    # ① 占位符替换（正文/表格/页眉/页脚——全部 paragraph run 级替换保样式）
    meta = data.get('meta', {})
    ph_map = {f'{{{{{k}}}}}': str(v) for k, v in meta.items() if v}
    # 额外语义占位符（模板中的 XX 直接匹配）
    xx_map = {
        'XX项目': meta.get('project', ''),
        'XX产品': meta.get('product', ''),
        'XX公司': meta.get('company', ''),
        'XXX': meta.get('testers', ''),  # 测试人员签名占位（模板原文）
    }

    def replace_runs(paragraph):
        for run in paragraph.runs:
            for old, new in ph_map.items():
                if old in run.text:
                    run.text = run.text.replace(old, new)
        # XX 直接替换（run 间可能被拆分——先拼接判断）
        full = paragraph.text
        for old, new in xx_map.items():
            if new and old in full:
                # 逐 run 替换（简单策略：第一个 run 承载全部替换）
                replaced = full.replace(old, new)
                if paragraph.runs:
                    paragraph.runs[0].text = replaced
                    for r in paragraph.runs[1:]:
                        r.text = ''
                full = replaced

    # 正文段落
    for p in doc.paragraphs:
        replace_runs(p)
    # 表格内段落
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    replace_runs(p)
    # 页眉页脚
    for section in doc.sections:
        for p in section.header.paragraphs:
            replace_runs(p)
        for p in section.footer.paragraphs:
            replace_runs(p)
        for tbl in section.header.tables:
            for row in tbl.rows:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        replace_runs(p)

    # ② 表格数据填充（按序号——模板表格从 2 开始填数据：1=拟制表跳过）
    tables_data = data.get('tables', {}) or {}
    for idx_str, rows in tables_data.items():
        # null 容错：无数据的表跳过（保持模板空行——不崩）
        if rows is None:
            print(f'  表 {idx_str}: 无数据（保持模板原样）')
            continue
        idx = int(idx_str) - 1
        if idx < 0 or idx >= len(doc.tables):
            continue
        rows = [r if isinstance(r, (list, tuple)) else [str(r)] for r in rows]
        if len(rows) == 0:
            print(f'  表 {idx_str}: 空数据（保持模板原样）')
            continue
        tbl = doc.tables[idx]
        # 数据行追加：从模板行复制样式（取第 2 行为模板——首行是列头）
        template_row = tbl.rows[min(1, len(tbl.rows) - 1)]
        # 先清空模板数据行（保留列头行）
        for r in list(tbl.rows[1:]):
            tbl._tbl.remove(r._tr)
        for row_vals in rows:
            new_tr = copy.deepcopy(template_row._tr)
            tbl._tbl.append(new_tr)
            from docx.table import _Row
            new_row = _Row(new_tr, tbl)
            for i, val in enumerate(row_vals):
                if i < len(new_row.cells):
                    cell = new_row.cells[i]
                    # 清空后写值（保留单元格样式）
                    cell.text = str(val)
        print(f'  表 {idx_str}: +{len(rows)} 行')

    # ③ logo 注入（替换 word/media 图片——封面/页眉的图）
    logo_path = data.get('logo')
    if logo_path:
        injected = False
        for rel_id, rel in doc.part.rels.items():
            if 'image' in rel.reltype:
                try:
                    with open(logo_path, 'rb') as f:
                        rel.target_part._blob = f.read()
                    injected = True
                except Exception as e:
                    print(f'  logo 注入失败: {e}', file=sys.stderr)
        print(f'  logo 注入: {"OK" if injected else "未找到图片位"}')

    doc.save(output_path)
    print(f'渲染完成: {output_path}')

if __name__ == '__main__':
    if len(sys.argv) != 4:
        print('用法: render_report.py <template.docx> <data.json> <output.docx>', file=sys.stderr)
        sys.exit(1)
    render(sys.argv[1], sys.argv[2], sys.argv[3])
