#!/usr/bin/env python3
# NS-5 Markdown → Word 导出引擎（MD 路线 P2）
# 用法: md_to_docx.py <report.md> <reference.docx> <output.docx> [logo.png]
#
# 解析 Markdown（标题/表格/列表/段落/粗体）→ python-docx 构建
# reference.docx 提供样式参照（标题层级样式继承）+ 封面页眉模板
# logo 可选注入（封面图片替换）。
import sys
import re

from docx import Document
from docx.shared import Pt

def parse_md(md_text):
    """Markdown → 结构块列表 [{type, ...}]。"""
    blocks = []
    lines = md_text.split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        # 标题
        m = re.match(r'^(#{1,4})\s+(.*)$', line)
        if m:
            blocks.append({'type': 'heading', 'level': len(m.group(1)), 'text': m.group(2).strip()})
            i += 1
            continue
        # 分隔线
        if re.match(r'^---+\s*$', line):
            blocks.append({'type': 'hr'})
            i += 1
            continue
        # 表格（| 开头连续行）
        if line.strip().startswith('|'):
            tbl_lines = []
            while i < len(lines) and lines[i].strip().startswith('|'):
                tbl_lines.append(lines[i].strip())
                i += 1
            rows = []
            for tl in tbl_lines:
                # 跳过分隔行
                if re.match(r'^\|[\s\-:|]+\|$', tl):
                    continue
                cells = [c.strip() for c in tl.strip('|').split('|')]
                rows.append(cells)
            if rows:
                blocks.append({'type': 'table', 'rows': rows})
            continue
        # 列表
        m = re.match(r'^[\-\*]\s+(.*)$', line)
        if m:
            items = []
            while i < len(lines):
                m2 = re.match(r'^[\-\*]\s+(.*)$', lines[i])
                if not m2:
                    break
                items.append(m2.group(1))
                i += 1
            blocks.append({'type': 'list', 'items': items})
            continue
        # 空行
        if not line.strip():
            i += 1
            continue
        # 段落（连续非空行合并）
        para = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith('#') \
                and not lines[i].strip().startswith('|') and not re.match(r'^[\-\*]\s+', lines[i]):
            para.append(lines[i])
            i += 1
        blocks.append({'type': 'para', 'text': '\n'.join(para)})
    return blocks

def add_runs_with_bold(paragraph, text):
    """**bold** → run 级加粗。"""
    parts = re.split(r'(\*\*[^*]+\*\*)', text)
    for p in parts:
        if p.startswith('**') and p.endswith('**'):
            r = paragraph.add_run(p[2:-2])
            r.bold = True
        elif p:
            paragraph.add_run(p)

def convert(md_path, ref_path, out_path, logo_path=None):
    md = open(md_path, encoding='utf-8').read()
    # reference 提供样式（标题样式 heading 1-4——python-docx 默认样式表）
    doc = Document(ref_path)
    # 清空 reference 正文（保留样式/页眉/封面结构由母版——正文重建）
    body = doc.element.body
    # 移除全部段落与表格（保留 sectPr）
    for child in list(body):
        if child.tag.endswith('}sectPr'):
            continue
        body.remove(child)

    for blk in parse_md(md):
        if blk['type'] == 'heading':
            # level 1 → Heading 1（# 1 测试背景——母版样式的 heading 1）
            style = f'Heading {min(blk["level"], 4)}'
            p = doc.add_paragraph(style=style)
            add_runs_with_bold(p, blk['text'])
        elif blk['type'] == 'table':
            rows = blk['rows']
            ncols = max(len(r) for r in rows)
            t = doc.add_table(rows=len(rows), cols=ncols)
            t.style = 'Table Grid' if 'Table Grid' in [s.name for s in doc.styles] else None
            for ri, rvals in enumerate(rows):
                for ci in range(ncols):
                    val = rvals[ci] if ci < len(rvals) else ''
                    cell = t.cell(ri, ci)
                    cell.text = str(val)
                    if ri == 0:
                        for run in cell.paragraphs[0].runs:
                            run.bold = True
        elif blk['type'] == 'list':
            for item in blk['items']:
                p = doc.add_paragraph(style='List Bullet' if 'List Bullet' in [s.name for s in doc.styles] else None)
                add_runs_with_bold(p, item)
        elif blk['type'] == 'hr':
            doc.add_paragraph()
        else:
            p = doc.add_paragraph()
            add_runs_with_bold(p, blk['text'])

    # logo 注入（封面图片——word/media 替换）
    if logo_path:
        for rel_id, rel in doc.part.rels.items():
            if 'image' in rel.reltype:
                try:
                    with open(logo_path, 'rb') as f:
                        rel.target_part._blob = f.read()
                    break
                except Exception as e:
                    print(f'logo 注入失败: {e}', file=sys.stderr)

    doc.save(out_path)
    print(f'Word 导出完成: {out_path}')

if __name__ == '__main__':
    if len(sys.argv) < 4:
        print('用法: md_to_docx.py <report.md> <reference.docx> <output.docx> [logo.png]', file=sys.stderr)
        sys.exit(1)
    logo = sys.argv[4] if len(sys.argv) > 4 else None
    convert(sys.argv[1], sys.argv[2], sys.argv[3], logo)
