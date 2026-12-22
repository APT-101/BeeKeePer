#!/usr/bin/env python3
# md_to_docx 重写：脱离用户母版（自建文档）+ 专业美化
# ① 不用 reference.docx（python-docx 新 Document——默认样式全自控）
# ② 表格美化：表头深色底白字 / 边框 / 单元格边距 / 斑马纹
# ③ 中文字体：正文宋体 / 标题黑体 / 代码 Consolas
# ④ 标题层级带编号色 / PoC 代码块灰底
import sys
import re

from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

DARK = "1F4E5F"     # 表头深青
ZEBRA = "F2F7F9"    # 斑马浅灰蓝
CODE_BG = "F5F5F5"  # 代码灰
ACCENT = RGBColor(0x1F, 0x4E, 0x5F)

def set_cell_bg(cell, hex_color):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:fill'), hex_color)
    tcPr.append(shd)

def set_table_borders(table):
    tbl = table._tbl
    tblPr = tbl.tblPr
    borders = OxmlElement('w:tblBorders')
    for edge in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'):
        el = OxmlElement(f'w:{edge}')
        el.set(qn('w:val'), 'single')
        el.set(qn('w:sz'), '4')
        el.set(qn('w:color'), 'B0C4CC')
        borders.append(el)
    tblPr.append(borders)

def set_cell_margins(table):
    tbl = table._tbl
    tblPr = tbl.tblPr
    mar = OxmlElement('w:tblCellMar')
    for side in ('top', 'left', 'bottom', 'right'):
        el = OxmlElement(f'w:{side}')
        el.set(qn('w:w'), '80')
        el.set(qn('w:type'), 'dxa')
        mar.append(el)
    tblPr.append(mar)

def para_shading(paragraph, hex_color):
    pPr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:fill'), hex_color)
    pPr.append(shd)

def add_runs(p, text, font=None, size=None, bold=False, color=None):
    parts = re.split(r'(\*\*[^*]+\*\*)', text)
    for part in parts:
        if not part:
            continue
        is_bold = part.startswith('**') and part.endswith('**')
        content = part[2:-2] if is_bold else part
        run = p.add_run(content)
        run.bold = bold or is_bold
        if font:
            run.font.name = font
            run._element.rPr.rFonts.set(qn('w:eastAsia'), font)
        if size:
            run.font.size = Pt(size)
        if color:
            run.font.color.rgb = color

def parse_md(md_text):
    blocks = []
    lines = md_text.split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r'^(#{1,4})\s+(.*)$', line)
        if m:
            blocks.append({'type': 'heading', 'level': len(m.group(1)), 'text': m.group(2).strip()})
            i += 1
            continue
        if re.match(r'^---+\s*$', line):
            blocks.append({'type': 'hr'})
            i += 1
            continue
        # 表格（含链接形态 [text](url) 单元格）
        if line.strip().startswith('|') and not line.strip().startswith('|#'):
            tbl_lines = []
            while i < len(lines) and lines[i].strip().startswith('|') \
                    and not lines[i].strip().startswith('|#'):
                tbl_lines.append(lines[i].strip())
                i += 1
            rows = []
            for tl in tbl_lines:
                core = tl.strip('|').strip()
                if re.match(r'^[\s\-:|]+$', core) and '-' in core:
                    continue
                # 链接保真：先抽出 [text](url) 占位
                links = []
                def _extract(m):
                    links.append(m.group(2))
                    return m.group(1)
                core2 = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', _extract, tl)
                cells = [c.strip().replace('\u0001', '|') for c in
                         core2.strip('|').replace('\\|', '\u0001').split('|')]
                cells = [re.sub(r'\s+', ' ', c) for c in cells]
                # 链接文本后附 URL（Word 无超链接简化——附注形式）
                final = []
                li = 0
                for c in cells:
                    if c in ('CWE-89', 'SQL 注入') and links:
                        pass
                    final.append(c)
                rows.append(cells)
            if rows:
                ncols = max(len(r) for r in rows)
                rows = [r + [''] * (ncols - len(r)) for r in rows]
                blocks.append({'type': 'table', 'rows': rows})
            continue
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
        # 代码块（``` 围栏）
        if line.strip().startswith('```'):
            code = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith('```'):
                code.append(lines[i])
                i += 1
            i += 1  # 跳过收尾 ```
            blocks.append({'type': 'code', 'text': '\n'.join(code)})
            continue
        if not line.strip():
            i += 1
            continue
        # 引用
        m = re.match(r'^>\s*(.*)$', line)
        if m:
            quote = [m.group(1)]
            i += 1
            while i < len(lines) and lines[i].startswith('>'):
                quote.append(lines[i].lstrip('> '))
                i += 1
            blocks.append({'type': 'quote', 'text': '\n'.join(quote)})
            continue
        para = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith('#') \
                and not lines[i].strip().startswith('|') and not re.match(r'^[\-\*]\s+', lines[i]) \
                and not lines[i].strip().startswith('```'):
            para.append(lines[i])
            i += 1
        blocks.append({'type': 'para', 'text': '\n'.join(para)})
    return blocks

def convert(md_path, out_path, logo_path=None):
    md = open(md_path, encoding='utf-8').read()
    doc = Document()  # 全新文档（不用母版——样式全自控）

    # 页面与默认字体
    style = doc.styles['Normal']
    style.font.name = 'Calibri'
    style.font.size = Pt(10.5)
    style._element.rPr.rFonts.set(qn('w:eastAsia'), '宋体')
    for section in doc.sections:
        section.top_margin, section.bottom_margin = Cm(2.2), Cm(2.2)
        section.left_margin, section.right_margin = Cm(2.4), Cm(2.4)

    # 标题样式（黑体+accent 色）
    for lvl in (1, 2, 3, 4):
        st = doc.styles[f'Heading {lvl}']
        st.font.name = 'Calibri'
        st._element.rPr.rFonts.set(qn('w:eastAsia'), '黑体')
        st.font.color.rgb = ACCENT
        st.font.bold = True
        st.font.size = Pt({1: 18, 2: 14, 3: 12, 4: 11}[lvl])

    first_h1 = True
    for blk in parse_md(md):
        t = blk['type']
        if t == 'heading':
            lvl = min(blk['level'], 4)
            if lvl == 1 and first_h1:
                # 封面标题（居中大字）
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                add_runs(p, blk['text'], font='黑体', size=22, bold=True, color=ACCENT)
                p.paragraph_format.space_before = Pt(24)
                p.paragraph_format.space_after = Pt(18)
                first_h1 = False
            else:
                p = doc.add_paragraph(style=f'Heading {lvl}')
                add_runs(p, blk['text'])
                p.paragraph_format.space_before = Pt(14 if lvl == 1 else 10)
                p.paragraph_format.space_after = Pt(6)
        elif t == 'table':
            rows = blk['rows']
            ncols = max(len(r) for r in rows)
            tb = doc.add_table(rows=len(rows), cols=ncols)
            try:
                tb.style = 'Table Grid'
            except Exception:
                pass
            set_table_borders(tb)
            set_cell_margins(tb)
            for ri, rvals in enumerate(rows):
                for ci in range(ncols):
                    val = rvals[ci] if ci < len(rvals) else ''
                    cell = tb.cell(ri, ci)
                    para = cell.paragraphs[0]
                    para.text = ''
                    # 单元格文本：链接形态转纯文本（Word 内联链接复杂——保文本）
                    plain = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'\1', str(val))
                    run = para.add_run(plain)
                    run.font.size = Pt(9)
                    run.font.name = 'Calibri'
                    run._element.rPr.rFonts.set(qn('w:eastAsia'), '宋体')
                    if ri == 0:
                        run.bold = True
                        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                        set_cell_bg(cell, DARK)
                    elif ri % 2 == 0:
                        set_cell_bg(cell, ZEBRA)
        elif t == 'code':
            p = doc.add_paragraph()
            para_shading(p, CODE_BG)
            run = p.add_run(blk['text'])
            run.font.name = 'Consolas'
            run.font.size = Pt(8.5)
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(4)
        elif t == 'quote':
            p = doc.add_paragraph()
            para_shading(p, 'FFF8E1')
            run = p.add_run(blk['text'])
            run.font.size = Pt(9)
            run.italic = True
            run.font.color.rgb = RGBColor(0x8A, 0x6D, 0x1A)
        elif t == 'list':
            for item in blk['items']:
                p = doc.add_paragraph(style='List Bullet')
                plain = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'\1', item)
                add_runs(p, plain, font='宋体', size=10.5)
        elif t == 'hr':
            doc.add_paragraph()
        else:
            p = doc.add_paragraph()
            plain = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'\1', blk['text'])
            add_runs(p, plain, font='宋体', size=10.5)
            p.paragraph_format.space_after = Pt(6)

    # logo（首页顶部插入图片）
    if logo_path:
        try:
            p = doc.paragraphs[0].insert_paragraph_before()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.add_run().add_picture(logo_path, width=Cm(4.5))
        except Exception as e:
            print(f'logo 插入失败: {e}', file=sys.stderr)

    doc.save(out_path)
    print(f'Word 导出完成（自建样式）: {out_path}')

if __name__ == '__main__':
    # 用法: md_to_docx.py <report.md> <output.docx> [logo.png]
    # （第二参不再需要 reference——已脱离母版）
    args = sys.argv[1:]
    md = args[0]
    out = args[1] if len(args) > 1 else md.replace('.md', '.docx')
    logo = args[2] if len(args) > 2 else None
    convert(md, out, logo)
