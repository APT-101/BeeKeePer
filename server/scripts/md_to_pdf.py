#!/usr/bin/env python3
# md_to_pdf.py —— Markdown → PDF（fpdf2 纯 Python——无系统依赖）
# 路线：Markdown → 结构解析（与 md_to_docx 同构）→ fpdf2 直排
# 中文字体：服务器探测可用 CJK 字体（Noto/文泉驿/思源），无则用 fpdf2 内置回退（中文将不可
# 用——探测失败时提示安装 fonts-noto-cjk）
import sys
import os
import re

from fpdf import FPDF

def find_cjk_font():
    """探测可用中文字体（Noto CJK 优先）。"""
    candidates = [
        '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc',
        '/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf',
        '/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc',
        '/usr/share/fonts/truetype/wqy/wqy-microhei.ttc',
        '/usr/share/fonts/opentype/wenquanyi/wqy-zenhei.ttc',
        'C:/Windows/Fonts/msyh.ttc',  # Windows 兼容（本地测试）
        'C:/Windows/Fonts/simhei.ttf',
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    # find 兜底
    import subprocess
    try:
        r = subprocess.run(['find', '/usr/share/fonts', '-name', '*CJK*', '-o', '-name', '*wqy*', '-o', '-name', '*noto*'],
                           capture_output=True, text=True, timeout=10)
        for line in (r.stdout or '').strip().split('\n'):
            if line and line.endswith(('.ttc', '.ttf', '.otf')):
                return line
    except Exception:
        pass
    return None

def parse_md(md_text):
    """与 md_to_docx 同构的轻量解析（标题/表格/代码/段落/列表/引用）。"""
    blocks = []
    lines = md_text.split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        s = line.strip()
        m = re.match(r'^(#{1,4})\s+(.*)$', line)
        if m:
            blocks.append({'type': 'heading', 'level': len(m.group(1)), 'text': m.group(2).strip()})
            i += 1
            continue
        if s.startswith('|') and not s.startswith('|#'):
            tbl = []
            while i < len(lines) and lines[i].strip().startswith('|') and not lines[i].strip().startswith('|#'):
                core = lines[i].strip().strip('|').strip()
                if not (re.match(r'^[\s\-:|]+$', core) and '-' in core):
                    cells = [re.sub(r'\s+', ' ', c.strip()) for c in lines[i].strip().strip('|').split('|')]
                    tbl.append([re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', c) for c in cells])
                i += 1
            if tbl:
                ncols = max(len(r) for r in tbl)
                tbl = [r + [''] * (ncols - len(r)) for r in tbl]
                blocks.append({'type': 'table', 'rows': tbl})
            continue
        if s.startswith('```'):
            code = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith('```'):
                code.append(lines[i])
                i += 1
            i += 1
            blocks.append({'type': 'code', 'text': '\n'.join(code)})
            continue
        if re.match(r'^[-*]\s+', s):
            items = []
            while i < len(lines) and re.match(r'^[-*]\s+', lines[i].strip()):
                items.append(re.sub(r'^[-*]\s+', '', lines[i].strip()))
                i += 1
            blocks.append({'type': 'list', 'items': items})
            continue
        if s.startswith('>'):
            quote = []
            while i < len(lines) and lines[i].strip().startswith('>'):
                quote.append(lines[i].strip().lstrip('> '))
                i += 1
            blocks.append({'type': 'quote', 'text': ' '.join(quote)})
            continue
        if not s:
            i += 1
            continue
        if re.match(r'^---+\s*$', s):
            blocks.append({'type': 'hr'})
            i += 1
            continue
        para = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].strip().startswith(('#', '|', '```', '>', '-', '*')):
            para.append(lines[i])
            i += 1
        blocks.append({'type': 'para', 'text': ' '.join(para)})
    return blocks

DARK = (31, 78, 95)

def convert(md_path, out_path, logo_path=None):
    md = open(md_path, encoding='utf-8').read()
    font = find_cjk_font()
    if not font:
        print('ERROR: 无可用中文字体（安装: apt install fonts-noto-cjk）', file=sys.stderr)
        sys.exit(2)

    pdf = FPDF(format='A4')
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    pdf.set_margins(16, 16, 16)

    # 字体注册（Noto CJK：Regular + Bold 真字重——服务器已装 fonts-noto-cjk）
    try:
        if font.endswith('.ttc'):
            # ttc 集合：NotoSansCJK Regular 与 Bold 分别注册（粗体真字重）
            bold_candidates = [
                '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc',
                font.replace('Regular', 'Bold'),
                font,
            ]
            bold_font = next((p for p in bold_candidates if os.path.exists(p)), font)
            pdf.add_font('cjk', '', font)
            pdf.add_font('cjk', 'B', bold_font)
        else:
            pdf.add_font('cjk', '', font)
            pdf.add_font('cjk', 'B', font)
    except Exception as e:
        print(f'字体注册失败: {e}', file=sys.stderr)
        sys.exit(2)

    # logo（首页顶部）
    if logo_path and os.path.exists(logo_path):
        try:
            y0 = pdf.get_y()
            pdf.image(logo_path, w=60)
            pdf.set_y(max(pdf.get_y(), y0 + 26))
        except Exception:
            pass

    def plain(t):
        return re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', re.sub(r'\*\*([^*]+)\*\*', r'\1', t))

    for blk in parse_md(md):
        t = blk['type']
        if t == 'heading':
            lvl = min(blk['level'], 4)
            size = {1: 18, 2: 14, 3: 12, 4: 11}[lvl]
            pdf.set_font('cjk', 'B', size)
            pdf.set_text_color(*DARK)
            if lvl == 1:
                pdf.multi_cell(0, size * 0.75, plain(blk['text']), align='C', new_x='LMARGIN', new_y='NEXT')
                pdf.ln(4)
            else:
                pdf.multi_cell(0, size * 0.75, plain(blk['text']), new_x='LMARGIN', new_y='NEXT')
                pdf.ln(2)
            pdf.set_text_color(26, 43, 51)
        elif t == 'para':
            pdf.set_font('cjk', '', 10)
            pdf.multi_cell(0, 6.2, plain(blk['text']), new_x='LMARGIN', new_y='NEXT')
            pdf.ln(1.5)
        elif t == 'list':
            pdf.set_font('cjk', '', 10)
            for it in blk['items']:
                pdf.multi_cell(0, 6.2, '• ' + plain(it), new_x='LMARGIN', new_y='NEXT')
            pdf.ln(1)
        elif t == 'code':
            pdf.set_font('cjk', '', 8)
            pdf.set_fill_color(245, 245, 245)
            for cl in blk['text'].split('\n'):
                # 长行截断（PDF 无横向滚动——防溢出）
                line = cl if len(cl) <= 110 else cl[:107] + '...'
                pdf.multi_cell(0, 4.6, line, fill=True, new_x='LMARGIN', new_y='NEXT')
            pdf.ln(2)
        elif t == 'quote':
            pdf.set_font('cjk', '', 9)
            pdf.set_fill_color(255, 248, 225)
            pdf.set_text_color(138, 109, 26)
            pdf.multi_cell(0, 5.5, plain(blk['text']), fill=True, new_x='LMARGIN', new_y='NEXT')
            pdf.set_text_color(26, 43, 51)
            pdf.ln(2)
        elif t == 'hr':
            pdf.ln(2)
            pdf.set_draw_color(197, 214, 221)
            pdf.line(16, pdf.get_y(), 194, pdf.get_y())
            pdf.ln(3)
        elif t == 'table':
            rows = blk['rows']
            ncols = max(len(r) for r in rows)
            # 列宽：首列窄（序号/时间）其余均分——A4 内容宽 178mm
            if ncols >= 4:
                first_w = 22
                rest_w = (178 - first_w) / (ncols - 1)
                widths = [first_w] + [rest_w] * (ncols - 1)
            else:
                widths = [178 / ncols] * ncols

            # 显示宽度（CJK 字符=1 单位，ASCII≈0.55）——贪心换行计算
            def disp_units(s):
                return sum(1 if ord(ch) > 0x2E80 else 0.55 for ch in str(s))

            def wrap_cell(text, col_w, font_size):
                """按列宽贪心换行（CJK 字号 pt → mm 单位换算）。"""
                char_unit = font_size * 0.3528 * 0.62  # 每单位字符近似宽（mm）
                max_units = max(4, col_w / char_unit)
                words = str(text).split(' ')
                lines, cur = [], ''
                cur_u = 0
                for wd in words:
                    wu = disp_units(wd + ' ')
                    if cur and cur_u + wu > max_units:
                        lines.append(cur)
                        cur, cur_u = '', 0
                    # 单词本身超宽→硬切
                    while disp_units(wd) > max_units:
                        # CJK 逐字切
                        chunk = ''
                        for ch in wd:
                            if disp_units(chunk + ch) > max_units:
                                break
                            chunk += ch
                        lines.append(chunk)
                        wd = wd[len(chunk):]
                    cur += wd + ' '
                    cur_u += wu
                if cur.strip():
                    lines.append(cur.strip())
                return lines or ['']

            def render_row(cells, is_header):
                fs = 8.5 if is_header else 7.8
                pdf.set_font('cjk', 'B' if is_header else '', fs)
                # 先算每格行数（无截断）
                wrapped = [wrap_cell(c if ci < len(cells) else '', widths[ci], fs)
                           for ci, c in enumerate(cells)]
                n_lines = max(len(w) for w in wrapped)
                line_h = 4.4
                row_h = n_lines * line_h + 1.6
                # 分页守卫（行高大于剩余空间→换页）
                if pdf.get_y() + row_h > 273:
                    pdf.add_page()
                y0 = pdf.get_y()
                if is_header:
                    pdf.set_fill_color(*DARK)
                    pdf.set_text_color(255, 255, 255)
                # 逐格渲染（multi_cell 换行——格内行不画横线保持单元格整体感）
                x = 16
                for ci in range(ncols):
                    n_cell_lines = len(wrapped[ci])
                    for li in range(n_cell_lines):
                        if n_cell_lines == 1:
                            b = '1'
                        elif li == 0:
                            b = 'LTR'
                        elif li == n_cell_lines - 1:
                            b = 'LRB'
                        else:
                            b = 'LR'
                        pdf.set_xy(x, y0 + li * line_h)
                        pdf.multi_cell(widths[ci], line_h, wrapped[ci][li], border=b,
                                       fill=True, align='L', new_x='RIGHT', new_y='TOP')
                    x += widths[ci]
                if not is_header:
                    pass  # 文字色已设
                # 行推进
                pdf.set_xy(16, y0 + row_h)
                if is_header:
                    pdf.set_text_color(26, 43, 51)

            # 表头
            render_row(rows[0], True)
            # 体（斑马纹——先设底色再逐格渲染时 fill 保持）
            for ri, rvals in enumerate(rows[1:]):
                if pdf.get_y() > 272:
                    pdf.add_page()
                pdf.set_fill_color(242, 247, 249) if ri % 2 == 0 else pdf.set_fill_color(255, 255, 255)
                pdf.set_text_color(26, 43, 51)
                render_row(rvals, False)
            pdf.set_fill_color(255, 255, 255)
            pdf.ln(2)

    pdf.output(out_path)
    print(f'PDF 导出完成: {out_path}')

if __name__ == '__main__':
    args = sys.argv[1:]
    md = args[0]
    out = args[1] if len(args) > 1 else md.replace('.md', '.pdf')
    logo = args[2] if len(args) > 2 else None
    convert(md, out, logo)
