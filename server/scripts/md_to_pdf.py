#!/usr/bin/env python3
# md_to_pdf.py —— Markdown → PDF
# 优先路线 ①：weasyprint（HTML 版式直接转 PDF——CSS 全控，与 HTML 交付完全一致：
#   表头深青/斑马纹/代码块/CVSS 徽章/logo base64，@page 分页）
# 优先路线 ②：chromium headless print-to-pdf（有 chrome 时——质量同样最优）
# 兜底路线 ③：fpdf2 手工排版（两者皆无时——质量降级但可用）
import sys
import os
import re
import shutil
import subprocess

def build_html(md_path, logo_path, out_html):
    """md → 自包含 HTML（复用 md_to_html.py——CSS/logo 版式单一真相）。"""
    here = os.path.dirname(os.path.abspath(__file__))
    cmd = ["python3", os.path.join(here, "md_to_html.py"), md_path, out_html]
    if logo_path:
        cmd.append(logo_path)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if r.returncode != 0 or not os.path.exists(out_html):
        raise RuntimeError(f"HTML 中转失败: {r.stderr[:200]}")
    return out_html

def chromium_available():
    for c in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        if shutil.which(c):
            return c
    return None

def render_via_weasyprint(md_path, out_path, logo_path):
    """HTML → weasyprint PDF（CSS 版式保真）。"""
    import weasyprint  # 延迟导入（pip 依赖）
    html_tmp = out_path + ".tmp.html"
    build_html(md_path, logo_path, html_tmp)
    try:
        weasyprint.HTML(filename=html_tmp).write_pdf(out_path)
    finally:
        if os.path.exists(html_tmp):
            os.unlink(html_tmp)
    return out_path

def render_via_chromium(md_path, out_path, logo_path, browser):
    html_tmp = out_path + ".tmp.html"
    build_html(md_path, logo_path, html_tmp)
    try:
        r2 = subprocess.run(
            [browser, "--headless", "--disable-gpu", "--no-sandbox",
             "--run-all-compositor-stages-before-draw",
             "--print-to-pdf=" + out_path,
             "--no-pdf-header-footer", html_tmp],
            capture_output=True, text=True, timeout=180)
        if r2.returncode != 0 or not os.path.exists(out_path):
            raise RuntimeError(f"chromium 转换失败: {r2.stderr[:200]}")
    finally:
        if os.path.exists(html_tmp):
            os.unlink(html_tmp)
    return out_path

def render_via_fpdf(md_path, out_path, logo_path):
    """fpdf2 手工排版兜底（parse_md/表格多行 wrap——与 v1 相同逻辑）。"""
    from fpdf import FPDF
    DARK = (31, 78, 95)
    md = open(md_path, encoding='utf-8').read()
    font = find_cjk_font()
    if not font:
        raise RuntimeError("无中文字体（apt install fonts-noto-cjk）")
    pdf = FPDF(format='A4')
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    pdf.set_margins(16, 16, 16)
    try:
        if font.endswith('.ttc'):
            bold = font.replace('Regular', 'Bold')
            bold = bold if os.path.exists(bold) else font
            pdf.add_font('cjk', '', font)
            pdf.add_font('cjk', 'B', bold)
        else:
            pdf.add_font('cjk', '', font)
            pdf.add_font('cjk', 'B', font)
    except Exception as e:
        raise RuntimeError(f'字体注册失败: {e}')
    if logo_path and os.path.exists(logo_path):
        try:
            y0 = pdf.get_y()
            pdf.image(logo_path, w=60)
            pdf.set_y(max(pdf.get_y(), y0 + 26))
        except Exception:
            pass

    def plain(t):
        return re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', re.sub(r'\*\*([^*]+)\*\*', r'\1', t))

    def disp_units(s):
        return sum(1 if ord(ch) > 0x2E80 else 0.55 for ch in str(s))

    def wrap_cell(text, col_w, font_size):
        char_unit = font_size * 0.3528 * 0.62
        max_units = max(4, col_w / char_unit)
        words = str(text).split(' ')
        lines, cur, cur_u = [], '', 0
        for wd in words:
            wu = disp_units(wd + ' ')
            if cur and cur_u + wu > max_units:
                lines.append(cur)
                cur, cur_u = '', 0
            while disp_units(wd) > max_units:
                chunk = ''
                for ch in wd:
                    if disp_units(chunk + ch) > max_units:
                        break
                    chunk += ch
                if not chunk:
                    chunk = wd[:1]
                lines.append(chunk)
                wd = wd[len(chunk):]
            cur += wd + ' '
            cur_u += wu
        if cur.strip():
            lines.append(cur.strip())
        return lines or ['']

    line_h = 4.4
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
            if ncols >= 4:
                first_w = 22
                rest_w = (178 - first_w) / (ncols - 1)
                widths = [first_w] + [rest_w] * (ncols - 1)
            else:
                widths = [178 / ncols] * ncols

            def render_row(cells, is_header):
                fs = 8.5 if is_header else 7.8
                pdf.set_font('cjk', 'B' if is_header else '', fs)
                wrapped = [wrap_cell(c if ci < len(cells) else '', widths[ci], fs)
                           for ci, c in enumerate(cells)]
                n_lines = max(len(w) for w in wrapped)
                row_h = n_lines * line_h + 1.6
                if pdf.get_y() + row_h > 273:
                    pdf.add_page()
                y0 = pdf.get_y()
                if is_header:
                    pdf.set_fill_color(*DARK)
                    pdf.set_text_color(255, 255, 255)
                x = 16
                for ci in range(ncols):
                    n_cell = len(wrapped[ci])
                    for li in range(n_cell):
                        if n_cell == 1:
                            b = '1'
                        elif li == 0:
                            b = 'LTR'
                        elif li == n_cell - 1:
                            b = 'LRB'
                        else:
                            b = 'LR'
                        pdf.set_xy(x, y0 + li * line_h)
                        pdf.multi_cell(widths[ci], line_h, wrapped[ci][li], border=b,
                                       fill=True, align='L', new_x='RIGHT', new_y='TOP')
                    x += widths[ci]
                pdf.set_xy(16, y0 + row_h)
                if is_header:
                    pdf.set_text_color(26, 43, 51)

            render_row(rows[0], True)
            for ri, rvals in enumerate(rows[1:]):
                if pdf.get_y() > 272:
                    pdf.add_page()
                pdf.set_fill_color(242, 247, 249) if ri % 2 == 0 else pdf.set_fill_color(255, 255, 255)
                pdf.set_text_color(26, 43, 51)
                render_row(rvals, False)
            pdf.set_fill_color(255, 255, 255)
            pdf.ln(2)

    pdf.output(out_path)
    return out_path

def convert(md_path, out_path, logo_path=None):
    # ① weasyprint（CSS 版式保真——最优）
    try:
        import weasyprint  # noqa: F401
        render_via_weasyprint(md_path, out_path, logo_path)
        print(f'PDF 导出完成（weasyprint HTML 版式）: {out_path}')
        return
    except ImportError:
        print('weasyprint 未安装——尝试 chromium', file=sys.stderr)
    except Exception as e:
        print(f'weasyprint 路线失败，降级: {e}', file=sys.stderr)
    # ② chromium
    browser = chromium_available()
    if browser:
        try:
            render_via_chromium(md_path, out_path, logo_path, browser)
            print(f'PDF 导出完成（{browser} HTML 版式）: {out_path}')
            return
        except Exception as e:
            print(f'chromium 路线失败，降级 fpdf2: {e}', file=sys.stderr)
    # ③ fpdf2 兜底
    render_via_fpdf(md_path, out_path, logo_path)
    print(f'PDF 导出完成（fpdf2 兜底版式）: {out_path}')

def parse_md(md_text):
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

def find_cjk_font():
    candidates = [
        '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc',
        '/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc',
        'C:/Windows/Fonts/msyh.ttc',
        'C:/Windows/Fonts/simhei.ttf',
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    try:
        r = subprocess.run(['find', '/usr/share/fonts', '-name', '*CJK*', '-o', '-name', '*wqy*'],
                           capture_output=True, text=True, timeout=10)
        for line in (r.stdout or '').strip().split('\n'):
            if line and line.endswith(('.ttc', '.ttf', '.otf')):
                return line
    except Exception:
        pass
    return None

if __name__ == '__main__':
    args = sys.argv[1:]
    md = args[0]
    out = args[1] if len(args) > 1 else md.replace('.md', '.pdf')
    logo = args[2] if len(args) > 2 else None
    convert(md, out, logo)

