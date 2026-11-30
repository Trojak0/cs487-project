"""Regenerate: python3 -m venv v && v/bin/pip install python-pptx pillow && v/bin/python docs/presentation/architecture/build.py docs/presentation/architecture/taster-architecture.pptx docs/presentation/architecture/preview.png
"""
"""Builds docs/presentation/taster-architecture.pptx: one editable slide of native shapes (opens in Google
Slides via Drive upload), plus a PNG preview drawn from the same layout so text fit can be checked here."""
import sys
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.dml import MSO_LINE
from pptx.oxml.ns import qn
from lxml import etree
from PIL import Image, ImageDraw, ImageFont

OUT = sys.argv[1]
PNG = sys.argv[2]
W, H = 16.0, 9.0

C = dict(
    bg='4A4744', box='383634', text='ECE8E3', muted='B3ACA4', yellow='F2CF4A', file='F7E3A1',
    sand='E9A53A', cmd='F6DF73', ink='1E1E1E', api='3B6FC4', arrow='D9D4CE',
    pass_='3CC46A', block='F25C7A', review='F2B13A', fail='3A3836',
)
SANS, MONO = 'IBM Plex Sans', 'IBM Plex Mono'

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(W), Inches(H)
s = prs.slides.add_slide(prs.slide_layouts[6])
s.background.fill.solid(); s.background.fill.fore_color.rgb = RGBColor.from_string(C['bg'])

ops = []  # for the preview: ('rect', x,y,w,h, fill, border, dashed, radius) / ('text', ...) / ('line', ...)

def rgb(h): return RGBColor.from_string(h)

def rect(x, y, w, h, fill=None, border=None, dashed=False, radius=0.08, bw=1.75):
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    if radius:
        shp.adjustments[0] = min(0.5, radius / min(w, h))
    if fill: shp.fill.solid(); shp.fill.fore_color.rgb = rgb(fill)
    else: shp.fill.background()
    if border:
        shp.line.color.rgb = rgb(border); shp.line.width = Pt(bw)
        if dashed: shp.line.dash_style = MSO_LINE.DASH
    else: shp.line.fill.background()
    shp.shadow.inherit = False
    shp.text_frame.text = ''
    ops.append(('rect', x, y, w, h, fill, border, dashed))
    return shp

def text(x, y, w, h, paras, anchor='top', pad=0.1, align='left', shape=None):
    """paras: list of lists of runs (txt, size, color, bold, mono). Writes into `shape` if given (so the text
    moves with its box in Slides), else a free text box."""
    if shape is None:
        shape = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = shape.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    tf.margin_left = tf.margin_right = Inches(pad)
    tf.margin_top = tf.margin_bottom = Inches(0.06)
    tf.vertical_anchor = {'top': MSO_ANCHOR.TOP, 'middle': MSO_ANCHOR.MIDDLE}[anchor]
    for i, runs in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = {'left': PP_ALIGN.LEFT, 'center': PP_ALIGN.CENTER}[align]
        p.space_after = Pt(2.5)
        for (t, size, color, bold, mono) in runs:
            r = p.add_run(); r.text = t
            f = r.font; f.size = Pt(size); f.bold = bold; f.color.rgb = rgb(color); f.name = MONO if mono else SANS
    ops.append(('text', x, y, w, h, paras, anchor, pad, align))
    return shape

def R(t, size=10, color=None, bold=False, mono=False):
    return (t, size, color or C['text'], bold, mono)

def head(num, name, path=None):
    runs = [R(f'{num}  ' if num else '', 12.5, C['yellow'], True), R(name, 12.5, C['yellow'], True)]
    if path: runs.append(R('   ' + path, 8.5, C['muted'], False, True))
    return runs

def node(x, y, w, h, paras, fill=None, border=None, dashed=False):
    shp = rect(x, y, w, h, fill or C['box'], border, dashed)
    text(x, y, w, h, paras, shape=shp, pad=0.12)
    return shp

def line(x1, y1, x2, y2, arrow=True, color=None, w=2.0):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = rgb(color or C['arrow']); c.line.width = Pt(w)
    if arrow:
        ln = c.line._get_or_add_ln()
        tail = etree.SubElement(ln, qn('a:tailEnd')); tail.set('type', 'triangle'); tail.set('w', 'med'); tail.set('len', 'med')
    ops.append(('line', x1, y1, x2, y2, arrow, color or C['arrow']))

def path(points, color=None):
    for i in range(len(points) - 1):
        line(*points[i], *points[i + 1], arrow=(i == len(points) - 2), color=color)

def tag(x, y, label, fill=None):
    w = 0.13 + 0.075 * len(label)
    shp = rect(x, y, w, 0.26, fill or C['api'], None, radius=0.12)
    text(x, y, w, 0.26, [[R(label, 8, 'FFFFFF', True)]], shape=shp, pad=0.04, anchor='middle', align='center')

F = lambda t: R(t, 9, C['file'], False, True)   # filename / command run
T = lambda t: R(t, 9.5)                          # body text

# ---- title ------------------------------------------------------------------------------------------------
text(0.35, 0.22, 11.5, 0.6, [[R('How TASTER checks a dependency tree', 26, 'ECE8E3', True)]], pad=0.05)
text(0.35, 0.78, 11.8, 0.35, [[R('Every package in the project is installed and run inside a sandbox, recorded, and judged on what it did. All paths below are inside one scratch folder, ', 10, C['muted']), R('/tmp/taster-install-XXXX/', 9, C['file'], False, True), R('.', 10, C['muted'])]], pad=0.05)
# legend
rect(12.35, 0.3, 0.32, 0.22, None, C['sand'], True, 0.04)
text(12.72, 0.24, 3.0, 0.34, [[R('sandbox: no network, fake HOME', 9, C['muted'])]], pad=0.02, anchor='middle')
tag(12.35, 0.66, 'Claude API')
text(13.37, 0.62, 2.4, 0.34, [[R('= a call to Haiku 5.5', 9, C['muted'])]], pad=0.02, anchor='middle')

# ---- column A: command, prepare, install --------------------------------------------------------------------
ax, aw = 0.4, 3.95
cmd = rect(ax, 1.3, 2.9, 0.48, C['cmd'], None, radius=0.06)
text(ax, 1.3, 2.9, 0.48, [[R('taster check [dir]', 15, C['ink'], True, True)]], shape=cmd, anchor='middle', align='center')
node(ax, 2.02, aw, 1.08, [
    head('', 'Pin + download (host)', 'src/install/project.js'),
    [F('npm install --package-lock-only'), T(' writes '), F('install/package-lock.json'), T('. '), F('npm cache add'), T(' saves each tarball to '), F('cache/'), T(' and checks its hash. Nothing is unpacked or run.')],
])
rect(ax, 3.2, aw, 1.7, None, C['sand'], True, 0.1)
text(ax + 0.05, 3.22, aw, 0.27, [[R('SANDBOX', 9, C['sand'], True), R('  MXC / bubblewrap · no network · HOME = home/', 9, C['sand'])]], pad=0.08)
node(ax + 0.15, 3.5, aw - 0.3, 1.32, [
    head('1', 'INSTALL', 'src/install/install.js'),
    [T('Runs '), F('npm ci --offline --dangerously-allow-all-scripts'), T(' on the whole tree. Every install script is run through '), F('bin/traced-sh'), T(', which wraps it in strace. Output: '), F('install/node_modules/'), T(' + '), F('trace/strace.log')],
])
path([(ax + 1.45, 1.78), (ax + 1.45, 2.02)])
path([(ax + 1.45, 3.1), (ax + 1.45, 3.2)])

# ---- column B: per package ----------------------------------------------------------------------------------
bx, bw = 4.75, 4.75
text(bx, 1.2, bw, 0.3, [[R('FOR EVERY INSTALLED PACKAGE', 9, C['muted'], True), R('   (3 and 4 run at the same time)', 9, C['muted'])]], pad=0.02)
node(bx, 1.5, bw, 0.95, [
    head('2', 'METADATA', 'src/metadata/'),
    [T('Reads '), F('node_modules/<pkg>/package.json'), T('. Flags names close to 635 popular packages ('), F('popular.js'), T('), no '), F('repository'), T(' field, a '), F('bin'), T(' named git, '), F('curl | sh'), T(' in scripts.')],
])
claims = node(bx, 2.55, bw, 1.3, [
    head('3', 'CLAIMS', 'src/claims/'),
    [T('Sends '), F('package.json'), T(', '), F('README.md'), T(' and the main file to Claude ('), F('src/llm/claude.js'), T(': no tools, JSON schema, $3 cap) for direct deps and packages whose script ran; others use a static extractor. Output: what it says it does, e.g. "does-not network". '), F('injection.js'), T(' flags text aimed at the AI.')],
])
tag(bx + bw - 1.05, 2.61, 'Claude API')
ex = node(bx, 3.95, bw, 0.95, [
    head('4', 'EXERCISE', 'src/exercise/'),
    [T('Direct dependencies only. Claude writes a test program from the README ('), F('llm-generator.js'), T('); a lint rejects it if it uses net, http, fs, child_process or eval. Then three runs in the sandbox →')],
])
tag(bx + bw - 1.05, 4.01, 'Claude API')
# bus: install -> 2,3,4
busx = 4.55
line(ax + aw, 4.1, busx, 4.1, arrow=False)
line(busx, 1.97, busx, 4.42, arrow=False)
for yy in (1.97, 3.2, 4.42):
    line(busx, yy, bx, yy)

# ---- column C: exercise runs --------------------------------------------------------------------------------
cx, cw = 9.85, 5.75
rect(cx, 1.2, cw, 3.7, None, C['sand'], True, 0.1)
text(cx + 0.05, 1.23, cw, 0.3, [[R('SANDBOX', 9, C['sand'], True), R('  exercise runs, one after another, per direct dependency', 9, C['sand'])]], pad=0.08)
line(bx + bw, 4.42, cx, 4.42)
runs = [
    ('①', 'Load run', [T('Program is only '), F("require('<pkg>')"), T(', then waits 1.5 s. Counts like an install script: SUSPICIOUS here means REVIEW.')]),
    ('②', 'Template API run', [F('template.js'), T(' calls every export with strings, numbers, objects and callbacks (max 200 calls). Only MALICIOUS changes the result.')]),
    ('③', 'Claude API run', [T('The filtered program Claude wrote in step 4, which follows the README. Only MALICIOUS changes the result.')]),
]
ry = 1.55
for sym, name, body in runs:
    node(cx + 0.15, ry, cw - 0.3, 0.8, [[R(sym + '  ' + name, 11.5, C['yellow'], True)], body])
    ry += 0.88
text(cx + 0.15, ry - 0.02, cw - 0.3, 0.6, [[R('Each run: program saved as ', 8.5, C['muted']), R('install/.taster-exercise-N.cjs', 8.5, C['file'], False, True), R(', recorded to ', 8.5, C['muted']), R('trace/exercise-N.log', 8.5, C['file'], False, True), R('. Guards: process.exit is stubbed, timers are fast-forwarded to 1 s, and a 15-20 s deadline ends the run.', 8.5, C['muted'])]], pad=0.04)

# ---- row 2 -----------------------------------------------------------------------------------------------------
y2, h2 = 5.35, 2.35
busy = 5.12
line(ax + 1.45, 4.9, ax + 1.45, y2)                      # install -> trace
line(cx + cw / 2, 4.9, cx + cw / 2, busy, arrow=False)   # exercise runs -> bus
line(cx + cw / 2, busy, ax + 1.45, busy, arrow=False)

tx, tw = 0.4, 2.35
node(tx, y2, tw, h2, [
    head('5', 'TRACE', ''),
    [T('strace logs each system call with its arguments and result:')],
    [F('openat("…/.ssh/id_rsa")'), T('\n'), F('= -1 ENOENT')],
    [F('connect(192.0.2.1:443)'), T('\n'), F('= -1 ENETUNREACH')],
    [T('Files: '), F('trace/strace.log'), T(', '), F('trace/exercise-N.log')],
])
nx, nw = 3.05, 2.85
node(nx, y2, nw, h2, [
    head('6', 'NORMALIZE', 'src/trace/normalize.js'),
    [T('Keeps the file, network, DNS and process events, and tags each with who did it: '), F('lifecycle:<pkg>:postinstall'), T(' or '), F('exercise:<pkg>'), T('. Paths like '), F('~/.ssh'), T(', '), F('~/.aws'), T(', '), F('~/.npmrc'), T(' are tagged as credentials.')],
    [T('Output: Evidence ('), F('evidence.json'), T(' for the install)')],
])
mx, mw = 6.2, 3.6
mh = (h2 - 0.15) / 2
node(mx, y2, mw, mh, [
    head('7', 'COMPARE', 'src/compare/compare.js'),
    [T('Claims (3) vs Evidence (6). "Works offline" + a '), F('connect()'), T(' → CLAIM_CONTRADICTED. Reading credentials is never excused. Injection text → INJECTION_ATTEMPT.')],
])
node(mx, y2 + mh + 0.15, mw, mh, [
    head('8a', 'RULES', 'src/verdict/verdict.js'),
    [T('Fixed rules over each Evidence: CRED_ACCESS, EXFIL_PATTERN, PERSISTENCE_WRITE, NETWORK_OUT… → SAFE / SUSPICIOUS / MALICIOUS. Blocked attempts count. Install result: '), F('verdict.json')],
])
jx, jw = 10.1, 2.85
node(jx, y2, jw, h2, [
    head('8b', 'JEV', 'src/jev/'),
    [T('A logistic regression over 65 numbers from stages 2, 3, 6, 7 and 8a, with weights from '), F('weights.json'), T(' → p(malicious).')],
    [T('≤ 0.05 ALLOW, ≥ 0.90 BLOCK, else MANUAL_REVIEW. The weights are a placeholder, so it can agree with the rules or ask for review, never overrule them. No API call.')],
])
kx, kw = 13.25, 2.35
node(kx, y2, kw, h2, [
    head('', 'COMBINE', ''),
    [F('combineOutcome()'), T(' in '), F('src/pipeline/pipeline.js'), T('. Every stage adds reasons; the worst wins:')],
    [R('BLOCKED > FAILED > REVIEW > PASS', 9.5, C['text'], True)],
    [T('Writes '), F('report.json'), T(' with every stage\'s output.')],
])
mid = y2 + h2 / 2
line(tx + tw, mid, nx, mid)
line(nx + nw, mid, nx + nw + 0.15, mid, arrow=False)
line(nx + nw + 0.15, y2 + mh / 2, nx + nw + 0.15, y2 + mh + 0.15 + mh / 2, arrow=False)
line(nx + nw + 0.15, y2 + mh / 2, mx, y2 + mh / 2)
line(nx + nw + 0.15, y2 + mh + 0.15 + mh / 2, mx, y2 + mh + 0.15 + mh / 2)
line(mx + mw, y2 + mh / 2, jx, y2 + mh / 2)
line(mx + mw, y2 + mh + 0.15 + mh / 2, jx, y2 + mh + 0.15 + mh / 2)
line(jx + jw, mid, kx, mid)

# ---- output row ------------------------------------------------------------------------------------------------
oy, oh = 7.95, 0.85
rect(0.4, oy - 0.1, 15.2, oh + 0.2, None, '6E6A65', False, 0.06, bw=1.0)
path([(kx + kw / 2, y2 + h2), (kx + kw / 2, 7.78), (1.6, 7.78), (1.6, oy)])
text(0.5, oy, 3.6, oh, [
    [R('OUTPUT', 12.5, C['yellow'], True)],
    [T('Terminal: one row per package + "Why:" lines naming the stage. Details: '), F('report.json'), T('; '), F('--json'), T(' prints it.')],
], pad=0.08)
outs = [
    ('PASS', 'exit 0', 'No stage raised a reason. Safe to run npm ci.', C['pass_'], C['ink']),
    ('BLOCKED', 'exit 1', 'Rules said MALICIOUS (install or any run), or Jev said BLOCK.', C['block'], C['ink']),
    ('REVIEW', 'exit 2', 'SUSPICIOUS install or load run, a HIGH compare or metadata finding, or Jev MANUAL_REVIEW.', C['review'], C['ink']),
    ('FAILED', 'exit 3', 'Install failed, a run timed out or left no trace, or a stage crashed. Never a pass.', C['fail'], C['text']),
]
ox, ow = 4.25, 2.75
for name, code, why, fill, ink in outs:
    shp = rect(ox, oy, ow, oh, fill, None, radius=0.08)
    text(ox, oy, ow, oh, [[R(name, 12, ink, True), R('  ' + code, 10, ink)], [R(why, 9, ink)]], shape=shp, pad=0.1, anchor='middle')
    ox += ow + 0.1

prs.save(OUT)

# ---- preview -----------------------------------------------------------------------------------------------------
DPI = 100
img = Image.new('RGB', (int(W * DPI), int(H * DPI)), '#' + C['bg'])
d = ImageDraw.Draw(img)
fonts = {}
def font(size, bold, mono):
    key = (size, bold, mono)
    if key not in fonts:
        name = ('DejaVuSansMono' if mono else 'DejaVuSans') + ('-Bold' if bold else '')
        fonts[key] = ImageFont.truetype(f'/usr/share/fonts/truetype/dejavu/{name}.ttf', int(size * DPI / 72 * 0.93))
    return fonts[key]
P = lambda v: int(v * DPI)
problems = []
for op in ops:
    if op[0] == 'rect':
        _, x, y, w, h, fill, border, dashed = op
        d.rounded_rectangle([P(x), P(y), P(x + w), P(y + h)], radius=8, fill=('#' + fill) if fill else None,
                            outline=('#' + border) if border else None, width=2 if border else 0)
    elif op[0] == 'line':
        _, x1, y1, x2, y2, arrow, col = op
        d.line([P(x1), P(y1), P(x2), P(y2)], fill='#' + col, width=2)
        if arrow:
            import math
            a = math.atan2(y2 - y1, x2 - x1); L = 9
            pts = [(P(x2), P(y2)), (P(x2) - L * math.cos(a - 0.45), P(y2) - L * math.sin(a - 0.45)), (P(x2) - L * math.cos(a + 0.45), P(y2) - L * math.sin(a + 0.45))]
            d.polygon(pts, fill='#' + col)
for op in ops:
    if op[0] != 'text':
        continue
    _, x, y, w, h, paras, anchor, pad, align = op
    maxw = P(w - 2 * pad)
    lines = []  # list of (list of (word, font, color), height)
    for runs in paras:
        cur, curw, lh = [], 0, 0
        for (t, size, color, bold, mono) in runs:
            f = font(size, bold, mono); lh = max(lh, size * 1.25 * DPI / 72)
            for part in t.replace('\n', ' \n ').split(' '):
                if part == '\n':
                    lines.append((cur, lh)); cur, curw = [], 0; continue
                if part == '':
                    continue
                word = part + ' '
                ww = d.textlength(word, font=f)
                if curw + ww > maxw and cur:
                    lines.append((cur, lh)); cur, curw = [], 0
                cur.append((word, f, color, ww)); curw += ww
        lines.append((cur, lh))
        lines.append(([], 2.5 * DPI / 72))
    total = sum(lh for _, lh in lines)
    yy = P(y + 0.06) + (max(0, (P(h - 0.12) - total) / 2) if anchor == 'middle' else 0)
    if total > P(h - 0.12) + 2:
        problems.append(f'OVERFLOW {total / DPI:.2f}in > {h - 0.12:.2f}in: ' + ''.join(r[0] for r in paras[0])[:40])
    for words, lh in lines:
        linew = sum(wd[3] for wd in words)
        xx = P(x + pad) + ((maxw - linew) / 2 if align == 'center' else 0)
        for (word, f, color, ww) in words:
            d.text((xx, yy), word, font=f, fill='#' + color); xx += ww
        yy += lh
img.save(PNG)
print('\n'.join(problems) or 'no overflow')
