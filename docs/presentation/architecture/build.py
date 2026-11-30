"""Builds the editable TASTER architecture slide (native shapes, opens in Google Slides via a Drive upload) and
an approximate preview PNG drawn from the same layout, to check text fit without PowerPoint.

    python3 -m venv v && v/bin/pip install python-pptx pillow
    v/bin/python docs/presentation/architecture/build.py docs/presentation/architecture/taster-architecture.pptx docs/presentation/architecture/preview.png

The slide is kept short enough to read from the back of a room: one line and at most one file per box.
The detail (commands, source files, every file written) is in the speaker notes.
"""
import math
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.dml import MSO_LINE
from pptx.oxml.ns import qn
from lxml import etree
from PIL import Image, ImageDraw, ImageFont

OUT, PNG = sys.argv[1], sys.argv[2]
W, H = 13.333, 7.5
C = dict(bg='4A4744', box='363432', text='EEEAE5', muted='B8B1A9', yellow='F2CF4A', file='F7E3A1',
         sand='E9A53A', cmd='F6DF73', ink='1E1E1E', api='3B6FC4', arrow='D9D4CE',
         pass_='3CC46A', block='F25C7A', review='F2B13A', fail='2E2C2A')
SANS, MONO = 'IBM Plex Sans', 'IBM Plex Mono'
TITLE, BODY, FILE = 17, 13, 12

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(W), Inches(H)
s = prs.slides.add_slide(prs.slide_layouts[6])
s.background.fill.solid(); s.background.fill.fore_color.rgb = RGBColor.from_string(C['bg'])
ops = []
rgb = RGBColor.from_string

def rect(x, y, w, h, fill=None, border=None, dashed=False, radius=0.1, bw=2.0):
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.adjustments[0] = min(0.5, radius / min(w, h))
    if fill: shp.fill.solid(); shp.fill.fore_color.rgb = rgb(fill)
    else: shp.fill.background()
    if border:
        shp.line.color.rgb = rgb(border); shp.line.width = Pt(bw)
        if dashed: shp.line.dash_style = MSO_LINE.DASH
    else: shp.line.fill.background()
    shp.shadow.inherit = False
    ops.append(('rect', x, y, w, h, fill, border))
    return shp

def text(x, y, w, h, paras, anchor='top', pad=0.12, align='left', shape=None):
    shape = shape or s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = shape.text_frame
    tf.word_wrap = True; tf.auto_size = None
    tf.margin_left = tf.margin_right = Inches(pad); tf.margin_top = tf.margin_bottom = Inches(0.07)
    tf.vertical_anchor = {'top': MSO_ANCHOR.TOP, 'middle': MSO_ANCHOR.MIDDLE}[anchor]
    for i, runs in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = {'left': PP_ALIGN.LEFT, 'center': PP_ALIGN.CENTER}[align]
        p.space_after = Pt(3)
        for (t, size, color, bold, mono) in runs:
            r = p.add_run(); r.text = t
            f = r.font; f.size = Pt(size); f.bold = bold; f.color.rgb = rgb(color); f.name = MONO if mono else SANS
    ops.append(('text', x, y, w, h, paras, anchor, pad, align))
    return shape

def R(t, size=BODY, color=None, bold=False, mono=False): return (t, size, color or C['text'], bold, mono)
def F(t): return R(t, FILE, C['file'], False, True)

def node(x, y, w, h, title, desc=None, file=None, fill=None, anchor='top'):
    paras = [[R(title, TITLE, C['yellow'], True)]]
    if desc: paras.append([R(desc)])
    if file: paras.append([F(file)])
    shp = rect(x, y, w, h, fill or C['box'])
    text(x, y, w, h, paras, shape=shp, anchor=anchor)

def line(x1, y1, x2, y2, arrow=True):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = rgb(C['arrow']); c.line.width = Pt(2.25)
    if arrow:
        t = etree.SubElement(c.line._get_or_add_ln(), qn('a:tailEnd')); t.set('type', 'triangle'); t.set('w', 'med'); t.set('len', 'med')
    ops.append(('line', x1, y1, x2, y2, arrow))

def path(pts):
    for i in range(len(pts) - 1): line(*pts[i], *pts[i + 1], arrow=(i == len(pts) - 2))

def tag(x, y, label='Claude API'):
    w = 0.2 + 0.085 * len(label)
    shp = rect(x, y, w, 0.3, C['api'], radius=0.15)
    text(x, y, w, 0.3, [[R(label, 10, 'FFFFFF', True)]], shape=shp, pad=0.03, anchor='middle', align='center')

def label(x, y, w, t, color):
    text(x, y, w, 0.32, [[R(t, 11, color, True)]], pad=0.1)

# ---- title + legend ------------------------------------------------------------------------------------------
text(0.3, 0.18, 9.3, 0.65, [[R('How TASTER checks a dependency tree', 28, C['text'], True)]], pad=0.08)
rect(9.75, 0.33, 0.42, 0.28, None, C['sand'], True, 0.06)
text(10.22, 0.27, 3.0, 0.4, [[R('sandbox: no network', 12, C['muted'])]], pad=0.04, anchor='middle')
tag(9.75, 0.72)
text(10.95, 0.67, 2.3, 0.4, [[R('= calls Claude', 12, C['muted'])]], pad=0.04, anchor='middle')

# ---- row 1 -------------------------------------------------------------------------------------------------------
y1, y1b = 1.2, 3.85
ax, aw = 0.4, 2.9
cmd = rect(ax, y1, aw, 0.55, C['cmd'], radius=0.08)
text(ax, y1, aw, 0.55, [[R('taster check', 17, C['ink'], True, True)]], shape=cmd, anchor='middle', align='center')
rect(ax, 2.0, aw, y1b - 2.0, None, C['sand'], True, 0.12)
label(ax, 2.03, aw, 'SANDBOX · traced (stage 5)', C['sand'])
node(ax + 0.15, 2.4, aw - 0.3, y1b - 2.55, '1  INSTALL', 'npm install with install scripts on')
path([(ax + aw / 2, y1 + 0.55), (ax + aw / 2, 2.0)])

bx, bw = 3.75, 3.85
label(bx - 0.1, y1 - 0.08, bw, 'FOR EACH PACKAGE', C['muted'])
bh, gap = 0.72, 0.12
by = [y1 + 0.28 + i * (bh + gap) for i in range(3)]
node(bx, by[0], bw, bh, '2  METADATA', 'Look-alike name? No source repo?')
node(bx, by[1], bw, bh, '3  CLAIMS', 'What does the README say it does?')
tag(bx + bw - 1.3, by[1] + 0.1)
node(bx, by[2], bw, bh, '4  EXERCISE', 'Claude writes a test program')
tag(bx + bw - 1.3, by[2] + 0.1)
busx = 3.52
line(ax + aw, 3.12, busx, 3.12, arrow=False)
line(busx, by[0] + bh / 2, busx, by[2] + bh / 2, arrow=False)
for yy in by: line(busx, yy + bh / 2, bx, yy + bh / 2)

cx, cw = 7.95, W - 0.4 - 7.95
rect(cx, y1, cw, y1b - y1, None, C['sand'], True, 0.12)
label(cx, y1 + 0.03, cw, 'SANDBOX · traced (stage 5) · run the package 3 ways', C['sand'])
rh = 0.54
runs = [('①  Load it', 'require() and wait'), ('②  Call everything', 'every function, simple inputs'), ("③  Claude's program", 'uses it like a real app')]
for i, (t, d) in enumerate(runs):
    yy = y1 + 0.42 + i * (rh + 0.08)
    shp = rect(cx + 0.15, yy, cw - 0.3, rh, C['box'])
    text(cx + 0.15, yy, cw - 0.3, rh, [[R(t, 15, C['yellow'], True), R('   ' + d, BODY, C['text'])]], shape=shp, anchor='middle')
# (the log file is named on the arrow below)
line(bx + bw, by[2] + bh / 2, cx, by[2] + bh / 2)

# ---- row 2 -------------------------------------------------------------------------------------------------------
# No separate TRACE box: strace records DURING the sandbox runs above, so each sandbox hands its log file
# straight to NORMALIZE, and the arrows are labelled with the file they carry.
y2, h2 = 4.45, 1.5
bus = 4.22
cols = 4; gx = 0.3; colw = (W - 0.8 - gx * (cols - 1)) / cols
xs = [0.4 + i * (colw + gx) for i in range(cols)]
nxc = xs[0] + colw / 2
line(nxc, y1b, nxc, y2)
line(cx + cw / 2, y1b, cx + cw / 2, bus, arrow=False)
line(cx + cw / 2, bus, nxc, bus, arrow=False)
text(nxc + 0.05, y1b + 0.0, 2.2, 0.3, [[F('trace/strace.log')]], pad=0.04)
text(cx + cw / 2 + 0.05, y1b - 0.02, 2.6, 0.3, [[F('trace/exercise-N.log')]], pad=0.04)
node(xs[0], y2, colw, h2, '6  NORMALIZE', 'strace logs → facts: files, network, programs, and who did each', 'evidence.json')
hh = (h2 - 0.12) / 2
node(xs[1], y2, colw, hh, '7  COMPARE', 'said vs. did')
node(xs[1], y2 + hh + 0.12, colw, hh, '8a  RULES', 'fixed rules → verdict')
node(xs[2], y2, colw, h2, '8b  JEV', 'learned second opinion; cannot overrule the rules', 'weights.json')
node(xs[3], y2, colw, h2, 'COMBINE', 'the worst result wins', 'report.json')
mid = y2 + h2 / 2
fx = xs[0] + colw + gx / 2
line(xs[0] + colw, mid, fx, mid, arrow=False)
line(fx, y2 + hh / 2, fx, y2 + hh + 0.12 + hh / 2, arrow=False)
line(fx, y2 + hh / 2, xs[1], y2 + hh / 2)
line(fx, y2 + hh + 0.12 + hh / 2, xs[1], y2 + hh + 0.12 + hh / 2)
line(xs[1] + colw, y2 + hh / 2, xs[2], y2 + hh / 2)
line(xs[1] + colw, y2 + hh + 0.12 + hh / 2, xs[2], y2 + hh + 0.12 + hh / 2)
line(xs[2] + colw, mid, xs[3], mid)

# ---- outcomes ----------------------------------------------------------------------------------------------------
oy, oh = 6.3, 0.85
path([(xs[3] + colw / 2, y2 + h2), (xs[3] + colw / 2, 6.1), (W / 2, 6.1), (W / 2, oy)])
outs = [('PASS', '0', 'safe to install', C['pass_'], C['ink']), ('BLOCKED', '1', 'malicious: do not install', C['block'], C['ink']),
        ('REVIEW', '2', 'a person should look', C['review'], C['ink']), ('FAILED', '3', "check couldn't finish", C['fail'], C['text'])]
ow = (W - 0.8 - 0.2 * 3) / 4
for i, (n, code, why, fill, ink) in enumerate(outs):
    x = 0.4 + i * (ow + 0.2)
    shp = rect(x, oy, ow, oh, fill, radius=0.1)
    text(x, oy, ow, oh, [[R(n, 18, ink, True), R('  exit ' + code, 12, ink)], [R(why, BODY, ink)]], shape=shp, anchor='middle', align='center')

# ---- speaker notes: the detail that does not fit on a projected slide ---------------------------------------------
s.notes_slide.notes_text_frame.text = """All files live in one scratch folder per run: /tmp/taster-install-XXXX/

Before the sandbox (host, src/install/project.js): npm install --package-lock-only writes package-lock.json; npm cache add downloads every tarball into cache/ and checks its integrity hash. Nothing is unpacked or run.

1 INSTALL (src/install/install.js): npm ci --offline --dangerously-allow-all-scripts inside MXC/bubblewrap. No network, HOME is a fake empty folder. Every install script runs through bin/traced-sh, which wraps it in strace -> trace/strace.log.

2 METADATA (src/metadata/): reads each node_modules/<pkg>/package.json. Typosquat against 635 popular names (popular.js), missing repository field, a bin named git, curl | sh in scripts.

3 CLAIMS (src/claims/): package.json + README + main file go to Claude Haiku 5.5 through src/llm/claude.js (no tools, JSON schema, $3 spend cap) for direct dependencies and packages whose install script ran; a static extractor for the rest. injection.js flags text aimed at the AI. Claude's answer is the package's own story, never a verdict.

4 EXERCISE (src/exercise/): direct dependencies only. Claude writes a test program from the README (llm-generator.js); a lint rejects it if it uses net, http, fs, child_process or eval. Three sandbox runs, one after another: (1) load: require() only, judged like an install script; (2) template.js calls every export; (3) Claude's program. Each program is saved as install/.taster-exercise-N.cjs and recorded to trace/exercise-N.log. Steps 3 and 4 run at the same time.

5 TRACE (no box of its own: strace records during stage 1 and each stage 4 run, so the sandbox boxes say 'traced'): strace lines such as openat(".../.ssh/id_rsa") = -1 ENOENT and connect(192.0.2.1:443) = -1 ENETUNREACH.

6 NORMALIZE (src/trace/normalize.js): keeps file, network, DNS and process events, tags credential paths (~/.ssh, ~/.aws, ~/.npmrc), and labels the origin: lifecycle:<pkg>:postinstall or exercise:<pkg>. Install Evidence -> evidence.json.

7 COMPARE (src/compare/compare.js): Claims vs Evidence. "Works offline" + connect() -> CLAIM_CONTRADICTED. Credential access is never excused. Injection text -> INJECTION_ATTEMPT.

8a RULES (src/verdict/verdict.js): CRED_ACCESS, EXFIL_PATTERN, PERSISTENCE_WRITE, NETWORK_OUT ... -> SAFE / SUSPICIOUS / MALICIOUS. Blocked attempts count. Install verdict -> verdict.json.

8b JEV (src/jev/): logistic regression over 65 features from stages 2, 3, 6, 7, 8a, weights in weights.json. p <= 0.05 ALLOW, >= 0.90 BLOCK, else MANUAL_REVIEW. Placeholder weights: it may agree with the rules or ask for review, never overrule them. No API call.

COMBINE (combineOutcome() in src/pipeline/pipeline.js): BLOCKED > FAILED > REVIEW > PASS. Writes report.json; taster check --json prints it.

PASS: no stage raised a reason. BLOCKED: rules MALICIOUS at install or in any run, or Jev BLOCK. REVIEW: SUSPICIOUS install or load run, HIGH compare or metadata finding, Jev MANUAL_REVIEW. FAILED: install failed, a run timed out or left no trace, or a stage crashed."""

prs.save(OUT)

# ---- preview (approximate: DejaVu in place of Plex) ------------------------------------------------------------------
DPI = 110
img = Image.new('RGB', (int(W * DPI), int(H * DPI)), '#' + C['bg'])
d = ImageDraw.Draw(img)
P = lambda v: int(v * DPI)
fonts = {}
def font(size, bold, mono):
    k = (size, bold, mono)
    if k not in fonts:
        n = ('DejaVuSansMono' if mono else 'DejaVuSans') + ('-Bold' if bold else '')
        fonts[k] = ImageFont.truetype(f'/usr/share/fonts/truetype/dejavu/{n}.ttf', int(size * DPI / 72 * 0.93))
    return fonts[k]
problems = []
for op in ops:
    if op[0] == 'rect':
        _, x, y, w, h, fill, border = op
        d.rounded_rectangle([P(x), P(y), P(x + w), P(y + h)], radius=9, fill=('#' + fill) if fill else None, outline=('#' + border) if border else None, width=2 if border else 0)
    elif op[0] == 'line':
        _, x1, y1, x2, y2, arrow = op
        d.line([P(x1), P(y1), P(x2), P(y2)], fill='#' + C['arrow'], width=3)
        if arrow:
            a = math.atan2(y2 - y1, x2 - x1); L = 11
            d.polygon([(P(x2), P(y2)), (P(x2) - L * math.cos(a - .45), P(y2) - L * math.sin(a - .45)), (P(x2) - L * math.cos(a + .45), P(y2) - L * math.sin(a + .45))], fill='#' + C['arrow'])
for op in ops:
    if op[0] != 'text': continue
    _, x, y, w, h, paras, anchor, pad, align = op
    maxw = P(w - 2 * pad); lines = []
    for runs in paras:
        cur, cw_, lh = [], 0, 0
        for (t, size, color, bold, mono) in runs:
            f = font(size, bold, mono); lh = max(lh, size * 1.22 * DPI / 72)
            for part in t.split(' '):
                if not part: continue
                word = part + ' '; ww = d.textlength(word, font=f)
                if cw_ + ww > maxw and cur: lines.append((cur, lh)); cur, cw_ = [], 0
                cur.append((word, f, color, ww)); cw_ += ww
        lines.append((cur, lh)); lines.append(([], 3 * DPI / 72))
    lines.pop()
    total = sum(l for _, l in lines)
    if total > P(h - 0.14) + 2: problems.append(f'OVERFLOW {total / DPI:.2f} > {h - 0.14:.2f}: ' + paras[0][0][0])
    yy = P(y + 0.07) + (max(0, (P(h - 0.14) - total) / 2) if anchor == 'middle' else 0)
    for words, lh in lines:
        lw = sum(wd[3] for wd in words); xx = P(x + pad) + ((maxw - lw) / 2 if align == 'center' else 0)
        for (word, f, color, ww) in words: d.text((xx, yy), word, font=f, fill='#' + color); xx += ww
        yy += lh
img.save(PNG)
print('\n'.join(problems) or 'no overflow')
