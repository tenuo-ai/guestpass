"""Draws the guestpass lockup as it appears in the site header (.brand):
the notched mark with a Georgia Bold "g", 9px gap, "guestpass" in Helvetica
Neue Bold at 29px with -1.5px letter spacing, centred on the mark. Text is
converted to outlines so the image looks the same without the fonts.
scripts/make-logo.py docs/media (macOS: reads its system Georgia and Helvetica Neue)"""
import sys
from fontTools.ttLib import TTFont, TTCollection
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

out = sys.argv[1]
georgia = TTFont("/System/Library/Fonts/Supplemental/Georgia Bold.ttf")
helv = TTCollection("/System/Library/Fonts/HelveticaNeue.ttc").fonts[1]  # Bold


def run(font, text, size, x, baseline, tracking=0.0):
    """Path data for `text` at `size` px, starting at x on `baseline`."""
    gs, cmap = font.getGlyphSet(), font.getBestCmap()
    s = size / font["head"].unitsPerEm
    pen = SVGPathPen(gs, ntos=lambda v: ('%.2f' % v).rstrip('0').rstrip('.'))
    for ch in text:
        name = cmap[ord(ch)]
        gs[name].draw(TransformPen(pen, (s, 0, 0, -s, x, baseline)))
        x += gs[name].width * s + tracking
    return pen.getCommands(), x - tracking


def width(font, text, size, tracking=0.0):
    return run(font, text, size, 0, 0, tracking)[1]


# The mark: 24 x 30, as the favicon draws it.
MARK = "M0 0h24v12l-3.4 3L24 18v12H0V18l3.4-3L0 12z"
gw = width(georgia, "g", 23)
g_path, _ = run(georgia, "g", 23, 12 - gw / 2, 21)

# The wordmark, vertically centred on the mark as inline-flex does.
size, track, gap = 29, -1.5, 9
hh = helv["hhea"]
s = size / helv["head"].unitsPerEm
baseline = 15 + (hh.ascent + hh.descent) / 2 * s  # descent is negative
word_path, end = run(helv, "guestpass", size, 24 + gap, baseline, track)

# Bounds of everything, for a tight viewBox.
top = min(0, baseline - hh.ascent * s)
bottom = max(30, baseline - hh.descent * s)
pad = 1
vb = f"0 {top - pad:.2f} {end + pad:.2f} {bottom - top + 2 * pad:.2f}"

# The mark is navy with a white "g" on light backgrounds and the reverse on
# dark ones, where a navy tile would disappear.
NAVY, WHITE = "#001848", "#fff"

# The README pairs this mark with a heading in the page's own text color, so
# the one file follows the reader's light or dark setting.
with open(f"{out}/guestpass-mark.svg", "w") as mark:
    mark.write(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 30">'
        f"<style>.t{{fill:{NAVY}}}.g{{fill:{WHITE}}}"
        f"@media (prefers-color-scheme:dark){{.t{{fill:{WHITE}}}.g{{fill:{NAVY}}}}}</style>"
        # The fills are what shows where a viewer ignores the stylesheet.
        f'<path class="t" fill="{NAVY}" d="{MARK}"/>'
        f'<path class="g" fill="{WHITE}" d="{g_path}"/>'
        "</svg>\n"
    )

for name, ink, tile, glyph in (("light", "#222521", NAVY, WHITE), ("dark", "#f5f3ed", WHITE, NAVY)):
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}" role="img" aria-label="guestpass">'
        f'<path fill="{tile}" d="{MARK}"/>'
        f'<path fill="{glyph}" d="{g_path}"/>'
        f'<path fill="{ink}" d="{word_path}"/>'
        "</svg>\n"
    )
    open(f"{out}/guestpass-logo-{name}.svg", "w").write(svg)
print("viewBox", vb)
