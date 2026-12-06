#!/usr/bin/env python3
"""Rebuild the CMDdy brand assets from the approved reference art.

Requirements: Python 3, Pillow, NumPy, SciPy, Matplotlib, and Inkscape.
The tracing step is deterministic; every exported logo uses the SAME geometry.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import math
import subprocess
import tempfile
import xml.sax.saxutils as xmlutils

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageDraw, ImageFont
from scipy import ndimage


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "source" / "approved-reference.png"

COLORS = {
    "background": "#FFFFFF",
    "navy": "#0A354C",
    "teal": "#01879B",
    "coral": "#DE535E",
}

DARK_COLORS = {
    "navy": "#F5F2E9",  # Reversed text and inner network
    "teal": "#4CB9C9",
    "coral": "#FF8273",
}

ACCENT_COLORS = {"navy": COLORS["teal"], "teal": COLORS["teal"], "coral": COLORS["teal"]}
WHITE_COLORS = {"navy": "#FFFFFF", "teal": "#FFFFFF", "coral": "#FFFFFF"}
BLACK_COLORS = {"navy": "#0B1720", "teal": "#0B1720", "coral": "#0B1720"}

# The center below is calculated from the approved reference's icon silhouette.
ICON_CX, ICON_CY = 366.5, 392.5
ICON_VIEWBOX = "-352.5 -352.5 705 705"
LOCKUP_VIEWBOX = "40 60 1910 680"
WORDMARK_VIEWBOX = "690 205 1270 475"


def ensure_dirs() -> None:
    for p in [
        "logos/svg", "logos/png", "logos/wordmarks", "animation",
        "previews", "icons", "source",
    ]:
        (ROOT / p).mkdir(parents=True, exist_ok=True)


def _rdp_open(points: np.ndarray, eps: float) -> np.ndarray:
    """Simplify one open contour without changing the overall shape."""
    if len(points) < 3:
        return points
    a, b = points[0], points[-1]
    ab = b - a
    norm = np.linalg.norm(ab)
    if norm < 1e-8:
        distances = np.linalg.norm(points[1:-1] - a, axis=1)
    else:
        rel = points[1:-1] - a
        distances = np.abs(rel[:, 0] * ab[1] - rel[:, 1] * ab[0]) / norm
    index = int(np.argmax(distances)) + 1
    if len(distances) == 0 or distances.max() <= eps:
        return points[[0, -1]]
    left = _rdp_open(points[: index + 1], eps)
    right = _rdp_open(points[index:], eps)
    return np.vstack([left[:-1], right])


def _simplify_ring(points: np.ndarray, eps: float = 1.15) -> np.ndarray:
    if len(points) < 4:
        return points
    ring = points[:-1] if np.allclose(points[0], points[-1]) else points
    if len(ring) < 4:
        return ring
    # Split the closed ring into two open arcs to avoid zero-length RDP chords.
    farthest = int(np.argmax(np.linalg.norm(ring - ring[0], axis=1)))
    if farthest < 2 or farthest >= len(ring) - 2:
        farthest = len(ring) // 2
    first = _rdp_open(ring[:farthest + 1], eps)
    second = _rdp_open(np.vstack([ring[farthest:], ring[0]]), eps)
    return np.vstack([first[:-1], second[:-1]])


def _trace_component(mask: np.ndarray, x_offset: int, y_offset: int) -> list[np.ndarray]:
    padded = np.pad(mask.astype(float), 2)
    fig, ax = plt.subplots(figsize=(2, 2))
    contours = ax.contour(padded, levels=[0.5])
    segments = contours.allsegs[0]
    plt.close(fig)
    rings = []
    for segment in segments:
        if len(segment) < 8:
            continue
        ring = _simplify_ring(segment)
        ring[:, 0] += x_offset - 2
        ring[:, 1] += y_offset - 2
        rings.append(ring)
    return rings


def _path_data(rings: list[np.ndarray], cx: float = 0, cy: float = 0) -> str:
    subpaths = []
    for ring in rings:
        pts = [f"{x-cx:.1f},{y-cy:.1f}" for x, y in ring]
        subpaths.append("M" + " L".join(pts) + " Z")
    return " ".join(subpaths)


def trace_reference() -> list[dict]:
    array = np.asarray(Image.open(SOURCE).convert("RGB"), dtype=np.int16)
    centers = np.array([
        [253, 253, 255], [8, 55, 78], [2, 137, 152], [220, 81, 92]
    ], dtype=np.int16)
    scores = np.square((array[:, :, None, :] - centers[None, None, :, :]).astype(np.int32)).sum(-1)
    classes = scores.argmin(axis=2)
    parts = []
    for idx, color in [(1, "navy"), (2, "teal"), (3, "coral")]:
        mask = classes == idx
        labeled, _ = ndimage.label(mask)
        for component_id, sl in enumerate(ndimage.find_objects(labeled), start=1):
            if sl is None:
                continue
            component = labeled[sl] == component_id
            area = int(component.sum())
            if area < 500:
                continue  # Anti-alias remnants, not part of the approved artwork.
            x0, x1 = sl[1].start, sl[1].stop
            y0, y1 = sl[0].start, sl[0].stop
            rings = _trace_component(component, x0, y0)
            if not rings:
                continue
            if x1 < 700:
                group = "inner-network" if color == "navy" else "outer-vanes"
            elif y0 >= 535:
                group = "wedge-signature"
            else:
                group = "wordmark"
            parts.append({
                "group": group, "color": color, "rings": rings,
                "bounds": (x0, y0, x1, y1), "area": area,
            })
    expected = {"outer-vanes": 6, "inner-network": 1, "wordmark": 5, "wedge-signature": 3}
    counts = defaultdict(int)
    for part in parts:
        counts[part["group"]] += 1
    assert dict(counts) == expected, f"Unexpected trace components: {dict(counts)}"
    return parts


def _svg_root(contents: str, viewbox: str, title: str = "CMDdy", extra: str = "") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{viewbox}" '
        'role="img" aria-labelledby="title">\n'
        f'  <title id="title">{xmlutils.escape(title)}</title>\n'
        f'{extra}{contents}\n</svg>\n'
    )


def paths_markup(parts: list[dict], palette: dict[str, str], names: list[str], centered=False) -> str:
    lines = []
    for name in names:
        chosen = [part for part in parts if part["group"] == name]
        lines.append(f'  <g id="{name}">')
        for n, part in enumerate(chosen, 1):
            d = _path_data(part["rings"], ICON_CX if centered else 0, ICON_CY if centered else 0)
            color = palette[part["color"]]
            lines.append(f'    <path id="{name}-{n}" fill="{color}" fill-rule="evenodd" d="{d}"/>')
        lines.append("  </g>")
    return "\n".join(lines)


def write_svg(path: Path, svg: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(svg, encoding="utf-8")


def create_svgs(parts: list[dict]) -> None:
    groups = ["outer-vanes", "inner-network", "wordmark", "wedge-signature"]
    styles = {
        "logo-primary": COLORS,
        "logo-light": COLORS,
        "logo-dark": DARK_COLORS,
        "logo-monochrome-white": WHITE_COLORS,
        "logo-monochrome-black": BLACK_COLORS,
        "logo-accent": ACCENT_COLORS,
    }
    for filename, palette in styles.items():
        content = paths_markup(parts, palette, groups)
        write_svg(ROOT / "logos" / "svg" / f"{filename}.svg", _svg_root(content, LOCKUP_VIEWBOX))

    icon_groups = ["outer-vanes", "inner-network"]
    for name, palette in [("logo-icon", COLORS), ("logo-icon-dark", DARK_COLORS), ("logo-icon-white", WHITE_COLORS)]:
        content = paths_markup(parts, palette, icon_groups, centered=True)
        write_svg(ROOT / "logos" / "svg" / f"{name}.svg", _svg_root(content, ICON_VIEWBOX, "CMDdy standalone icon"))

    write_svg(ROOT / "logos" / "wordmarks" / "cmddy.svg",
              _svg_root(paths_markup(parts, COLORS, ["wordmark", "wedge-signature"]), WORDMARK_VIEWBOX, "CMDdy wordmark"))
    write_svg(ROOT / "logos" / "wordmarks" / "cmddy-lockup.svg",
              _svg_root(paths_markup(parts, COLORS, groups), LOCKUP_VIEWBOX, "CMDdy combined icon and wordmark"))

    write_svg(ROOT / "source" / "master-vector.svg",
              _svg_root(paths_markup(parts, COLORS, groups), LOCKUP_VIEWBOX, "CMDdy master vector drawing"))

    style = """  <style>
    @keyframes cmddy-cw { to { transform: rotate(360deg); } }
    @keyframes cmddy-ccw { to { transform: rotate(-360deg); } }
    #outer-vanes { transform-origin: 0px 0px; animation: cmddy-cw 12s linear infinite; }
    #inner-network { transform-origin: 0px 0px; animation: cmddy-ccw 6s linear infinite; }
    @media (prefers-reduced-motion: reduce) {
      #outer-vanes, #inner-network { animation: none !important; }
    }
  </style>
"""
    content = paths_markup(parts, DARK_COLORS, icon_groups, centered=True)
    write_svg(ROOT / "animation" / "loading.svg",
              _svg_root(content, ICON_VIEWBOX, "Animated CMDdy loading icon", style))

    (ROOT / "animation" / "loading.css").write_text("""/* For a CMDdy icon embedded as an INLINE SVG. The standalone loading.svg
   contains these same rules and works without external dependencies. */
@keyframes cmddy-outer-clockwise { to { transform: rotate(360deg); } }
@keyframes cmddy-inner-counterclockwise { to { transform: rotate(-360deg); } }
.cmddy-loader #outer-vanes {
  transform-origin: 0px 0px;
  animation: cmddy-outer-clockwise 12s linear infinite;
}
.cmddy-loader #inner-network {
  transform-origin: 0px 0px;
  animation: cmddy-inner-counterclockwise 6s linear infinite;
}
@media (prefers-reduced-motion: reduce) {
  .cmddy-loader #outer-vanes, .cmddy-loader #inner-network {
    animation: none !important;
  }
}
""", encoding="utf-8")


def render(svg: Path, out: Path, width: int) -> None:
    command = ["inkscape", str(svg), "--export-type=png", f"--export-filename={out}", f"--export-width={width}"]
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def flattened_logo(src_png: Path, output: Path, background: str, size=(1800, 640)) -> None:
    with Image.open(src_png) as raw:
        img = raw.convert("RGBA")
    canvas = Image.new("RGBA", size, background)
    scale = min((size[0] * 0.9) / img.width, (size[1] * 0.87) / img.height)
    dst = img.resize((int(img.width * scale), int(img.height * scale)), Image.Resampling.LANCZOS)
    canvas.alpha_composite(dst, ((size[0] - dst.width) // 2, (size[1] - dst.height) // 2))
    canvas.convert("RGB").save(output, optimize=True)


def create_bitmaps() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        primary_svg = ROOT / "logos/svg/logo-primary.svg"
        light_svg = ROOT / "logos/svg/logo-light.svg"
        dark_svg = ROOT / "logos/svg/logo-dark.svg"
        icon_svg = ROOT / "logos/svg/logo-icon.svg"
        render(primary_svg, ROOT / "logos/png/logo-transparent-1024.png", 1024)
        render(icon_svg, ROOT / "logos/png/logo-icon-512.png", 512)
        render(icon_svg, tmp / "icon1024.png", 1024)
        render(light_svg, tmp / "light1200.png", 1200)
        render(dark_svg, tmp / "dark1200.png", 1200)

        flattened_logo(tmp / "dark1200.png", ROOT / "logos/png/logo-dark-1024.png", "#0B1422", (1024, 390))
        flattened_logo(tmp / "light1200.png", ROOT / "logos/png/logo-light-1024.png", "#FFFFFF", (1024, 390))

        flattened_logo(tmp / "dark1200.png", ROOT / "previews/dark-background.png", "#0B1422")
        flattened_logo(tmp / "light1200.png", ROOT / "previews/light-background.png", "#FFFFFF")
        flattened_logo(tmp / "dark1200.png", ROOT / "previews/brand-background.png", "#14283F")

        with Image.open(tmp / "icon1024.png") as source:
            source = source.convert("RGBA")
            for size in (16, 32, 48, 128, 256, 512):
                image = source.resize((size, size), Image.Resampling.LANCZOS)
                image.save(ROOT / "icons" / f"icon-{size}.png", optimize=True)
            source.resize((32, 32), Image.Resampling.LANCZOS).save(
                ROOT / "logos/png/favicon-32.png", optimize=True)
            source.save(ROOT / "icons/favicon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])

        # Comparison uses the *same* exact vector paths on every surface.
        sections = [
            ("#0B1422", tmp / "dark1200.png", "DARK NAVY"),
            ("#FFFFFF", tmp / "light1200.png", "WHITE"),
            ("#515B66", tmp / "dark1200.png", "GREY"),
        ]
        board = Image.new("RGB", (1800, 1230), "#FFFFFF")
        drawer = ImageDraw.Draw(board)
        for index, (bg, path, label) in enumerate(sections):
            y = index * 410
            drawer.rectangle((0, y, 1800, y + 410), fill=bg)
            with Image.open(path) as raw:
                logo = raw.convert("RGBA")
            logo.thumbnail((1450, 345), Image.Resampling.LANCZOS)
            board.paste(logo, ((1800 - logo.width) // 2, y + (410 - logo.height) // 2), logo)
            label_color = "#7894A0" if index != 1 else "#607786"
            drawer.text((40, y + 25), label, fill=label_color)
        board.save(ROOT / "previews/logo-comparison.png", optimize=True)


def make_gif(parts: list[dict]) -> None:
    # 12 seconds is an exact shared loop boundary: outer 12s, inner 6s.
    # This keeps the GIF loop seamless while preserving different speeds.
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        outer = _svg_root(paths_markup(parts, DARK_COLORS, ["outer-vanes"], centered=True), ICON_VIEWBOX)
        inner = _svg_root(paths_markup(parts, DARK_COLORS, ["inner-network"], centered=True), ICON_VIEWBOX)
        outer_svg, inner_svg = tmp / "outer.svg", tmp / "inner.svg"
        outer_svg.write_text(outer, encoding="utf-8")
        inner_svg.write_text(inner, encoding="utf-8")
        render(outer_svg, tmp / "outer.png", 512)
        render(inner_svg, tmp / "inner.png", 512)
        outer_sprite = Image.open(tmp / "outer.png").convert("RGBA")
        inner_sprite = Image.open(tmp / "inner.png").convert("RGBA")
        frames = []
        # GIF frame delays have 10 ms precision. 20 fps gives a true 12s loop.
        fps = 20
        # Stable palette: index 0 is transparent, the rest are brand fills.
        gif_colors = np.array([[245, 242, 233], [76, 185, 201], [255, 130, 115]], dtype=np.int16)
        palette = [0, 0, 0] + gif_colors.astype(np.uint8).flatten().tolist()
        palette += [0] * (768 - len(palette))
        for i in range(fps * 12):
            t = i / fps
            canvas = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
            o = outer_sprite.rotate(-360 * t / 12, Image.Resampling.BICUBIC)
            n = inner_sprite.rotate(+360 * t / 6, Image.Resampling.BICUBIC)
            canvas.alpha_composite(o)
            canvas.alpha_composite(n)
            frame = canvas.resize((256, 256), Image.Resampling.LANCZOS)
            # GIF has binary alpha. Use a fixed palette to preserve transparency
            # without frame-to-frame palette flicker.
            pixels = np.asarray(frame, dtype=np.int16)
            distance = np.square((pixels[:, :, None, :3] - gif_colors[None, None, :, :]).astype(np.int32)).sum(-1)
            indices = (distance.argmin(axis=-1) + 1).astype(np.uint8)
            indices[pixels[:, :, 3] < 128] = 0
            paletted = Image.fromarray(indices, mode="P")
            paletted.putpalette(palette)
            paletted.info["transparency"] = 0
            frames.append(paletted)
        frames[0].save(
            ROOT / "animation/loading.gif", save_all=True, append_images=frames[1:],
            duration=50, loop=0, disposal=2, optimize=False, transparency=0,
        )


def create_demo() -> None:
    (ROOT / "animation" / "demo.html").write_text("""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CMDdy · Loading animation demo</title>
  <style>
    :root { color-scheme: dark; font-family: system-ui, sans-serif; }
    body { margin: 0; padding: 32px; background: #101924; color: #f5f2e9; }
    h1 { font-size: 1.4rem; margin: 0 0 6px; }
    p { color: #bdc9d1; line-height: 1.5; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 20px; margin-top: 28px; }
    .card { border-radius: 16px; min-height: 285px; display: grid; place-items: center; padding: 22px; }
    .card img { width: 210px; height: 210px; object-fit: contain; }
    .dark { background: #0b1422; } .light { background: white; } .grey { background: #515b66; }
    code { color: #60d3dc; }
  </style>
</head>
<body>
  <h1>CMDdy · Connected Hexagon loader</h1>
  <p>The six outer vanes rotate clockwise every <strong>12s</strong>; the inner network rotates
     counterclockwise every <strong>6s</strong>. Both loops are continuous and meet after 12s.
     The SVG is transparent, uses no JavaScript, and respects <code>prefers-reduced-motion</code>.</p>
  <div class="cards">
    <div class="card dark"><img src="loading.svg" alt="CMDdy spinner on navy"></div>
    <div class="card light"><img src="loading.svg" alt="CMDdy spinner on white"></div>
    <div class="card grey"><img src="loading.svg" alt="CMDdy spinner on grey"></div>
  </div>
  <p>Production: <code>&lt;img src="loading.svg" alt="Loading"&gt;</code>.</p>
</body>
</html>
""", encoding="utf-8")


def main() -> None:
    ensure_dirs()
    parts = trace_reference()
    create_svgs(parts)
    create_bitmaps()
    make_gif(parts)
    create_demo()
    print("Generated CMDdy assets:")
    for p in sorted(ROOT.rglob("*")):
        if p.is_file():
            print(f"  {p.relative_to(ROOT)} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
