#!/usr/bin/env python3
"""把 docs/DEMO.md 里的真实终端记录渲染成终端风格动画 docs/demo.gif。

要求：Python 3 + Pillow；字体用 Windows 自带的 Consolas 与微软雅黑
（非 Windows 环境自动退回 Pillow 默认字体）。

用法：
    python tools/make_demo_gif.py
"""
import pathlib
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "DEMO.md"
OUT = ROOT / "docs" / "demo.gif"

W, H = 900, 500
BAR = 32
FONT_SIZE = 14
LINE_H = 18
PAD = 14
FRAME_MS = 60  # 每"步"出场时间

BG = (13, 17, 23)
BAR_BG = (22, 27, 34)
FG = (201, 209, 217)
CMD = (230, 237, 243)
PROMPT = (63, 185, 80)
DIM = (139, 148, 158)
CURSOR = (88, 166, 255)


def load_fonts():
    mono_path = "C:/Windows/Fonts/consola.ttf"
    cjk_path = "C:/Windows/Fonts/msyh.ttc"
    try:
        mono = ImageFont.truetype(mono_path, FONT_SIZE)
        cjk = ImageFont.truetype(cjk_path, FONT_SIZE)
    except OSError:
        mono = cjk = ImageFont.load_default()
    return mono, cjk


def parse_console(demo_path):
    """取 DEMO.md 中第一个 ```console 代码块，返回 [(kind, text)]。"""
    entries = []
    in_block = False
    for ln in demo_path.read_text(encoding="utf-8").splitlines():
        if ln.strip() == "```console":
            in_block = True
            continue
        if in_block and ln.strip() == "```":
            break
        if not in_block:
            continue
        if ln.startswith("$ "):
            entries.append(("cmd", ln[2:]))
        else:
            entries.append(("out", ln))
    return entries


def is_ascii(s):
    return all(ord(c) < 128 for c in s)


def wrap_line(text, cols):
    if not text:
        return [""]
    if not is_ascii(text) or len(text) <= cols:
        return [text]
    return textwrap.wrap(text, width=cols, break_long_words=True, break_on_hyphens=False)


def build_snapshots(entries, cols):
    """生成 [(lines, hold_steps)]，相同画面合并为同一帧并累加停留时间。"""
    snaps = []
    lines = []

    def add(snapshot, n=1):
        if snaps and snaps[-1][0] == snapshot:
            snaps[-1] = (snaps[-1][0], snaps[-1][1] + n)
        else:
            snaps.append((list(snapshot), n))

    i = 0
    while i < len(entries):
        kind, text = entries[i]
        if kind != "cmd":
            lines.append(("out", text))
            i += 1
            continue
        # 打字动画：每步 4 个字符
        for step in range(4, len(text) + 4, 4):
            add(lines + [("cmd", text[: min(step, len(text))])])
        lines.append(("cmd", text))
        i += 1
        out = []
        while i < len(entries) and entries[i][0] == "out":
            out.extend(("out", w) for w in wrap_line(entries[i][1], cols))
            i += 1
        # 输出按每步 2 行揭示
        for j in range(2, len(out) + 2, 2):
            add(lines + out[:j])
        lines.extend(out)
        add(lines, 14)  # 驻留约 0.8 秒
    add(lines, 30)  # 结尾驻留约 1.8 秒
    return snaps


def render(snapshot, fonts, rows):
    mono, cjk = fonts
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # 标题栏
    d.rectangle([0, 0, W, BAR], fill=BAR_BG)
    for k, col in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = 18 + k * 22
        d.ellipse([cx - 6, BAR // 2 - 6, cx + 6, BAR // 2 + 6], fill=col)
    d.text((92, 8), "moon-netflow  demo  (moon run --target js ...)", font=mono, fill=DIM)
    # 正文（显示最后 rows 行）
    vis = snapshot[-rows:]
    y = BAR + 8
    prompt_w = mono.getlength("$ ")
    for kind, text in vis:
        if kind == "cmd":
            d.text((PAD, y), "$ ", font=mono, fill=PROMPT)
            d.text((PAD + prompt_w, y), text, font=mono, fill=CMD)
            if (kind, text) == vis[-1]:
                tx = PAD + prompt_w + mono.getlength(text)
                d.rectangle(
                    [tx + 1, y + 2, tx + 8, y + FONT_SIZE + 2], fill=CURSOR
                )
        else:
            font = mono if is_ascii(text) else cjk
            d.text((PAD, y), text, font=font, fill=FG)
        y += LINE_H
    return img


def main():
    mono, _ = load_fonts()
    cols = int((W - 2 * PAD) / mono.getlength("0"))
    rows = (H - BAR - 10) // LINE_H
    snaps = build_snapshots(parse_console(DEMO), cols)
    fonts = load_fonts()
    frames = [render(s, fonts, rows) for s, _ in snaps]
    # 统一调色板，压缩体积
    base = frames[0].quantize(colors=64, method=Image.Quantize.MEDIANCUT)
    p_frames = [
        f.quantize(palette=base, dither=Image.Dither.NONE) for f in frames
    ]
    durations = [max(1, n * FRAME_MS) for _, n in snaps]
    p_frames[0].save(
        OUT,
        save_all=True,
        append_images=p_frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    size_kb = OUT.stat().st_size / 1024
    total_s = sum(durations) / 1000
    print(f"{OUT}  frames={len(p_frames)}  {total_s:.1f}s  {size_kb:.0f} KB")


if __name__ == "__main__":
    main()
