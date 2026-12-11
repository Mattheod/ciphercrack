"""Self-contained HTML report: no JavaScript, no external files, charts drawn in SVG."""

import html
from datetime import datetime

from . import analysis
from .crackers import CrackResult

CIPHER_NAMES = {"caesar": "Caesar", "vigenere": "Vigenère", "xor": "Single-byte XOR"}

CSS = """
:root { --bg:#0b0f14; --card:#121821; --line:#223040; --text:#e6edf3; --muted:#8b98a8;
        --green:#3fb950; --amber:#e3b341; --grey:#3a4656; --red:#f85149; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text);
       font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif; }
main { max-width:1180px; margin:0 auto; padding:36px 28px 60px; }
code, pre, .mono { font-family:ui-monospace,"Cascadia Code",Consolas,monospace; }
header { display:flex; justify-content:space-between; align-items:flex-end; gap:24px;
         border-bottom:1px solid var(--line); padding-bottom:22px; margin-bottom:26px; }
h1 { margin:0; font-size:30px; letter-spacing:-.5px; }
h1 span { color:var(--green); }
.sub { color:var(--muted); margin-top:4px; }
.stats { display:flex; gap:12px; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:10px;
        padding:10px 16px; min-width:110px; }
.stat b { display:block; font-size:24px; }
.stat small { color:var(--muted); text-transform:uppercase; font-size:11px; letter-spacing:.6px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:14px;
        padding:22px 24px; margin-bottom:22px; }
.top { display:flex; flex-wrap:wrap; align-items:center; gap:10px 18px; margin-bottom:6px; }
.file { font-size:18px; font-weight:600; }
.badge { border:1px solid var(--line); border-radius:999px; padding:2px 11px; font-size:12.5px;
         color:var(--muted); }
.key { color:var(--muted); }
.key b { color:var(--green); font-size:18px; }
.conf-high { color:var(--green); border-color:#2a5d36; }
.conf-medium { color:var(--amber); border-color:#6b5520; }
.conf-low { color:var(--red); border-color:#6e2a27; }
.why { color:var(--muted); font-size:13.5px; margin:2px 0 16px; }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:22px; }
.panel h3 { margin:0 0 8px; font-size:12px; color:var(--muted); text-transform:uppercase;
            letter-spacing:.7px; font-weight:600; }
pre { background:#0a0e13; border:1px solid var(--line); border-radius:10px; padding:14px;
      white-space:pre-wrap; word-break:break-word; margin:0; font-size:13px; max-height:330px;
      overflow:auto; }
mark { background:#1d3a24; color:#7ee787; border-radius:4px; padding:0 3px; }
details { margin-top:10px; color:var(--muted); font-size:13px; }
details pre { color:var(--muted); margin-top:8px; max-height:160px; }
svg { display:block; width:100%; height:auto; }
svg text { fill:var(--muted); font:10px ui-monospace,Consolas,monospace; }
.panel + .panel { margin-top:18px; }
.legend { font-size:12px; color:var(--muted); margin:-2px 0 6px; }
.legend i { display:inline-block; width:10px; height:10px; border-radius:2px;
            margin:0 5px 0 12px; vertical-align:-1px; }
footer { color:var(--muted); font-size:12.5px; text-align:center; margin-top:30px; }
@media (max-width:860px) { .grid { grid-template-columns:1fr; } header { flex-direction:column;
  align-items:flex-start; } }
"""


def _short(value: float) -> str:
    """Compact axis label: 0.066, 2.5, 56k."""
    if value >= 1000:
        return f"{value / 1000:.0f}k"
    return f"{value:.3g}"


def _bar_chart(values, labels, best, *, height=170, ref_lines=(), label_every=1):
    """Generic SVG bar chart. `best` is highlighted in green; ref_lines = [(value, text)]."""
    width, left, bottom, top = 520, 40, 20, 22
    shown = [max(v, 0.0) for v in values]  # negative scores (binary garbage) drawn as 0
    peak = max(shown + [v for v, _ in ref_lines]) or 1
    plot_w, plot_h = width - left - 6, height - top - bottom
    step = plot_w / len(shown)
    gap = 1.5 if step > 6 else 0.4
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img">']
    for frac in (0, 0.5, 1):  # light horizontal grid
        y = top + plot_h * (1 - frac)
        parts.append(f'<line x1="{left}" x2="{width - 6}" y1="{y:.1f}" y2="{y:.1f}" '
                     f'stroke="#1c2633"/><text x="{left - 4}" y="{y + 3:.1f}" '
                     f'text-anchor="end">{_short(peak * frac)}</text>')
    for i, v in enumerate(shown):
        h = plot_h * v / peak
        x = left + i * step
        color = "var(--green)" if i == best else "var(--grey)"
        parts.append(f'<rect x="{x + gap / 2:.1f}" y="{top + plot_h - h:.1f}" '
                     f'width="{max(step - gap, 0.6):.1f}" height="{h:.1f}" rx="1" fill="{color}">'
                     f'<title>{html.escape(labels[i])}: {values[i]:.4g}</title></rect>')
        near_best = i != best and abs(i - best) < max(label_every // 3, 1)
        if (i % label_every == 0 and not near_best) or i == best:
            weight = ' fill="#e6edf3"' if i == best else ""
            parts.append(f'<text x="{x + step / 2:.1f}" y="{height - 6}" '
                         f'text-anchor="middle"{weight}>{html.escape(labels[i])}</text>')
        if i == best:  # small marker above the winning bar
            parts.append(f'<text x="{x + step / 2:.1f}" y="{top + plot_h - h - 5:.1f}" '
                         f'text-anchor="middle" fill="#3fb950">key</text>')
    for value, text in ref_lines:
        y = top + plot_h * (1 - value / peak)
        parts.append(f'<line x1="{left}" x2="{width - 6}" y1="{y:.1f}" y2="{y:.1f}" '
                     f'stroke="var(--amber)" stroke-dasharray="4 3"/>'
                     f'<text x="{width - 8}" y="{y - 4:.1f}" text-anchor="end" '
                     f'fill="#e3b341">{html.escape(text)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _frequency_chart(plaintext: str) -> str:
    """Letter frequencies of the recovered text (green) against English (amber ticks)."""
    width, height, left, bottom, top = 520, 170, 34, 20, 10
    freqs = analysis.letter_frequencies(plaintext)
    peak = max(freqs + analysis.ENGLISH_FREQ)
    plot_w, plot_h = width - left - 6, height - top - bottom
    step = plot_w / 26
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img">']
    for frac in (0, 0.5, 1):
        y = top + plot_h * (1 - frac)
        parts.append(f'<line x1="{left}" x2="{width - 6}" y1="{y:.1f}" y2="{y:.1f}" '
                     f'stroke="#1c2633"/><text x="{left - 4}" y="{y + 3:.1f}" '
                     f'text-anchor="end">{peak * frac:.0f}%</text>')
    for i in range(26):
        x = left + i * step
        h = plot_h * freqs[i] / peak
        letter = chr(65 + i)
        parts.append(f'<rect x="{x + 3:.1f}" y="{top + plot_h - h:.1f}" width="{step - 6:.1f}" '
                     f'height="{h:.1f}" rx="2" fill="var(--green)" opacity=".85">'
                     f'<title>{letter}: {freqs[i]:.1f}% (English {analysis.ENGLISH_FREQ[i]}%)'
                     f'</title></rect>')
        ey = top + plot_h * (1 - analysis.ENGLISH_FREQ[i] / peak)
        parts.append(f'<line x1="{x + 1:.1f}" x2="{x + step - 1:.1f}" y1="{ey:.1f}" '
                     f'y2="{ey:.1f}" stroke="var(--amber)" stroke-width="2.5"/>')
        parts.append(f'<text x="{x + step / 2:.1f}" y="{height - 6}" '
                     f'text-anchor="middle">{letter}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _method_panel(result: CrackResult) -> str:
    """The chart that shows HOW the key was found, with a one-line explanation."""
    chart = result.chart
    values, best = chart["values"], chart["best"]
    if chart["type"] == "caesar":
        title = "Chi-squared for each of the 26 shifts (lower = more English)"
        svg = _bar_chart(values, [str(i) for i in range(26)], best)
    elif chart["type"] == "vigenere":
        title = "Average index of coincidence per key length (Friedman test)"
        svg = _bar_chart(values, [str(i + 1) for i in range(len(values))], best,
                         ref_lines=[(analysis.IC_ENGLISH, "English 0.066"),
                                    (analysis.IC_RANDOM, "random 0.038")])
    else:
        title = "English score for each of the 256 possible key bytes"
        svg = _bar_chart(values, [f"{i:02x}" for i in range(256)], best, label_every=32)
    return f'<div class="panel"><h3>{title}</h3>{svg}</div>'


def _highlight_flags(text: str, flags: list[str]) -> str:
    escaped = html.escape(text)
    for flag in set(flags):
        safe = html.escape(flag)
        escaped = escaped.replace(safe, f"<mark>{safe}</mark>")
    return escaped


def _card(result: CrackResult) -> str:
    flags = "".join(f'<span class="badge conf-high mono">{html.escape(f)}</span>'
                    for f in result.flags)
    return f"""
<section class="card">
  <div class="top">
    <span class="file mono">{html.escape(result.source)}</span>
    <span class="badge">{CIPHER_NAMES[result.cipher]}</span>
    <span class="key">key <b class="mono">{html.escape(result.key)}</b></span>
    <span class="badge conf-{result.confidence}">confidence {result.confidence}
      · {result.word_hits:.0%} English words</span>
    {flags}
  </div>
  <p class="why">Why: {html.escape(result.reason)}</p>
  <div class="grid">
    <div class="panel">
      <h3>Recovered plaintext</h3>
      <pre>{_highlight_flags(result.plaintext.strip(), result.flags)}</pre>
      <details><summary>Show ciphertext</summary><pre>{html.escape(result.ciphertext.strip())}</pre></details>
    </div>
    <div>
      <div class="panel"><h3>Letter frequencies: recovered text vs English</h3>
        <div class="legend"><i style="background:var(--green)"></i>plaintext
          <i style="background:var(--amber)"></i>English reference</div>
        {_frequency_chart(result.plaintext)}</div>
      {_method_panel(result)}
    </div>
  </div>
</section>"""


def render_html(results: list[CrackResult]) -> str:
    cracked = sum(r.confidence != "low" for r in results)
    flags = sum(len(r.flags) for r in results)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    cards = "".join(_card(r) for r in results)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CipherCrack report</title>
<style>{CSS}</style>
</head>
<body><main>
<header>
  <div>
    <h1>Cipher<span>Crack</span></h1>
    <div class="sub">Frequency-analysis report · generated {now}</div>
  </div>
  <div class="stats">
    <div class="stat"><b>{len(results)}</b><small>ciphertexts</small></div>
    <div class="stat"><b>{cracked}</b><small>cracked</small></div>
    <div class="stat"><b>{flags}</b><small>flags found</small></div>
  </div>
</header>
{cards}
<footer>Generated by CipherCrack · keys recovered with frequency analysis only: no wordlist, no known plaintext</footer>
</main></body>
</html>
"""
