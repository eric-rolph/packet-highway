"""Regression tests for frontend playback, colorblind palette, and HUD/UX invariants."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"


def _run_node(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def test_playback_seek_frac_clamps_bounds_nan_and_zero_duration():
    pb_url = (FRONTEND / "src" / "playback.js").as_uri()
    script = f"""
import {{ Playback }} from {json.dumps(pb_url)};

const pb = new Playback();
pb.load({{
  meta: {{ start: 100, end: 110, duration: 10 }},
  packets: [{{ ts: 100 }}, {{ ts: 105 }}, {{ ts: 110 }}],
}});

pb.seekFrac(-0.5);
const under = {{ t: pb.t, i: pb.i }};

pb.seekFrac(2.5);
const over = {{ t: pb.t, i: pb.i }};

pb.seekFrac(Number.NaN);
const nanCase = {{ t: pb.t, i: pb.i }};

pb.seekFrac(0.5);
const mid = {{ t: pb.t, i: pb.i }};

const zeroPb = new Playback();
zeroPb.load({{
  meta: {{ start: 50, end: 50, duration: 0 }},
  packets: [{{ ts: 50 }}],
}});
zeroPb.seekFrac(0.5);
const zeroDur = {{ t: zeroPb.t, i: zeroPb.i }};

console.log(JSON.stringify({{ under, over, nanCase, mid, zeroDur }}));
"""
    res = _run_node(script)
    assert res["under"] == {"t": 100, "i": 0}
    assert res["over"] == {"t": 110, "i": 2}
    assert res["nanCase"] == {"t": 100, "i": 0}
    assert res["mid"] == {"t": 105, "i": 1}
    assert res["zeroDur"] == {"t": 50, "i": 0}


@pytest.mark.parametrize(
    ("query", "expected_theme", "expected_hex", "expected_word"),
    [
        ("", "night", "#ef4444", "red"),
        ("?theme=colorblind", "colorblind", "#d55e00", "vermillion"),
    ],
)
def test_config_legend_failure_colors_follow_active_theme(
    query: str, expected_theme: str, expected_hex: str, expected_word: str
):
    cfg_url = (FRONTEND / "src" / "config.js").as_uri()
    script = f"""
globalThis.location = {{ search: {json.dumps(query)} }};
const mod = await import({json.dumps(cfg_url)});
const failRow = mod.LEGEND[mod.LEGEND.length - 1];
const icmpRow = mod.LEGEND.find((r) => r.proto === 'ICMP');
console.log(JSON.stringify({{
  theme: mod.THEME,
  failCss: failRow.css,
  failText: failRow.text,
  icmpText: icmpRow.text,
}}));
"""
    res = _run_node(script)
    assert res["theme"] == expected_theme
    assert res["failCss"] == expected_hex
    assert expected_word in res["failText"].lower()
    assert expected_word in res["icmpText"].lower()


def test_index_html_hud_layout_and_accessibility_contracts():
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")

    # Single-row desktop header avoids 2-row wrapping & vertical layout jump at 1280px/1440px
    assert "lg:flex-nowrap" in html

    # Toasts are centered below the header so they never overlap the right-hand detail panel
    assert 'id="toasts"' in html
    toast_line = next(line for line in html.splitlines() if 'id="toasts"' in line)
    assert "left-1/2 -translate-x-1/2" in toast_line
    assert "right-3" not in toast_line

    # Detail panel scrolls cleanly inside the viewport instead of overflowing the playback bar
    detail_line = next(line for line in html.splitlines() if 'id="detail-panel"' in line)
    assert "max-h-full" in detail_line
    assert "overflow-y-auto" in detail_line
    assert 'id="detail-title"' in html

    # Interactive camera preset controls, scrub hover tooltip, and clickable frozen pill
    for cam in range(1, 6):
        assert f'data-cam="{cam}"' in html
    assert 'id="scrub-tip"' in html
    assert '<button id="frozen-pill"' in html

    # Key controls expose aria-labels for screen readers / automation
    for control_id in (
        "btn-sidebar",
        "btn-shot",
        "btn-theme",
        "detail-close",
        "btn-play",
        "sel-speed",
        "scrub",
    ):
        line = next(line for line in html.splitlines() if f'id="{control_id}"' in line)
        assert "aria-label=" in line, f"missing aria-label on #{control_id}"


def test_ui_and_histogram_runtime_regression_guards():
    ui_js = (FRONTEND / "src" / "ui.js").read_text(encoding="utf-8")
    hist_js = (FRONTEND / "src" / "histogram.js").read_text(encoding="utf-8")
    scene_js = (FRONTEND / "src" / "scene.js").read_text(encoding="utf-8")

    # Pausing PCAP playback must still update #btn-play even while pb.t is unchanged
    assert "this._lastPlaying === pb.playing" in ui_js
    assert "this._histDirty" in ui_js

    # Keyboard shortcuts: Escape clears selection, H toggles stats sidebar
    assert "e.code === 'Escape'" in ui_js
    assert "e.code === 'KeyH'" in ui_js

    # Colorblind button removes inactive slate classes so cyan active styling wins in Tailwind v4
    assert "themeBtn.classList.remove('border-slate-700', 'text-slate-400'" in ui_js
    assert "themeBtn.setAttribute('aria-pressed', 'true')" in ui_js

    # Histogram uses theme-aware FAIL_RED instead of hardcoded red
    assert "FAIL_RED" in hist_js
    assert "'#ef4444'" not in hist_js

    # Gate camera preset sits in front of the LOCALHOST arch (not behind the city skyline)
    assert "HALF_LEN + 118" not in scene_js
    assert "HALF_LEN + 55" not in scene_js


@pytest.mark.parametrize("suite", ["browser_engine.test.mjs", "replay.test.mjs"])
def test_node_frontend_suite(suite):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    test_file = ROOT / "tests" / suite
    subprocess.run([node, "--test", str(test_file)], check=True)
