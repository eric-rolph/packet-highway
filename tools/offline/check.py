"""Optional smoke test for the standalone artifact. Requires Playwright and Chrome."""
import json
import struct
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


def example_capture():
    """Ethernet, IPv4 and TCP headers for a synthetic refused connection."""
    pcap = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    endpoints = [(b"\xc0\xa8\x01\x01", 55555), (b"\xc0\x00\x02\x01", 443)]
    for i, flags in enumerate((2, 20)):
        (src, sport), (dst, dport) = endpoints
        eth = bytes(12) + b"\x08\x00"
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0, src, dst)
        tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 80, flags, 1024, 0, 0)
        frame = eth + ip + tcp
        pcap += struct.pack("<IIII", 100 + i, 0, len(frame), len(frame)) + frame
        endpoints.reverse()
    return pcap


def check_scene(page):
    """Freeze the demo and click a real projected vehicle in the opening view."""
    page.wait_for_function("window.__ph && __ph.traffic.activeCount() > 20")
    # A full fleet should be visible in the overview, with simplified
    # geometry for the far end of the bridge.
    page.wait_for_function("""() => {
        const pools = Object.values(__ph.traffic.pools);
        return pools.some(p => p.near.count) && pools.some(p => p.far.count);
    }""")
    page.keyboard.press("Space")
    assert page.evaluate("""() => Object.values(__ph.traffic.pools).every(p =>
        p.near.count + p.far.count <= p.active.size &&
        p.far.geometry.index.count < p.near.geometry.index.count
    )""")
    points = page.evaluate("""() => {
        const {camera, traffic} = __ph;
        const points = [];
        for (const pool of Object.values(traffic.pools)) {
            for (const rec of pool.active.values()) {
                const p = camera.position.clone().set(rec.x, rec.yBase + 1, rec.z).project(camera);
                if (p.z < 0 || p.z >= 1 || p.y > 0 || p.y < -.7) continue;
                const x = (p.x + 1) * innerWidth / 2, y = (1 - p.y) * innerHeight / 2;
                if (document.elementFromPoint(x, y)?.id === "scene-canvas") points.push([x, y]);
            }
        }
        return points.sort((a, b) => b[1] - a[1]);
    }""")
    for x, y in points[:12]:
        page.mouse.click(x, y)
        if page.evaluate("!!__ph.picker().selected?.rec"):
            break
    else:
        raise AssertionError("No visible vehicle could be selected")
    page.keyboard.press("4")
    page.wait_for_function("""() => {
        const r = __ph.picker().selected?.rec;
        return r && Math.abs(__ph.camera.position.z - r.z) < 10 + r.len * .54
            && __ph.camera.position.y < 11;
    }""")
    page.keyboard.press("2")
    page.wait_for_function("""() => __ph.camera.position.y > 500 &&
        Object.values(__ph.traffic.pools).every(p => !p.near.count)""")
    assert page.evaluate("!!__ph.picker().selected?.rec"), "Changing detail lost the selected packet"
    page.keyboard.press("Escape")
    page.keyboard.press("1")


def check_capture(page):
    page.set_viewport_size({"width": 375, "height": 720})
    page.locator("#tab-pcap").click()
    page.locator("#file-input").set_input_files({
        "name": "example.pcap", "mimeType": "application/octet-stream", "buffer": example_capture(),
    })
    page.wait_for_function("window.__ph.playback.meta?.filename === 'example.pcap'")
    page.locator("#inspect").click()
    # Check immediately. A normal Playwright click would silently wait for a
    # notification covering the close button to time out.
    assert page.locator("#x-close").evaluate("""el => {
        const r = el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
    }"""), "The packet list close button is covered"
    page.locator("[data-kind=rst]").click()
    page.locator(".packet").click()
    assert page.evaluate("!__ph.playback.playing && __ph.flows.counts.refused === 1")
    page.locator(".inspection .conversation").click()
    with page.expect_download() as download:
        page.locator("#x-save").click()
    saved = json.loads(download.value.path().read_bytes())
    assert [p["flags"] for p in saved["packets"]] == ["S", "RA"]
    for width, height in [(1440, 900), (768, 920), (390, 844), (320, 640)]:
        page.set_viewport_size({"width": width, "height": height})
        for selector in ("header", "#explorer", "#playback-bar", "#control-bar"):
            assert page.locator(selector).evaluate("e => e.scrollWidth <= e.clientWidth + 1"), selector

    page.locator("#x-close").click()
    scrub = page.locator("#scrub").bounding_box()
    tip = page.locator("#scrub-tip")
    for offset in (1, scrub["width"] - 1):
        page.mouse.move(scrub["x"] + offset, scrub["y"] + scrub["height"] / 2)
        tip.wait_for(state="visible")
        box = tip.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= page.viewport_size["width"], box


if __name__ == "__main__":
    file = Path(sys.argv[1] if len(sys.argv) > 1 else "packet-highway.html").resolve()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page(offline=True)
        errors, requests = [], []
        page.on("pageerror", errors.append)
        page.on("request", lambda r: requests.append(r.url))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.goto(file.as_uri())
        check_scene(page)
        check_capture(page)
        assert not errors, errors
        assert requests == [file.as_uri()], requests
        browser.close()
    print("Offline capture review passed")
