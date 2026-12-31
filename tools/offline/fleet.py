"""Capture repeatable fleet close-ups and fail on WebGL or asset errors."""
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright

# Type, payload scale, protocol tint, camera offset, file stem.
VIEWS = [
    ("van", 1.1, 0x10B981, [4.3, 1.94, 4.74], "van"),
    ("van", 1.1, 0x10B981, [4, 2.4, -4.8], "doors"),
    ("convoy", 1.45, 0x10B981, [10.35, 4.12, 11.8], "convoy"),
    ("convoy", 1.15, 0x10B981, [5.1, 3.25, -9.7], "tank"),
    ("truck", 1.2, 0xD04077, [6, 3.8, 6.88], "truck"),
    ("truck", 1.2, 0xD04077, [5.2, 3.5, -7.6], "trailer"),
    ("signal", 1, 0xFFBA25, [3.08, 1.41, 3.426], "signal"),
    ("sedan", 1, 0x4285FF, [-3.15, 1.7, -3.5], "sedan"),
    ("motorcycle", 1, 0xFFCC19, [2.94, 1.32, 2.41], "motorcycle"),
    ("cart", 1, 0xF8B93B, [2.8, 1.9, 2.74], "cart"),
    ("drone", 1, 0xB025EC, [2.6, 2.6, 2.1], "drone"),
    ("police", 1, 0xCCEEFF, [3.12, 1.53, 3.624], "police"),
]


def capture(page, url, directory):
    directory.mkdir(parents=True, exist_ok=True)
    errors = []

    def report(message):
        errors.append(str(message)[:2500])
        print(errors[-1], flush=True)

    page.on("pageerror", report)
    page.on("console", lambda msg: report(msg.text) if msg.type == "error" else None)
    # Software WebGL can spend the first frames compiling lighting shaders.
    page.set_default_timeout(90_000)
    page.goto(url, wait_until="domcontentloaded")
    page.wait_for_function("window.__ph && __ph.traffic.activeCount() > 0")
    if url.startswith("https://"):
        page.wait_for_function("""async () => {
            const {vehicleTextures} = await import('./src/vehicleTextures.js');
            const maps = vehicleTextures();
            return ['span','components','surfaces','rider','freight'].every(id =>
                maps[id+'Ready'].value && maps[id+'Map'].value.image.naturalWidth > 0);
        }""")
    assert not errors, errors
    page.keyboard.press("Space")
    page.screenshot(path=directory / "overview.png")
    page.add_style_tag(content="#overlay, #frozen-pill { display:none !important }")
    for kind, scale, color, offset, stem in VIEWS:
        page.evaluate("""([kind, scaleL, color, [x,y,z]]) => {
            const {traffic, scene, camera} = __ph, pool = traffic.pools[kind];
            traffic.clear();
            const rec = pool.spawn({x:18, speed:0, dirSign:1, color, scaleL,
                beaconColor:kind==='police'?0xffffff:0x3388ff, yBase:kind==='drone'?1.4:0});
            rec.z = rec.born = 0;
            pool.update(0,1);
            scene.onBeforeRender = () => {
                const target = kind === 'motorcycle' ? .95 : ['sedan','signal'].includes(kind) ? .78 : 1.4;
                camera.position.set(18+x,y,z);
                camera.lookAt(18,target,0);
                camera.updateMatrixWorld();
                traffic.prepareView(camera);
            };
            return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
        }""", [kind, scale, color, offset])
        assert page.evaluate("k => __ph.traffic.pools[k].near.count", kind) == 1
        page.screenshot(path=directory / f"{stem}.png")
        assert not errors, errors
        print(stem, flush=True)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "packet-highway.html"
    live = target.startswith("https://")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", args=["--use-angle=swiftshader-webgl"])
        page = browser.new_page(viewport={"width": 1280, "height": 780}, offline=not live,
                                reduced_motion="reduce")
        requests = []
        page.on("request", lambda request: requests.append(request.url[:200]))
        url = target if live else Path(target).resolve().as_uri()
        capture(page, url, Path("fleet-views"))
        if not live:
            assert requests == [url], requests
        browser.close()
