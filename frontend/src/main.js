// Packet Highway — entry point. Wires scene, kinetic highway, pooled VFX,
// traffic, flow tracking, soundscape, host radar, data sources, and UI.
//   LIVE  — WebSocket stream of capture (or interactive demo scenarios)
//   PCAP  — uploaded capture replayed through the Playback engine's clock
import { ATMOSPHERES, ATMOSPHERE_ORDER, FAIL_RED, THEME, flowKeyOf, setTheme } from './config.js';
import { createScene } from './scene.js';
import { buildHighway } from './highway.js';
import { HighwayEffects } from './effects.js';
import { TrafficController } from './traffic.js';
import { Picker } from './picking.js';
import { StatsEngine } from './stats.js';
import { FlowTracker } from './flows.js';
import { DnsTracker } from './dns.js';
import { Replay } from './replay.js';
import { Explorer } from './explorer.js';
import { Playback } from './playback.js';
import { Soundscape } from './audio.js';
import { TopologyRadar } from './radar.js';
import { LiveSource, fetchInterfaces, fetchSample, uploadPcap, isBrowserStandalone } from './sources.js';
import { computeBuckets } from './histogram.js';
import { UI, fmtDur } from './ui.js';

const canvas = document.getElementById('scene-canvas');
let ui;
const {
  renderer, scene, camera, composer,
  setPreset, setChase, setOrbit, focusTarget, setAtmosphere, update: updateCamera,
} = createScene(canvas, {
  onCameraMode: (preset) => ui?.setCameraMode(preset),
});
const laneX = buildHighway(scene);
const traffic = new TrafficController(scene, laneX);
const effects = new HighwayEffects(scene);
const stats = new StatsEngine(60);
const flows = new FlowTracker(3);
const dns = new DnsTracker(5);
const playback = new Playback();
const audio = new Soundscape();

const replay = new Replay({ traffic, stats, flows, dns, sampleStatus });
let loading = 0;
let captureDescription = '';
let mode = 'live';
let liveDropped = 0;
let lastStormWarn = -1e9;
let currentReasons = [];
let frozen = false;     // live mode: road frozen for inspection (stats continue)
let shotPending = false;
let arcsOn = false;
let radarOpen = false;
let atmoIdx = 0;
let lastSnap = null;
const sniByIp = new Map();
const dnsNamesByIp = new Map();
const badIps = new Set();
const liveRing = [];
const LIVE_RING_CAP = 1500;
const statusRing = []; // counter snapshots for windowed status verdicts

function applyHighlight(sel, toastMsg) {
  traffic.setHighlight(sel);
  ui.setFilterChip(sel);
  if (toastMsg) ui.toast(toastMsg, 'info');
}

function noteFailureRemoteIp(ev) {
  const ref = ev?.syn;
  if (!ref) return;
  const remoteIp = ref.dir === 'in' ? ref.src : ref.dst;
  if (remoteIp && remoteIp !== '192.168.1.42') badIps.add(remoteIp);
}

function trackPacket(p) {
  stats.add(p);
  if (mode === 'live') {
    liveRing.push(p);
    if (liveRing.length > LIVE_RING_CAP) liveRing.shift();
  }
  // Map SNI strictly to the remote server IP (never to LOCALHOST)
  if (p.sni) {
    const serverIp = p.dir === 'out' ? p.dst : p.src;
    if (serverIp && serverIp !== '192.168.1.42') sniByIp.set(serverIp, p.sni);
  }
  // Learn real IP -> hostname mappings from resolved DNS answer RRs
  if (p.proto === 'DNS' && p.dns_qr === 1 && p.dns_rcode === 0 && p.dns_qname && Array.isArray(p.dns_answers)) {
    for (const ans of p.dns_answers) {
      if (ans && (ans.includes('.') || ans.includes(':'))) {
        dnsNamesByIp.set(ans, p.dns_qname);
      }
    }
  }
  const ev = flows.add(p); // also sets p.retrans before the vehicle spawns
  if (ev) {
    traffic.spawnFlare(ev);
    noteFailureRemoteIp(ev);
  }
  if (p.retrans) {
    audio.playFailure('retrans');
  }
  const dnsEv = dns.add(p);
  if (dnsEv) {
    traffic.spawnDnsFlare(dnsEv);
    const badHost = dnsEv.resp?.src ?? dnsEv.query?.dst;
    if (badHost && badHost !== '192.168.1.42') badIps.add(badHost);
  }
}

traffic.onEvent = {
  onFailure(kind, x, z, color) {
    effects.spawnShockwave(x, z, color, kind === 'refused' ? 18 : 14);
    audio.playFailure(kind);
  },
};

function sampleStatus(t) {
  const c = flows.counts, dc = dns.counts;
  if (!statusRing.length || t - statusRing.at(-1).t >= 0.25) {
    statusRing.push({
      t, est: c.established, half: c.halfOpen, ref: c.refused,
      retrans: c.retrans, fail: dc.nxdomain + dc.servfail + dc.timeouts,
      ok: dc.ok, pkts: stats.totalPkts,
    });
    while (statusRing.length > 1 && statusRing[0].t < t - 60) statusRing.shift();
  }
}

async function openCapture(label, read) {
  const request = ++loading;
  ui.setPcapMeta(label);
  try {
    const data = await read();
    if (request === loading) loadTimeline(data);
  } catch (err) {
    if (request !== loading) return;
    ui.setPcapMeta(captureDescription);
    ui.toast(String(err.message ?? err), 'error');
  }
}

function resetWorld() {
  lastStormWarn = -1e9;
  currentReasons = [];
  traffic.clear();
  effects.clear();
  stats.reset();
  flows.reset();
  dns.reset();
  sniByIp.clear();
  dnsNamesByIp.clear();
  badIps.clear();
  liveRing.length = 0;
  liveDropped = 0;
  statusRing.length = 0; // counters restarted — stale baselines would go negative
  frozen = false;
  ui.setFrozen(false);
  ui.setFilterChip(null);
  picker.deselect();
}

const live = new LiveSource({
  onHello: (msg) => {
    ui.setCaptureState(true);
    if (msg.browserOnly) {
      document.body.classList.add('standalone');
      return;
    }
    ui.toast(msg.mode === 'demo'
      ? 'Demo traffic stream started — synthetic packets, no capture needed.'
      : `Capturing on ${msg.iface ?? 'default interface'}${msg.bpf ? ` (filter: ${msg.bpf})` : ''}`,
      'success');
  },
  onHistory(packets, now) {
    replay.advance(packets, now);
    traffic.resumeLive(performance.now() / 1000, now);
  },
  onPackets: (items, dropped) => {
    if (mode !== 'live') return;
    for (const p of items) trackPacket(p); // analysis first (retrans/SNI marks)
    if (!frozen) {
      traffic.ingestBatch(items, 110); // frozen road: count, don't spawn
      if (items.length) audio.playPacket(items[0]);
    }
    liveDropped = dropped;
  },
  onError: (msg) => ui.toast(msg, 'error'),
  onClose: () => ui.setCaptureState(false),
});

ui = new UI({
  onModeSwitch(next) {
    if (next === mode) return;
    loading++;
    mode = next;
    explorer.close();
    ui.setPcapMeta(captureDescription);
    if (live.running) live.stop();
    playback.playing = false;
    resetWorld();
    ui.setMode(mode);
    ui.setPlaybackVisible(mode === 'pcap' && playback.loaded);
    if (mode === 'pcap' && playback.loaded) replay.restore(playback);
    uiTimer = 1;
  },
  onCaptureToggle() {
    if (live.running) { live.stop(); return; }
    resetWorld();
    const sel = document.getElementById('iface-select').value;
    const bpf = document.getElementById('bpf-input').value.trim();
    live.start(sel === '__demo__' ? { demo: true } : { iface: sel, bpf });
  },
  onScenarioChange(id) {
    live.setScenario(id);
    const label = document.querySelector(`#scenario-select option[value="${id}"]`)?.textContent ?? id;
    ui.toast(`Scenario: ${label}`, id === 'normal' ? 'info' : 'success');
  },
  onRateChange(mult) {
    live.setIntensity(mult);
    ui.toast(`Traffic intensity: ${mult}×`, 'info');
  },
  onFileSelected(file) {
    return openCapture(`Reading ${file.name}…`, () => uploadPcap(file));
  },
  onFileDropped(file) {
    if (mode !== 'pcap') {
      loading++;
      mode = 'pcap';
      explorer.close();
      if (live.running) live.stop();
      playback.playing = false;
      resetWorld();
      ui.setMode('pcap');
    }
    return openCapture(`Reading ${file.name}…`, () => uploadPcap(file));
  },
  onLoadSample() {
    return openCapture('Creating sample…', fetchSample);
  },
  onPlayToggle() {
    if (mode === 'live') {
      frozen = !frozen;
      ui.setFrozen(frozen);
      return;
    }
    if (!playback.loaded) return;
    if (playback.atEnd) seekTo(0);
    if (playback.atEnd) return;
    playback.playing = !playback.playing;
  },
  onSpeedChange(speed) { playback.speed = speed; },
  onScrub(frac) { if (playback.loaded) seekTo(frac); },
  onSeekRelative(sec) {
    if (mode !== 'pcap' || !playback.loaded) return;
    const dur = playback.meta.end - playback.meta.start || 1;
    seekTo((playback.t + sec - playback.meta.start) / dur);
  },
  onDetailClose() {
    picker.deselect();
    applyHighlight(null);
  },
  onClearSelection() {
    explorer.close();
    picker.deselect();
    applyHighlight(null);
  },
  onFocusSelected() {
    const r = picker.selected?.rec;
    if (r) focusTarget(r.x, r.yBase || 0, r.z);
  },
  onCameraPreset(n) {
    if (n === 5) {
      setOrbit();
      ui.toast('Auto-orbit — drag or press 1/2/3/6 to take back control.', 'info');
      return;
    }
    if (n === 4) {
      const sel = picker.selected;
      if (sel?.rec?.dirSign && !sel.rec.gone) {
        setChase(() => {
          const s = picker.selected;
          return s?.rec?.dirSign && !s.rec.gone ? s.rec : null;
        });
        ui.toast('Chase cam — riding with the selected packet. 1/2/3/6 or drag to exit.', 'info');
      } else {
        ui.toast('Click a vehicle first, then press 4 to chase it.', 'info');
      }
      return;
    }
    setPreset(n);
  },
  onCycleAtmosphere() {
    atmoIdx = (atmoIdx + 1) % ATMOSPHERE_ORDER.length;
    const name = ATMOSPHERE_ORDER[atmoIdx];
    setAtmosphere(name);
    const label = ATMOSPHERES[name].label;
    ui.setToolbarState({ atmosphereLabel: label });
    ui.toast(`Atmosphere: ${label}`, 'info');
  },
  onToggleArcs() {
    arcsOn = !arcsOn;
    ui.setToolbarState({ arcsOn });
    ui.toast(arcsOn ? '3D Flow Arcs ON' : '3D Flow Arcs OFF', 'info');
  },
  onToggleRadar(force) {
    radarOpen = typeof force === 'boolean' ? force : !radarOpen;
    ui.setToolbarState({ radarOpen });
    if (radarOpen && lastSnap) renderRadar(lastSnap);
  },
  onToggleAudio() {
    const on = audio.toggle();
    ui.setToolbarState({ audioOn: on });
    ui.toast(on ? 'Soundscape ON — ambient highway audio active' : 'Soundscape muted', 'info');
  },
  onScreenshot() { shotPending = true; },
  onThemeToggle() {
    // Seamless live palette switch — NO page reload!
    const next = THEME === 'colorblind' ? 'night' : 'colorblind';
    setTheme(next);
    traffic.recolorTheme();
    ui.refreshTheme();
    if (mode === 'pcap' && playback.loaded) ui.updatePlayback(playback);
    if (radarOpen && lastSnap) renderRadar(lastSnap);
    uiTimer = 1;
    ui.toast(
      next === 'colorblind'
        ? 'Colorblind-safe palette ON (applied live)'
        : 'Night palette restored (applied live)',
      'info',
    );
  },
  onTalkerClick(ip) {
    const toggleOff = traffic.highlight?.type === 'host' && traffic.highlight.key === ip;
    applyHighlight(
      toggleOff ? null : { type: 'host', key: ip },
      toggleOff ? null : `Spotlighting ${ip} — everything touching this host stays lit.`,
    );
  },
  onProtoClick(proto) {
    const toggleOff = traffic.highlight?.type === 'proto' && traffic.highlight.key === proto;
    applyHighlight(
      toggleOff ? null : { type: 'proto', key: proto },
      toggleOff ? null : `Spotlighting ${proto} traffic.`,
    );
  },
  onDirClick(dir) {
    const toggleOff = traffic.highlight?.type === 'dir' && traffic.highlight.key === dir;
    applyHighlight(
      toggleOff ? null : { type: 'dir', key: dir },
      toggleOff ? null : `Spotlighting ${dir === 'in' ? 'inbound' : 'outbound'} lanes.`,
    );
  },
  onHealthClick(kind, title) {
    const hints = {
      halfopen: 'SYNs that were never answered — filtered ports, dead hosts, or scanners.',
      refused: 'SYNs answered by RST — the port is closed or rejecting.',
      rst: 'All resets seen, including mid-session aborts.',
      retrans: 'Data segments sent twice — the signature of packet loss.',
      nxdomain: 'Names that do not exist — typos, dead domains, broken search lists.',
      servfail: 'The resolver failed these lookups — upstream or DNSSEC trouble.',
      dnstimeout: 'Resolvers that never answered at all.',
    };
    const source = ['nxdomain', 'servfail', 'dnstimeout'].includes(kind) ? dns : flows;
    explorer.close();
    ui.showHealthList(title, source.recent(kind), hints[kind]);
  },
  onStatusClick() {
    explorer.close();
    const entries = currentReasons.length
      ? currentReasons.map((r) => ({ target: r, count: 1, extra: '' }))
      : [];
    ui.showHealthList(
      currentReasons.length ? 'Active network issues' : 'All checks nominal',
      entries,
      currentReasons.length
        ? 'Active issues — click the health rows on the left for per-target evidence.'
        : 'No active issues. Verdict turns amber/red on TCP failures, DNS failures, packet loss, broadcast storms, or server-side drops.',
      {
        heading: 'NETWORK STATUS',
        emptyHtml: '<div class="text-emerald-400/90 text-xs py-1">● TCP, DNS, loss, broadcast & capture drop checks healthy</div>',
      },
    );
  },
});

const radar = new TopologyRadar(document.getElementById('radar-canvas'), {
  onHostClick: (ip) => {
    const toggleOff = traffic.highlight?.type === 'host' && traffic.highlight.key === ip;
    applyHighlight(
      toggleOff ? null : { type: 'host', key: ip },
      toggleOff ? null : `Spotlighting ${ip}`,
    );
  },
});

function renderRadar(snap) {
  const vantage = mode === 'pcap' && playback.meta?.vantage ? playback.meta.vantage : '192.168.1.42';
  const activeHost = traffic.highlight?.type === 'host' ? traffic.highlight.key : null;
  const hostLabels = new Map([...dnsNamesByIp, ...sniByIp]);
  radar.render(snap, { vantage, sniMap: hostLabels, badIps, activeHost });
}

function flowTraceFor(meta) {
  if (!meta || meta.aggregate || meta.flowEvent) return null;
  const fk = flowKeyOf(meta);
  if (!fk) return null;
  const source = mode === 'pcap' && playback.loaded ? playback.packets : liveRing;
  const out = [];
  for (let i = source.length - 1; i >= 0 && out.length < 12; i--) {
    const p = source[i];
    if (flowKeyOf(p) === fk) out.push(p);
  }
  return out.reverse();
}

const picker = new Picker(
  canvas,
  camera,
  traffic,
  (meta) => {
    if (meta && !meta.aggregate && !meta.flowEvent && !meta.sni) {
      meta._sni = flows.sniFor(flowKeyOf(meta));
    }
    if (meta) explorer.close();
    ui.showDetail(meta, flowTraceFor(meta));
    const flowPkt = meta?.flowEvent ? meta.syn : meta;
    const key = flowPkt && !flowPkt.aggregate ? flowKeyOf(flowPkt) : null;
    applyHighlight(key ? { type: 'flow', key } : null);
  },
  (meta, x, y) => ui.showHoverTip(meta, x, y),
);
scene.add(picker.ring);

const explorer = new Explorer(ui, (p, isLive) => {
  if (isLive) {
    const key = flowKeyOf(p);
    if (key) applyHighlight({ type: 'flow', key });
    return;
  }
  playback.playing = false;
  playback.seek(p.ts);
  restorePosition();
  const key = flowKeyOf(p);
  if (key) applyHighlight({ type: 'flow', key });
}, () => applyHighlight(null), {
  getLiveSnapshot() {
    if (!liveRing.length) return null;
    const start = liveRing[0].ts;
    const end = liveRing[liveRing.length - 1].ts;
    return {
      meta: { filename: 'live-buffer', count: liveRing.length, start, end, duration: Math.max(end - start, 0.001) },
      packets: [...liveRing],
    };
  },
});

function restorePosition() {
  resetWorld();
  replay.restore(playback);
  ui.updatePlayback(playback);
  uiTimer = 1;
}

function seekTo(frac) {
  explorer.clearSelection();
  playback.seekFrac(frac);
  restorePosition();
}

function loadTimeline(data) {
  playback.load(data);
  explorer.load(data);
  ui.setHistogram(computeBuckets(data.packets, data.meta));
  ui.setPlaybackVisible(true);
  const m = data.meta;
  captureDescription =
    `${m.filename} · ${m.count.toLocaleString()} pkts · ${fmtDur(m.duration)}` +
    `${m.vantage ? ` · vantage ${m.vantage}` : ''}${m.truncated ? ` · truncated at ${m.limit.toLocaleString()}` : ''}`;
  ui.setPcapMeta(captureDescription);
  if (m.truncated) ui.toast(`Large capture: showing the first ${m.limit.toLocaleString()} packets.`, 'info');
  restorePosition();
  playback.playing = !playback.atEnd;
}

// Debug/automation handle (read-only access for testing)
window.__ph = { scene, camera, traffic, effects, playback, stats, flows, dns, picker: () => picker, audio };

ui.setMode('live');
ui.setToolbarState({ atmosphereLabel: ATMOSPHERES.twilight.label, arcsOn, radarOpen, audioOn: false });
(function loadInterfaces(attempt = 0) {
  fetchInterfaces()
    .then((list) => {
      if (list.length) {
        ui.fillInterfaces(list);
      } else if (isBrowserStandalone()) {
        // Static host (e.g., GitHub Pages): auto-start synthetic highway demo immediately!
        if (!live.running && mode === 'live') live.start({ demo: true });
      } else if (attempt < 2) {
        setTimeout(() => loadInterfaces(attempt + 1), 1200);
      }
    })
    .catch(() => {
      if (isBrowserStandalone() && !live.running && mode === 'live') live.start({ demo: true });
    });
})();

// ------------------------------------------------------------ render loop
let last = performance.now();
let fps = 60;
let uiTimer = 0;

function step(now, render) {
  const dt = Math.min((now - last) / 1000, 1.0); // clamp huge deltas (tab switch)
  last = now;
  const t = now / 1000;
  if (render) fps = fps * 0.95 + (dt > 0 ? 1 / dt : 60) * 0.05;

  if (mode === 'pcap' && playback.loaded) {
    if (playback.playing && !ui.scrubbing) {
      const packets = playback.tick(dt);
      replay.advance(packets, playback.t);
    }
    if (render) ui.updatePlayback(playback);
  }

  if (!frozen && mode === 'live') traffic.update(dt, t);

  if (render) {
    picker.update(t);
    updateCamera(now);
    camera.updateMatrixWorld();
    const atmo = ATMOSPHERES[ATMOSPHERE_ORDER[atmoIdx]];
    const dirLoad = traffic.getDirectionLoad();
    scene.userData.updateHighway?.(dt, t, { ...dirLoad, frozen: frozen || (mode === 'pcap' && !playback.playing) });
    effects.update(dt, t, {
      traffic,
      camera,
      picker,
      arcsEnabled: arcsOn,
      rainEnabled: !!atmo?.rain,
      frozen: frozen || (mode === 'pcap' && !playback.playing),
    });
    traffic.prepareView(camera);
    traffic.labels.layout(camera, traffic.labeled, window.innerHeight);
    composer.render();
    if (shotPending) {
      shotPending = false;
      canvas.toBlob((blob) => {
        if (!blob) return;
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `packet-highway-${new Date().toISOString().replace(/[:.]/g, '-')}.png`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      });
    }
  }

  uiTimer += dt;
  if (uiTimer >= 0.25) {
    uiTimer = 0;
    const statsNow = mode === 'pcap' ? (playback.loaded ? playback.t : 0) : Date.now() / 1000;
    if (mode === 'live') {
      for (const ev of flows.tick(statsNow)) {
        traffic.spawnFlare(ev);
        noteFailureRemoteIp(ev);
      }
      for (const ev of dns.tick(statsNow)) {
        traffic.spawnDnsFlare(ev);
        const badHost = ev.query?.dst;
        if (badHost && badHost !== '192.168.1.42') badIps.add(badHost);
      }
    }
    const snap = stats.snapshot(statsNow);
    lastSnap = snap;
    audio.updateAmbient(snap.bpsIn + snap.bpsOut, !frozen && (mode === 'live' ? live.running : playback.playing));
    ui.renderStats(snap, {
      counts: flows.counts,
      pending: flows.pendingCount,
      open: flows.openCount,
      rtt: flows.rttStats,
    }, {
      counts: dns.counts,
      rtt: dns.rttStats,
    });
    if (radarOpen) renderRadar(snap);
    if (snap.bcastPps > 50 && statsNow - lastStormWarn > 30) {
      lastStormWarn = statsNow;
      ui.toast(`Broadcast storm? ${snap.bcastPps}/s broadcast-multicast frames in the last second.`, 'error');
    }

    const c = flows.counts, dc = dns.counts;
    sampleStatus(statsNow);
    const base = statusRing[0];
    const w = {
      est: c.established - base.est,
      half: c.halfOpen - base.half,
      ref: c.refused - base.ref,
      retrans: c.retrans - base.retrans,
      dnsFail: dc.nxdomain + dc.servfail + dc.timeouts - base.fail,
      dnsOk: dc.ok - base.ok,
      pkts: snap.totalPkts - base.pkts,
    };
    const reasons = [];
    let level = 0; // 0 ok, 1 degraded, 2 problem
    const attempts = w.est + w.half + w.ref;
    if (attempts >= 8 && w.est / attempts < 0.8) { reasons.push('TCP connections failing'); level = 2; }
    const lookups = w.dnsOk + w.dnsFail;
    if (lookups >= 8 && w.dnsFail / lookups > 0.15) { reasons.push('DNS failures'); level = 2; }
    if (w.pkts > 300 && w.retrans / w.pkts > 0.02) { reasons.push('packet loss (retransmissions)'); level = Math.max(level, 1); }
    if (snap.bcastPps > 50) { reasons.push('broadcast storm'); level = 2; }
    if (liveDropped > 0) { reasons.push('view incomplete (capture drops)'); level = Math.max(level, 1); }
    currentReasons = reasons;
    ui.setStatus(level === 2 ? 'problem' : level === 1 ? 'degraded' : 'ok', reasons);
    ui.hud({
      fps,
      active: traffic.activeCount(),
      pps: snap.pps,
      merged: traffic.aggregatedPkts,
      recycled: traffic.recycled,
      dropped: liveDropped,
    });
  }
}

function frame(now) {
  requestAnimationFrame(frame);
  step(now, true);
}
requestAnimationFrame(frame);

// Browsers suspend rAF for hidden tabs; keep the world ticking (~1 Hz) so
// stats, playback, and lane queues stay current while the page is hidden.
setInterval(() => {
  if (document.hidden) step(performance.now(), false);
}, 1000);
