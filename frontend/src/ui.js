// DOM overlay: mode tabs, capture controls, scenario/atmosphere selectors,
// stats dashboard, TCP/DNS health, hover tooltip, drag-and-drop PCAP,
// packet/convoy/flare detail panel with anatomy strip & Wireshark filter copy,
// playback bar, help modal, toasts. Pure view layer — main.js supplies callbacks.
import { FAIL_RED, FLAG_COLORS, FLAG_NAMES, LEGEND, PROTO_CSS, THEME, isBroadcast } from './config.js';
import { drawHistogram, drawSparkline } from './histogram.js';
import { fmtBps, fmtBytes } from './stats.js';

const hex = (n) => '#' + n.toString(16).padStart(6, '0');

export const esc = (s) => String(s ?? '—').replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[c]));

export function fmtDur(sec) {
  const s = Math.round(Math.max(sec, 0) * 10) / 10;
  const m = Math.floor(s / 60);
  return `${m}:${(s - m * 60).toFixed(1).padStart(4, '0')}`;
}

export function fmtTime(ts) {
  const d = new Date(ts * 1000);
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${d.toLocaleTimeString([], { hour12: false })}.${ms}`;
}

export function wiresharkFilterFor(p) {
  if (!p) return '';
  if (p.flowEvent) {
    const ref = p.syn ?? p.query ?? p.resp;
    if (!ref) return '';
    return wiresharkFilterFor(ref);
  }
  const parts = [];
  if (p.transport === 'TCP' || p.transport === 'UDP') {
    parts.push(p.transport.toLowerCase());
  } else if (p.transport === 'ICMP') {
    parts.push(p.src?.includes(':') ? 'icmpv6' : 'icmp');
  } else if (p.transport === 'ARP') {
    parts.push('arp');
  }
  if (p.src) parts.push(`${p.src.includes(':') ? 'ipv6' : 'ip'}.addr == ${p.src}`);
  if (p.dst && p.dst !== p.src) parts.push(`${p.dst.includes(':') ? 'ipv6' : 'ip'}.addr == ${p.dst}`);
  if (p.transport === 'TCP' || p.transport === 'UDP') {
    const lp = p.transport.toLowerCase();
    const ports = [...new Set([p.sport, p.dport].filter((v) => v != null))];
    for (const port of ports) parts.push(`${lp}.port == ${port}`);
  }
  return parts.join(' && ');
}

function renderHexDump(rawHex, layerOffs) {
  if (!rawHex || rawHex.length < 2) return '';
  const l3 = layerOffs?.[0] ?? 9999;
  const l4 = layerOffs?.[1] >= 0 ? layerOffs[1] : 9999;
  const l7 = layerOffs?.[2] >= 0 ? layerOffs[2] : 9999;
  const clsFor = (idx) => idx < l3 ? 'hx-l2' : idx < l4 ? 'hx-l3' : idx < l7 ? 'hx-l4' : 'hx-l7';
  const nBytes = Math.floor(rawHex.length / 2);
  const rows = [];
  for (let row = 0; row < nBytes; row += 8) {
    const addr = row.toString(16).padStart(4, '0');
    const hexCells = [];
    const asciiCells = [];
    for (let j = 0; j < 8; j++) {
      const idx = row + j;
      if (idx >= nBytes) {
        hexCells.push('  ');
        asciiCells.push(' ');
        continue;
      }
      const bHex = rawHex.slice(idx * 2, idx * 2 + 2);
      const val = parseInt(bHex, 16);
      const ch = val >= 32 && val <= 126 ? String.fromCharCode(val) : '.';
      const cls = clsFor(idx);
      hexCells.push(`<span class="${cls}">${bHex}</span>`);
      asciiCells.push(`<span class="${cls}">${esc(ch)}</span>`);
    }
    rows.push(`${addr}  ${hexCells.join(' ')}  ${asciiCells.join('')}`);
  }
  return `
    <details class="hex-dump">
      <summary>Frame bytes (first ${nBytes} B)</summary>
      <div class="hex-legend">
        <span class="hx-l2">■ L2</span>
        <span class="hx-l3">■ L3 IP</span>
        <span class="hx-l4">■ L4</span>
        <span class="hx-l7">■ Payload</span>
      </div>
      <pre class="hex-pre">${rows.join('\n')}</pre>
    </details>`;
}

function renderConvTrace(cur, flowPackets) {
  if (!Array.isArray(flowPackets) || flowPackets.length < 2) return '';
  const t0 = flowPackets[0].ts;
  const rows = flowPackets.slice(-6).map((p) => {
    const dt = Math.round((p.ts - t0) * 1000);
    const arrow = p.dir === 'in' ? '↓' : '↑';
    const note = p.sni ? `TLS ${p.sni}` : p.http_info ? p.http_info.slice(0, 22)
      : p.quic ? p.quic : p.flags ? p.flags : fmtBytes(p.size);
    const isCur = p.id === cur.id;
    return `<div class="conv-row${isCur ? ' is-cur' : ''}"><span>+${dt}ms ${arrow} ${esc(p.proto)}</span><span>${esc(note)} · ${fmtBytes(p.size)}</span></div>`;
  }).join('');
  return `<div class="conv-trace"><div class="text-[10px] font-bold tracking-wider text-slate-400 mb-1">CONVERSATION TRACE</div>${rows}</div>`;
}

const ICMP_NAMES_V4 = {
  0: 'echo reply', 3: 'destination unreachable', 5: 'redirect',
  8: 'echo request', 11: 'time exceeded (TTL)', 12: 'parameter problem',
};
const ICMP_NAMES_V6 = {
  1: 'destination unreachable', 2: 'packet too big', 3: 'time exceeded',
  4: 'parameter problem', 128: 'echo request', 129: 'echo reply',
  133: 'router solicitation', 134: 'router advertisement',
  135: 'neighbor solicitation', 136: 'neighbor advertisement',
};

function icmpName(p) {
  const v6 = !!p.src && p.src.includes(':');
  const name = (v6 ? ICMP_NAMES_V6 : ICMP_NAMES_V4)[p.icmp_type];
  return `type ${p.icmp_type}/${p.icmp_code ?? 0}${name ? ` — ${name}` : ''}`;
}

export class UI {
  constructor(callbacks) {
    this.cb = callbacks;
    this.el = {};
    for (const id of [
      'tab-live', 'tab-pcap', 'live-controls', 'pcap-controls', 'iface-select',
      'bpf-input', 'scenario-select', 'rate-select', 'btn-capture', 'file-input',
      'btn-sample', 'pcap-meta', 'stat-bw-in', 'stat-bw-out', 'stat-total',
      'spark-canvas', 'proto-list', 'talkers-list', 'legend-list', 'hud-fps',
      'hud-active', 'hud-pps', 'hud-merged', 'hud-recycled', 'hud-dropped',
      'tcph-est', 'tcph-pending', 'tcph-half', 'tcph-refused', 'tcph-rst',
      'tcph-retries', 'tcph-retrans', 'tcph-rtt', 'tcph-bar',
      'dnsh-ok', 'dnsh-nx', 'dnsh-sf', 'dnsh-to', 'dnsh-rtt',
      'status-pill', 'btn-sidebar', 'btn-atmo', 'btn-arcs', 'btn-radar',
      'btn-audio', 'btn-theme', 'btn-shot', 'btn-help', 'frozen-pill', 'tcph-open',
      'stats-panel', 'detail-panel', 'detail-title', 'detail-body', 'detail-close',
      'radar-card', 'radar-close', 'filter-chip', 'filter-chip-label',
      'btn-dir-in', 'btn-dir-out', 'hover-tip', 'drop-overlay',
      'help-modal', 'help-close',
      'playback-bar', 'btn-play', 'sel-speed', 'time-cur', 'time-total', 'time-abs',
      'scrub', 'scrub-wrap', 'scrub-tip', 'hist-canvas', 'toasts',
      'hint-space', 'hint-seek',
    ]) this.el[id] = document.getElementById(id);

    this.scrubbing = false;
    this.histBuckets = null;
    this._histDirty = false;
    this._lastPlaying = null;
    this._playbackDuration = 0;
    this._activeFilter = null;
    this._protoRowKey = '';
    this._talkerRowKey = '';

    // Collapse sidebar on tablets/phones (<= 1024px) when right panel opens
    this.compact = matchMedia('(max-width: 1024px)');
    this.toggleSidebar(!matchMedia('(max-width: 760px)').matches);
    matchMedia('(max-width: 760px)').addEventListener('change', (mq) => this.toggleSidebar(!mq.matches));
    this.el.freeze = document.getElementById('freeze');
    this.el.freeze.onclick = () => this.cb.onPlayToggle();
    this.buildLegend();

    this.el['tab-live'].onclick = () => this.cb.onModeSwitch('live');
    this.el['tab-pcap'].onclick = () => this.cb.onModeSwitch('pcap');
    this.el['btn-capture'].onclick = () => this.cb.onCaptureToggle();
    this.el['btn-sample'].onclick = () => this.cb.onLoadSample();
    this.el['file-input'].onchange = (e) => {
      const f = e.target.files[0];
      if (f) this.cb.onFileSelected(f);
      e.target.value = '';
    };
    this.el['scenario-select']?.addEventListener('change', (e) => this.cb.onScenarioChange?.(e.target.value));
    this.el['rate-select']?.addEventListener('change', (e) => this.cb.onRateChange?.(parseFloat(e.target.value)));
    this.el['btn-play'].onclick = () => this.cb.onPlayToggle();
    this.el['frozen-pill'].onclick = () => this.cb.onPlayToggle();
    this.el['sel-speed'].onchange = (e) => this.cb.onSpeedChange(parseFloat(e.target.value));
    this.el['detail-close'].onclick = () => this.cb.onDetailClose();
    this.el['btn-sidebar'].onclick = () => this.toggleSidebar();
    this.el['btn-atmo']?.addEventListener('click', () => this.cb.onCycleAtmosphere?.());
    this.el['btn-arcs']?.addEventListener('click', () => this.cb.onToggleArcs?.());
    this.el['btn-radar']?.addEventListener('click', () => this.cb.onToggleRadar?.());
    this.el['radar-close']?.addEventListener('click', () => this.cb.onToggleRadar?.(false));
    this.el['btn-audio']?.addEventListener('click', () => this.cb.onToggleAudio?.());
    this.el['filter-chip']?.addEventListener('click', () => this.cb.onClearSelection?.());
    this.el['btn-dir-in']?.addEventListener('click', () => this.cb.onDirClick?.('in'));
    this.el['btn-dir-out']?.addEventListener('click', () => this.cb.onDirClick?.('out'));

    // Help modal
    this.el['btn-help']?.addEventListener('click', () => this.toggleHelp());
    this.el['help-close']?.addEventListener('click', () => this.toggleHelp(false));
    this.el['help-modal']?.addEventListener('click', (e) => {
      if (e.target === this.el['help-modal']) this.toggleHelp(false);
    });

    // Drag & drop PCAP anywhere on window
    let dragDepth = 0;
    window.addEventListener('dragenter', (e) => {
      if (!e.dataTransfer?.types?.includes('Files')) return;
      e.preventDefault();
      dragDepth++;
      this.el['drop-overlay'].hidden = false;
    });
    window.addEventListener('dragover', (e) => {
      if (!e.dataTransfer?.types?.includes('Files')) return;
      e.preventDefault();
    });
    window.addEventListener('dragleave', () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) this.el['drop-overlay'].hidden = true;
    });
    window.addEventListener('drop', (e) => {
      dragDepth = 0;
      this.el['drop-overlay'].hidden = true;
      const file = e.dataTransfer?.files?.[0];
      if (!file) return;
      e.preventDefault();
      this.cb.onFileDropped?.(file);
    });

    // interactive camera preset pills
    this.camBtns = Array.from(document.querySelectorAll('.cam-btn[data-cam]'));
    for (const btn of this.camBtns) {
      btn.addEventListener('click', () => this.cb.onCameraPreset(Number(btn.dataset.cam)));
    }

    const scrub = this.el['scrub'];
    const scrubTip = this.el['scrub-tip'];
    scrub.addEventListener('pointerdown', (e) => {
      this.scrubbing = true;
      scrub.setPointerCapture(e.pointerId);
    });
    scrub.addEventListener('lostpointercapture', () => {
      if (!this.scrubbing) return;
      this.scrubbing = false;
      this.cb.onScrub(scrub.value / 1000);
      scrubTip.classList.add('hidden');
    });
    scrub.addEventListener('input', () => {
      const frac = scrub.value / 1000;
      if (!this.scrubbing) this.cb.onScrub(frac);
      else {
        drawHistogram(this.el['hist-canvas'], this.histBuckets, frac);
        this.el['time-cur'].textContent = fmtDur(frac * this._playbackDuration);
      }
    });
    scrub.addEventListener('pointermove', (e) => {
      if (!this._playbackDuration) return;
      const rect = scrub.getBoundingClientRect();
      if (rect.width <= 0) return;
      const frac = Math.min(Math.max((e.clientX - rect.left) / rect.width, 0), 1);
      const h = this.histBuckets;
      const i = Math.min(h.n - 1, Math.floor(frac * h.n));
      scrubTip.textContent = `${fmtDur(frac * this._playbackDuration)} · ${h.totals[i]} pkts`
        + (h.tickRst[i] ? ' · RST' : '') + (h.tickDns[i] ? ' · DNS error' : '');
      scrubTip.classList.remove('hidden');
      const pad = Math.min(scrubTip.offsetWidth, rect.width) / 2;
      scrubTip.style.left = `${Math.max(pad, Math.min(rect.width - pad, frac * rect.width))}px`;
    });
    scrub.addEventListener('pointerleave', () => scrubTip.classList.add('hidden'));

    window.addEventListener('resize', () => { this._histDirty = true; });

    // Keep Space as the playback shortcut after a pointer click. Tabbing
    // to a button should still allow native keyboard activation.
    let keyboardFocus = false;
    document.addEventListener('pointerdown', () => { keyboardFocus = false; });
    document.addEventListener('keydown', (e) => {
      if (e.code === 'Tab') keyboardFocus = true;
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (/INPUT|SELECT|TEXTAREA/.test(e.target.tagName) && e.code !== 'Escape' &&
          !(e.target === scrub && e.code === 'Space')) return;
      if (e.code === 'Space' && e.target.tagName === 'BUTTON' && keyboardFocus) return;
      if (e.code === 'Space') { e.preventDefault(); this.cb.onPlayToggle(); }
      else if (e.code === 'Escape') {
        if (!this.el['help-modal'].hidden) this.toggleHelp(false);
        else this.cb.onClearSelection?.();
      }
      else if (e.code === 'KeyH') { this.toggleSidebar(); }
      else if (e.code === 'KeyR') { this.cb.onCycleAtmosphere?.(); }
      else if (e.code === 'KeyA') { this.cb.onToggleArcs?.(); }
      else if (e.code === 'KeyT') { this.cb.onToggleRadar?.(); }
      else if (e.code === 'KeyM') { this.cb.onToggleAudio?.(); }
      else if (e.key === '?') { this.toggleHelp(); }
      else if (e.code === 'ArrowRight') this.cb.onSeekRelative(5);
      else if (e.code === 'ArrowLeft') this.cb.onSeekRelative(-5);
      else if (e.code === 'Digit1') this.cb.onCameraPreset(1);
      else if (e.code === 'Digit2') this.cb.onCameraPreset(2);
      else if (e.code === 'Digit3') this.cb.onCameraPreset(3);
      else if (e.code === 'Digit4') this.cb.onCameraPreset(4);
      else if (e.code === 'Digit5') this.cb.onCameraPreset(5);
      else if (e.code === 'Digit6') this.cb.onCameraPreset(6);
    });
    this.el['btn-shot'].addEventListener('click', () => this.cb.onScreenshot());

    // colorblind-safe palette toggle (now live in place!)
    this.syncThemeButton();
    this.el['btn-theme'].addEventListener('click', () => this.cb.onThemeToggle());

    // health rows drill down into recent evidence
    const drill = {
      'tcph-half': ['halfopen', 'Half-open connections'],
      'tcph-refused': ['refused', 'Refused connections'],
      'tcph-rst': ['rst', 'Recent resets'],
      'tcph-retrans': ['retrans', 'Retransmissions'],
      'dnsh-nx': ['nxdomain', 'NXDOMAIN names'],
      'dnsh-sf': ['servfail', 'SERVFAIL lookups'],
      'dnsh-to': ['dnstimeout', 'DNS timeouts'],
    };
    for (const [id, [kind, title]] of Object.entries(drill)) {
      const row = this.el[id]?.parentElement;
      if (!row) continue;
      row.classList.add('cursor-pointer', 'hover:bg-slate-800/60', 'rounded', 'px-1', '-mx-1');
      row.title = 'Select to view recent evidence';
      row.tabIndex = 0;
      row.setAttribute('role', 'button');
      row.onkeydown = (e) => {
        if (e.code === 'Enter' || e.code === 'Space') {
          e.preventDefault(); e.stopPropagation(); row.click();
        }
      };
      row.addEventListener('click', () => this.cb.onHealthClick(kind, title));
    }
    this.el['status-pill'].addEventListener('click', () => this.cb.onStatusClick());

    // Top Talkers: click an IP to spotlight everything touching it
    this.el['talkers-list'].addEventListener('click', (e) => {
      const ip = e.target.closest('[data-ip]')?.dataset.ip;
      if (ip) this.cb.onTalkerClick(ip);
    });

    // Protocols: click a protocol row to spotlight that protocol
    this.el['proto-list'].addEventListener('click', (e) => {
      const proto = e.target.closest('[data-proto]')?.dataset.proto;
      if (proto) this.cb.onProtoClick?.(proto);
    });

    // Detail panel dynamic actions (Chase, Focus incident, Copy Wireshark filter)
    this.el['detail-body'].addEventListener('click', (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const act = btn.dataset.action;
      if (act === 'chase') this.cb.onCameraPreset(4);
      else if (act === 'focus-incident') this.cb.onFocusSelected?.();
      else if (act === 'copy-filter') {
        const filter = btn.dataset.filter || '';
        if (!filter) return;
        navigator.clipboard?.writeText(filter).then(
          () => this.toast(`Copied Wireshark filter: ${filter}`, 'success'),
          () => this.toast(filter, 'info'),
        );
      } else if (act === 'spotlight-ip') {
        const ip = btn.dataset.ip;
        if (ip) this.cb.onTalkerClick(ip);
      }
    });
  }

  syncThemeButton() {
    const themeBtn = this.el['btn-theme'];
    if (THEME === 'colorblind') {
      themeBtn.classList.remove('border-slate-700', 'text-slate-400', 'hover:text-slate-200');
      themeBtn.classList.add('bg-cyan-500/20', 'text-cyan-300', 'border-cyan-500/50', 'hover:bg-cyan-500/30');
      themeBtn.setAttribute('aria-pressed', 'true');
      themeBtn.title = 'Colorblind-safe palette ON — click for the night palette';
    } else {
      themeBtn.classList.remove('bg-cyan-500/20', 'text-cyan-300', 'border-cyan-500/50', 'hover:bg-cyan-500/30');
      themeBtn.classList.add('border-slate-700', 'text-slate-400', 'hover:text-slate-200');
      themeBtn.setAttribute('aria-pressed', 'false');
      themeBtn.title = 'Toggle colorblind-safe palette (live)';
    }
  }

  refreshTheme() {
    this.syncThemeButton();
    this.buildLegend();
    this._protoRowKey = '';
    this._histDirty = true;
  }

  setToolbarState({ atmosphereLabel, arcsOn, radarOpen, audioOn }) {
    if (atmosphereLabel != null && this.el['btn-atmo']) {
      this.el['btn-atmo'].title = `Atmosphere: ${atmosphereLabel} (R)`;
      this.el['btn-atmo'].setAttribute('aria-pressed', String(atmosphereLabel !== 'Twilight'));
    }
    if (arcsOn != null && this.el['btn-arcs']) {
      this.el['btn-arcs'].setAttribute('aria-pressed', String(arcsOn));
    }
    if (radarOpen != null && this.el['btn-radar']) {
      this.el['btn-radar'].setAttribute('aria-pressed', String(radarOpen));
      this.el['radar-card'].hidden = !radarOpen;
    }
    if (audioOn != null && this.el['btn-audio']) {
      this.el['btn-audio'].setAttribute('aria-pressed', String(audioOn));
    }
  }

  setFilterChip(sel) {
    this._activeFilter = sel;
    const chip = this.el['filter-chip'];
    if (!chip) return;
    if (!sel) {
      chip.hidden = true;
      return;
    }
    const labelMap = {
      host: sel.key,
      proto: sel.key,
      dir: sel.key === 'in' ? 'Inbound ↓' : 'Outbound ↑',
      flow: 'Conversation',
      lane: `${sel.key} lane`,
    };
    this.el['filter-chip-label'].textContent = labelMap[sel.type] ?? sel.key;
    chip.hidden = false;
  }

  showHoverTip(meta, x, y) {
    const tip = this.el['hover-tip'];
    if (!tip) return;
    if (!meta) { tip.hidden = true; return; }
    let html = '';
    if (meta.flowEvent) {
      const target = meta.dns ? (meta.resp?.dns_qname ?? meta.query?.dns_qname ?? '?') : `${meta.syn?.dst}:${meta.syn?.dport}`;
      html = `<div class="font-bold text-amber-300">${esc(meta.flowEvent.toUpperCase())}</div><div class="font-mono text-[10px] text-slate-300">${esc(target)}</div>`;
    } else if (meta.aggregate) {
      html = `<div class="font-bold text-cyan-300">Convoy ×${meta.count} · ${esc(meta.lane)}</div><div class="text-[10px] text-slate-300">${fmtBytes(meta.bytes)}</div>`;
    } else {
      const c = PROTO_CSS[meta.proto] ?? '#94a3b8';
      const name = meta.dns_qname || meta.sni || meta._sni;
      html = `
        <div class="flex items-center gap-1.5 font-bold"><span style="color:${c}">${esc(meta.proto)}</span>
        <span class="text-slate-400">${meta.dir === 'in' ? '↓' : '↑'}</span>
        <span class="text-slate-200">${fmtBytes(meta.size)}</span></div>
        <div class="font-mono text-[10px] text-slate-300 truncate">${esc(name || `${meta.src} → ${meta.dst}`)}</div>`;
    }
    tip.innerHTML = html;
    tip.hidden = false;
    const pad = 14;
    const tw = tip.offsetWidth || 160;
    const th = tip.offsetHeight || 42;
    tip.style.left = `${Math.min(x + pad, window.innerWidth - tw - 10)}px`;
    tip.style.top = `${Math.max(10, Math.min(y - th - 8, window.innerHeight - th - 10))}px`;
  }

  toggleHelp(force) {
    const modal = this.el['help-modal'];
    if (!modal) return;
    const show = typeof force === 'boolean' ? force : modal.hidden;
    modal.hidden = !show;
    this.el['btn-help']?.setAttribute('aria-expanded', String(show));
  }

  /** Toggle visibility of the left stats sidebar. */
  toggleSidebar(force) {
    this._sidebarOpen = typeof force === 'boolean' ? force : !this._sidebarOpen;
    if (this._sidebarOpen && this.compact.matches) this.cb.onClearSelection();
    this.el['stats-panel'].classList.toggle('hidden', !this._sidebarOpen);
    const b = this.el['btn-sidebar'];
    b.setAttribute('aria-pressed', String(this._sidebarOpen));
    b.className = this._sidebarOpen
      ? 'px-2 py-1 rounded-md text-[10px] font-bold border border-cyan-500/50 bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/25 transition-colors cursor-pointer'
      : 'px-2 py-1 rounded-md text-[10px] font-bold border border-slate-700 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer';
  }

  /** Highlight active camera preset button in bottom control bar. */
  setCameraMode(preset) {
    for (const btn of this.camBtns) {
      const active = Number(btn.dataset.cam) === preset;
      btn.className = active
        ? 'cam-btn px-1.5 py-0.5 rounded text-[10px] font-semibold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 transition-colors cursor-pointer'
        : 'cam-btn px-1.5 py-0.5 rounded text-[10px] font-semibold text-slate-300 border border-transparent hover:bg-slate-800/80 transition-colors cursor-pointer';
    }
  }

  /** Freeze-frame indicator for live mode. */
  setFrozen(frozen) {
    this.el.freeze.textContent = frozen ? '▶ Resume' : 'Ⅱ Freeze';
    this.el.freeze.setAttribute('aria-pressed', String(frozen));
    this.el['frozen-pill'].classList.toggle('hidden', !frozen);
  }

  /** Glanceable verdict: 'ok' | 'degraded' | 'problem' + reason list. */
  setStatus(verdict, reasons) {
    const pill = this.el['status-pill'];
    const base = 'w-full px-3 py-1.5 rounded-lg text-xs font-bold tracking-wide text-left border transition-colors cursor-pointer ';
    if (verdict === 'ok') {
      pill.className = base + 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
      pill.textContent = '● NETWORK OK';
    } else if (verdict === 'degraded') {
      pill.className = base + 'bg-amber-500/15 text-amber-300 border-amber-500/40';
      pill.textContent = `⚠ DEGRADED — ${reasons[0] ?? ''}`;
    } else {
      pill.className = base + 'bg-red-500/20 text-red-300 border-red-500/50';
      pill.textContent = `✖ PROBLEM — ${reasons.join(' · ')}`;
    }
    pill.title = reasons.length ? reasons.join('\n') + '\n(click for details)' : 'no active issues';
  }

  /** Drill-down list in the detail panel (health rows, status pill). */
  showHealthList(title, entries, hint, { heading = 'HEALTH EVIDENCE', emptyHtml } = {}) {
    const rows = entries.length
      ? entries.slice(0, 14).map((e) => {
        const ipMatch = e.target.match(/(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})/);
        const ipAttr = ipMatch ? ` data-action="spotlight-ip" data-ip="${esc(ipMatch[1])}" title="Click to spotlight ${esc(ipMatch[1])}"` : '';
        return `
        <div class="flex justify-between gap-3 py-1.5 border-b border-slate-800/80 ${ipMatch ? 'cursor-pointer hover:bg-slate-800/50 rounded px-1 -mx-1' : ''}"${ipAttr}>
          <span class="num font-mono text-slate-200 break-words min-w-0">${esc(e.target)}</span>
          <span class="text-slate-400 shrink-0 text-right">×${e.count}${e.extra ? `<div class="text-[10px] text-slate-500">${esc(e.extra)}</div>` : ''}</span>
        </div>`;
      }).join('')
      : (emptyHtml ?? '<div class="text-slate-500 py-2">Nothing recorded in this session yet.</div>');
    this.el['detail-title'].textContent = heading;
    this.el['detail-body'].innerHTML = `
      <div class="badge bg-slate-200/10 text-slate-100 mb-2">${esc(title)}</div>
      ${hint ? `<p class="text-slate-400 mb-2 leading-relaxed">${esc(hint)}</p>` : ''}
      ${rows}`;
    if (this.compact.matches) this.toggleSidebar(false);
    this.el['detail-panel'].classList.remove('hidden');
  }

  buildLegend() {
    const rows = LEGEND.map((l) => `
      <div><i class="inline-block w-2.5 h-2.5 rounded-sm mr-1.5 align-middle"
              style="background:${l.css ?? PROTO_CSS[l.proto]}"></i>${esc(l.text)}</div>`);
    rows.push(`
      <div class="mt-1 text-slate-400">🚦 Control cars (whole body =
        <span style="color:${hex(FLAG_COLORS.S)}">opening</span> ·
        <span style="color:${hex(FLAG_COLORS.SA)}">accepted</span> ·
        <span style="color:${hex(FLAG_COLORS.F)}">closing</span> ·
        <span style="color:${hex(FLAG_COLORS.R)}">reset</span>)</div>
      <div class="text-slate-400">🚨 Breakdowns on the shoulder = failures
        (<span class="text-amber-300">no answer</span> ·
        <span style="color:${hex(FAIL_RED)}">refused / bad name</span>) — repeats grow them; click for the story</div>
      <div class="text-slate-500 mt-1">cyan edge → inbound · pink edge → outbound · amber convoy = SYN flood · red convoy = RST/RTX/DNS!</div>
      <div class="text-slate-500">⏱ intra-lane spacing = exact timing (lanes run at distinct speeds) · click rows to spotlight with causal 3D arcs</div>`);
    this.el['legend-list'].innerHTML = rows.join('');
  }

  setMode(mode) {
    const live = mode === 'live';
    this.mode = mode;
    this.el.freeze.hidden = !live;
    this.el['tab-live'].setAttribute('aria-pressed', String(live));
    this.el['tab-pcap'].setAttribute('aria-pressed', String(!live));
    this.el['tab-live'].className = `px-3 py-1.5 cursor-pointer ${live ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'}`;
    this.el['tab-pcap'].className = `px-3 py-1.5 cursor-pointer ${!live ? 'bg-fuchsia-500/20 text-fuchsia-300' : 'text-slate-400 hover:text-slate-200'}`;
    this.el['live-controls'].classList.toggle('hidden', !live);
    this.el['pcap-controls'].classList.toggle('hidden', live);
    this.el['hint-space'].textContent = live ? 'freeze' : 'play/pause';
    this.el['hint-seek'].classList.toggle('hidden', live);
  }

  setCaptureState(running) {
    const b = this.el['btn-capture'];
    this.el['iface-select'].disabled = running;
    this.el['bpf-input'].disabled = running;
    b.textContent = running ? 'Stop' : 'Start';
    b.className = `shrink-0 px-3 py-1.5 rounded-md font-bold transition-colors whitespace-nowrap cursor-pointer ${
      running ? 'bg-red-500/90 hover:bg-red-400 text-red-950'
              : 'bg-emerald-500/90 hover:bg-emerald-400 text-emerald-950'}`;
  }

  fillInterfaces(list) {
    const sel = this.el['iface-select'];
    sel.innerHTML = '<option value="__demo__">Demo traffic (no capture)</option>';
    for (const i of list) {
      const opt = document.createElement('option');
      opt.value = i.id;
      const ip = i.ips?.[0] ? ` — ${i.ips[0]}` : '';
      opt.textContent = `${i.description}${ip}`;
      sel.appendChild(opt);
    }
  }

  setPlaybackVisible(visible) {
    this.el['playback-bar'].classList.toggle('hidden', !visible);
    this.el['playback-bar'].classList.toggle('flex', visible);
    if (visible) this._histDirty = true;
  }

  setPcapMeta(text) {
    this.el['pcap-meta'].textContent = text;
    this.el['pcap-meta'].title = text;
  }
  setHistogram(buckets) {
    this.histBuckets = buckets;
    this._histDirty = true;
  }

  updatePlayback(pb) {
    if (!pb.loaded || this.scrubbing) return;
    this._playbackDuration = pb.meta.end - pb.meta.start;
    // called every frame — skip work only when time, play state, and layout are unchanged
    if (this._lastT === pb.t && this._lastPlaying === pb.playing && !this.scrubbing && !this._histDirty) return;
    this._lastT = pb.t;
    this._lastPlaying = pb.playing;
    this._histDirty = false;
    this.el['btn-play'].textContent = pb.playing ? '❚❚' : '▶';
    this.el['btn-play'].disabled = this._playbackDuration === 0;
    this.el['btn-play'].setAttribute('aria-label', pb.playing ? 'Pause capture' : 'Play capture');
    this.el['time-cur'].textContent = fmtDur(pb.t - pb.meta.start);
    this.el['time-total'].textContent = fmtDur(this._playbackDuration);
    this.el['scrub'].setAttribute('aria-valuetext', `${this.el['time-cur'].textContent} of ${this.el['time-total'].textContent}`);
    const sec = Math.floor(pb.t);
    if (this._dateSec !== sec) {
      this._dateSec = sec;
      this._dateStr = new Date(sec * 1000).toLocaleDateString();
    }
    this.el['time-abs'].textContent = `${this._dateStr} ${fmtTime(pb.t)}`;
    this.el['scrub'].value = Math.round(pb.progress * 1000);
    drawHistogram(this.el['hist-canvas'], this.histBuckets, pb.progress);
  }

  renderStats(s, flow, dns) {
    this.el['stat-bw-in'].textContent = fmtBps(s.bpsIn);
    this.el['stat-bw-out'].textContent = fmtBps(s.bpsOut);
    this.el['stat-total'].textContent =
      `${s.totalPkts.toLocaleString()} pkts · ${fmtBytes(s.totalBytes)}`
      + (s.bcastWin > 0 ? ` · ${s.bcastWin.toLocaleString()} bcast` : '');
    drawSparkline(this.el['spark-canvas'], s.buckets, s.laneSeries);

    // Reconcile protocol rows in place so clicks are never swallowed by 4Hz reflow
    const protos = s.protoDist.slice(0, 8);
    const protoKey = protos.map((p) => p.proto).join('|');
    const protoHost = this.el['proto-list'];
    if (protoKey !== this._protoRowKey) {
      this._protoRowKey = protoKey;
      protoHost.innerHTML = protos.map((p) => `
        <div class="proto-row flex items-center gap-2" data-proto="${esc(p.proto)}" title="Click to spotlight ${esc(p.proto)}">
          <i class="w-2.5 h-2.5 rounded-sm shrink-0" style="background:${PROTO_CSS[p.proto] ?? '#64748b'}"></i>
          <span class="w-14 font-semibold text-slate-300">${esc(p.proto)}</span>
          <div class="grow h-1.5 bg-slate-800 rounded-full overflow-hidden">
            <div class="h-full rounded-full" style="width:${(p.frac * 100).toFixed(1)}%;background:${PROTO_CSS[p.proto] ?? '#64748b'}"></div>
          </div>
          <span class="num text-slate-400 w-12 text-right">${p.pkts.toLocaleString()}</span>
        </div>`).join('') || '<div class="text-slate-600">no traffic yet</div>';
    } else {
      protos.forEach((p, idx) => {
        const row = protoHost.children[idx];
        if (!row) return;
        const active = this._activeFilter?.type === 'proto' && this._activeFilter.key === p.proto;
        row.dataset.active = String(active);
        const bar = row.querySelector('div > div');
        if (bar) bar.style.width = `${(p.frac * 100).toFixed(1)}%`;
        const cnt = row.lastElementChild;
        if (cnt) cnt.textContent = p.pkts.toLocaleString();
      });
    }

    // Reconcile top talkers in place to avoid click flicker
    const talkers = s.topTalkers;
    const maxB = talkers[0]?.bytes || 1;
    const talkerKey = talkers.map((t) => t.ip).join('|');
    const talkerHost = this.el['talkers-list'];
    if (talkerKey !== this._talkerRowKey) {
      this._talkerRowKey = talkerKey;
      talkerHost.innerHTML = talkers.map((t) => `
        <div class="flex items-center gap-2 cursor-pointer hover:bg-slate-800/60 rounded px-1 -mx-1" data-ip="${esc(t.ip)}" title="Click to spotlight this host on the road">
          <span class="w-32 truncate text-slate-300 pointer-events-none">${esc(t.ip)}</span>
          <div class="grow h-1.5 bg-slate-800 rounded-full overflow-hidden">
            <div class="h-full bg-cyan-500/80 rounded-full" style="width:${((t.bytes / maxB) * 100).toFixed(1)}%"></div>
          </div>
          <span class="text-slate-400 w-14 text-right">${fmtBytes(t.bytes)}</span>
        </div>`).join('') || '<div class="text-slate-600">no traffic yet</div>';
    } else {
      talkers.forEach((t, idx) => {
        const row = talkerHost.children[idx];
        if (!row) return;
        const bar = row.querySelector('div > div');
        if (bar) bar.style.width = `${((t.bytes / maxB) * 100).toFixed(1)}%`;
        const sz = row.lastElementChild;
        if (sz) sz.textContent = fmtBytes(t.bytes);
      });
    }

    if (flow) {
      const c = flow.counts;
      this.el['tcph-est'].textContent = c.established.toLocaleString();
      this.el['tcph-pending'].textContent = flow.pending.toLocaleString();
      this.el['tcph-open'].textContent = (flow.open ?? 0).toLocaleString();
      this.el['tcph-half'].textContent = c.halfOpen.toLocaleString();
      this.el['tcph-refused'].textContent = c.refused.toLocaleString();
      this.el['tcph-rst'].textContent = c.resets.toLocaleString();
      this.el['tcph-retries'].textContent = c.synRetries.toLocaleString();
      this.el['tcph-retrans'].textContent = c.retrans.toLocaleString();
      this.el['tcph-rtt'].textContent = flow.rtt
        ? `${flow.rtt.med.toFixed(0)} / ${flow.rtt.p95.toFixed(0)} ms`
        : '—';
      const attempts = c.established + c.halfOpen + c.refused;
      const okFrac = attempts ? c.established / attempts : 1;
      this.el['tcph-bar'].style.width = `${(okFrac * 100).toFixed(1)}%`;
      this.el['tcph-bar'].className = `h-full rounded-full ${okFrac > 0.9 ? 'bg-emerald-500' : okFrac > 0.6 ? 'bg-amber-500' : 'bg-red-500'}`;
    }
    if (dns) {
      const d = dns.counts;
      this.el['dnsh-ok'].textContent = d.ok.toLocaleString();
      this.el['dnsh-nx'].textContent = d.nxdomain.toLocaleString();
      this.el['dnsh-sf'].textContent = d.servfail.toLocaleString();
      this.el['dnsh-to'].textContent = d.timeouts.toLocaleString();
      this.el['dnsh-rtt'].textContent = dns.rtt ? `${dns.rtt.med.toFixed(0)} ms` : '—';
    }
  }

  hud({ fps, active, pps, merged, recycled, dropped }) {
    this.el['hud-fps'].textContent = fps.toFixed(0);
    this.el['hud-fps'].className = fps >= 55 ? 'text-emerald-400' : fps >= 30 ? 'text-amber-400' : 'text-red-400';
    this.el['hud-active'].textContent = active.toLocaleString();
    this.el['hud-pps'].textContent = pps.toLocaleString();
    this.el['hud-merged'].textContent = merged.toLocaleString();
    this.el['hud-recycled'].textContent = recycled.toLocaleString();
    const drop = this.el['hud-dropped'];
    drop.textContent = dropped.toLocaleString();
    drop.className = dropped > 0 ? 'text-red-400 font-bold' : 'text-slate-100';
  }

  showDetail(meta, flowPackets = null) {
    if (!meta) { this.el['detail-panel'].classList.add('hidden'); return; }
    let html, heading;
    if (meta.flowEvent) {
      heading = meta.dns ? 'DNS FAILURE' : 'CONNECTION FAILURE';
      html = this.flowDetail(meta);
    } else if (meta.aggregate) {
      heading = 'CONVOY DETAIL';
      html = this.convoyDetail(meta);
    } else {
      heading = 'PACKET DETAIL';
      html = this.packetDetail(meta, flowPackets);
    }
    this.el['detail-title'].textContent = heading;
    this.el['detail-body'].innerHTML = html;
    if (this.mode === 'pcap' && !meta.aggregate) this.addConversation?.(meta.syn ?? meta);
    if (this.compact.matches) this.toggleSidebar(false);
    this.el['detail-panel'].classList.remove('hidden');
  }

  row(k, v) {
    return `
      <div class="flex justify-between gap-3 py-1.5 border-b border-slate-800/80">
        <span class="text-slate-500 shrink-0">${k}</span>
        <span class="num font-mono text-slate-200 text-right break-words min-w-0">${v}</span>
      </div>`;
  }

  dirBadge(dir) {
    return dir === 'in'
      ? '<span class="badge bg-cyan-500/20 text-cyan-300">▼ INBOUND</span>'
      : '<span class="badge bg-fuchsia-500/20 text-fuchsia-300">▲ OUTBOUND</span>';
  }

  anatomyStrip(p) {
    const l2Label = p.l2 ? `L2 ${p.l2}` : (p.smac ? 'L2 ETH' : 'L3 RAW');
    const l3 = p.src?.includes(':') ? 'IPv6' : p.transport === 'ARP' ? 'ARP' : 'IPv4';
    const l4 = p.transport || 'L4';
    const l7 = p.quic ? p.quic
      : p.tls_ver ? `${p.tls_ver}${p.tls_alpn ? ' · ' + p.tls_alpn : ''}`
      : p.dns_qtype ? `DNS ${p.dns_qtype}`
      : p.proto && p.proto !== l4 ? p.proto : null;
    const pills = [
      `<span class="anatomy-pill">${esc(l2Label)}</span>`,
      ...(p.vlan != null ? [`<span class="anatomy-pill">VLAN ${esc(p.vlan)}</span>`] : []),
      `<span class="anatomy-pill">${esc(l3)}</span>`,
      `<span class="anatomy-pill">${esc(l4)}${p.dport != null ? ':' + esc(p.dport) : ''}</span>`,
    ];
    if (l7) pills.push(`<span class="anatomy-pill" style="border-color:${PROTO_CSS[p.proto] ?? '#38bdf8'}">${esc(l7)}</span>`);
    return `<div class="anatomy-strip">${pills.join('')}</div>`;
  }

  packetDetail(p, flowPackets = null) {
    const flagStr = p.flags
      ? p.flags.split('').map((f) => FLAG_NAMES[f] ?? f).join(' + ')
      : '—';
    const protoColor = PROTO_CSS[p.proto] ?? '#64748b';
    const dnsRow = p.dns_qr != null
      ? this.row('DNS', esc(`${p.dns_qr === 0 ? 'query' : 'response'}${p.dns_qtype ? ' ' + p.dns_qtype : ''}${p.dns_qname ? ' · ' + p.dns_qname : ''}${p.dns_qr === 1 ? ' · ' + ({ 0: 'NOERROR', 2: 'SERVFAIL', 3: 'NXDOMAIN' }[p.dns_rcode] ?? 'rcode ' + p.dns_rcode) : ''}`))
      : '';
    const dnsAnsRow = Array.isArray(p.dns_answers) && p.dns_answers.length
      ? this.row('Answers', esc(p.dns_answers.join(', ') + (p.dns_ttl != null ? ` (TTL ${p.dns_ttl}s)` : '')))
      : '';
    const sni = p.sni ?? p._sni;
    const wsFilter = wiresharkFilterFor(p);
    return `
      <div class="flex items-center gap-2 mb-1.5 flex-wrap">
        <span class="badge" style="background:${protoColor}22;color:${protoColor}">${esc(p.proto)}</span>
        ${this.dirBadge(p.dir)}
        <span class="badge bg-slate-700/60 text-slate-300">${esc(p.transport)}</span>
        ${isBroadcast(p) ? '<span class="badge bg-amber-500/20 text-amber-300">📢 BROADCAST</span>' : ''}
        ${p.retrans ? '<span class="badge bg-red-500/20 text-red-300">🔁 RETRANSMISSION</span>' : ''}
      </div>
      ${this.anatomyStrip(p)}
      ${this.row('Timestamp', esc(fmtTime(p.ts)))}
      ${this.row('Source IP', `${esc(p.src)}${p.sport != null ? ':' + esc(p.sport) : ''}`)}
      ${this.row('Dest IP', `${esc(p.dst)}${p.dport != null ? ':' + esc(p.dport) : ''}`)}
      ${p.smac || p.dmac ? this.row('MACs', esc(`${p.smac ?? '—'} → ${p.dmac ?? '—'}`)) : ''}
      ${p.vlan != null ? this.row('802.1Q VLAN', esc(`ID ${p.vlan}`)) : ''}
      ${this.row('Size', `${esc(p.size.toLocaleString())} B${p.plen != null ? ` (${p.plen.toLocaleString()} B payload)` : ''}`)}
      ${this.row('TTL / Hop', esc(p.ttl ?? '—'))}
      ${p.transport === 'TCP' ? this.row('TCP flags', esc(flagStr)) : ''}
      ${p.seq != null ? this.row('Seq / Ack', esc(`${p.seq.toLocaleString()} / ${p.ack != null ? p.ack.toLocaleString() : '—'}`)) : ''}
      ${p.win != null ? this.row('Window', esc(`${p.win.toLocaleString()} B${p.mss != null ? ` · MSS ${p.mss}` : ''}`)) : ''}
      ${p.icmp_type != null ? this.row('ICMP', esc(icmpName(p) + (p.icmp_id != null ? ` · id=${p.icmp_id} seq=${p.icmp_seq}` : ''))) : ''}
      ${p.arp_op ? this.row('ARP Op', esc(p.arp_op)) : ''}
      ${dnsRow}
      ${dnsAnsRow}
      ${p.http_info ? this.row('HTTP', esc(p.http_info)) : ''}
      ${p.quic ? this.row('QUIC', esc(p.quic)) : ''}
      ${p.tls_ver ? this.row('TLS / ALPN', esc(`${p.tls_ver}${p.tls_alpn ? ' · ' + p.tls_alpn : ''}`)) : ''}
      ${sni ? this.row('Server name (SNI)', esc(sni)) : ''}
      ${this.row('Packet #', esc('#' + p.id))}
      ${renderConvTrace(p, flowPackets)}
      ${renderHexDump(p.raw_hex, p.layer_offs)}
      <div class="detail-actions">
        <button type="button" data-action="chase">Chase (4)</button>
        ${wsFilter ? `<button type="button" data-action="copy-filter" data-filter="${esc(wsFilter)}">Copy Wireshark</button>` : ''}
      </div>
    `;
  }

  convoyDetail(a) {
    const protoRows = Object.entries(a.protos).sort((x, y) => y[1] - x[1])
      .map(([proto, n]) => `<span class="badge mr-1 mb-1" style="background:${PROTO_CSS[proto] ?? '#64748b'}22;color:${PROTO_CSS[proto] ?? '#94a3b8'}">${esc(proto)} ×${n}</span>`)
      .join('');
    const anomalies = [
      a.synCount ? `<span class="badge mr-1 mb-1 bg-amber-500/20 text-amber-300">SYN ×${a.synCount}</span>` : '',
      a.rstCount ? `<span class="badge mr-1 mb-1 bg-red-500/20 text-red-300">RST ×${a.rstCount}</span>` : '',
      a.retransCount ? `<span class="badge mr-1 mb-1 bg-red-500/20 text-red-300">Retrans ×${a.retransCount}</span>` : '',
      a.dnsErrCount ? `<span class="badge mr-1 mb-1 bg-rose-500/20 text-rose-300">DNS err ×${a.dnsErrCount}</span>` : '',
    ].filter(Boolean).join('');
    const samples = a.samples.map((p) => `
      <div class="num font-mono text-[10px] text-slate-400 py-0.5 border-b border-slate-800/60">
        ${esc(p.proto)} ${esc(p.src)}${p.sport ? ':' + p.sport : ''} → ${esc(p.dst)}${p.dport ? ':' + p.dport : ''} · ${p.size} B${p.flags ? ' ' + esc(p.flags) : ''}
      </div>`).join('');
    return `
      <div class="flex items-center gap-2 mb-2 flex-wrap">
        <span class="badge bg-slate-200/10 text-slate-100">🚛 CONVOY — packet burst</span>
        ${this.dirBadge(a.dir)}
      </div>
      <p class="text-slate-400 mb-2">Burst merged to keep the lane readable. Every packet is still counted in the stats.</p>
      ${this.row('Packets', a.count.toLocaleString())}
      ${this.row('Bytes', fmtBytes(a.bytes))}
      ${this.row('Lane', esc(a.lane))}
      ${this.row('Window', `${esc(fmtTime(a.tsFirst))} → ${esc(fmtTime(a.tsLast))}`)}
      ${this.row('Span', `${((a.tsLast - a.tsFirst) * 1000).toFixed(0)} ms`)}
      ${anomalies ? `<div class="mt-2 mb-1">${anomalies}</div>` : ''}
      <div class="mt-1.5 mb-1">${protoRows}</div>
      <div class="text-slate-500 mt-2 mb-1">First ${a.samples.length} packets:</div>
      ${samples}
      <div class="detail-actions">
        <button type="button" data-action="chase">Chase convoy (4)</button>
      </div>
    `;
  }

  flowDetail(m) {
    if (m.dns) return this.dnsDetail(m);
    const p = m.syn;
    const refused = m.flowEvent === 'refused';
    const title = refused
      ? '<span class="badge bg-red-500/20 text-red-300">⛔ CONNECTION REFUSED</span>'
      : '<span class="badge bg-amber-500/20 text-amber-300">⚠ HALF-OPEN (no SYN-ACK)</span>';
    const hint = refused
      ? 'The target answered the SYN with RST: the port is closed or actively rejecting connections.'
      : 'The SYN was never answered. Typical causes: firewall drop (filtered port), dead host, asymmetric routing — or a scanner probing and not completing handshakes.';
    const wsFilter = wiresharkFilterFor(p);
    return `
      <div class="flex items-center gap-2 mb-2 flex-wrap">${title} ${this.dirBadge(p.dir)}</div>
      <p class="text-slate-400 mb-2">${hint}</p>
      ${m.attempts > 1 ? this.row('Failed attempts', esc(`×${m.attempts} against this target`)) : ''}
      ${this.row('Last SYN', esc(fmtTime(p.ts)))}
      ${this.row('Client', `${esc(p.src)}:${esc(p.sport)}`)}
      ${this.row('Target', `${esc(p.dst)}:${esc(p.dport)}`)}
      ${m.rst ? this.row('RST received', esc(fmtTime(m.rst.ts))) : ''}
      ${m.rst ? this.row('Refused after', esc(`${((m.rst.ts - p.ts) * 1000).toFixed(1)} ms`)) : ''}
      ${this.row('Source MAC', esc(p.smac))}
      ${this.row('TTL', esc(p.ttl ?? '—'))}
      <div class="detail-actions">
        <button type="button" data-action="focus-incident">Fly to incident</button>
        ${wsFilter ? `<button type="button" data-action="copy-filter" data-filter="${esc(wsFilter)}">Copy Wireshark</button>` : ''}
      </div>
    `;
  }

  dnsDetail(m) {
    const q = m.query, r = m.resp;
    const ref = q ?? r;
    const kinds = {
      nxdomain: ['<span class="badge bg-red-500/20 text-red-300">⛔ NXDOMAIN</span>',
        'The name does not exist. Typo, dead domain, or a broken search suffix appending garbage.'],
      servfail: ['<span class="badge bg-red-500/20 text-rose-300">⛔ SERVFAIL</span>',
        'The resolver could not answer — upstream unreachable, DNSSEC validation failure, or a lame delegation.'],
      dnstimeout: ['<span class="badge bg-amber-500/20 text-amber-300">⚠ DNS TIMEOUT</span>',
        'The resolver never answered. Resolver down, UDP/53 blocked, or severe packet loss.'],
    };
    const [title, hint] = kinds[m.flowEvent] ?? ['DNS event', ''];
    const qname = r?.dns_qname ?? q?.dns_qname;
    const wsFilter = wiresharkFilterFor(ref);
    return `
      <div class="flex items-center gap-2 mb-2 flex-wrap">${title} ${this.dirBadge(ref.dir)}</div>
      <p class="text-slate-400 mb-2">${hint}</p>
      ${m.attempts > 1 ? this.row('Occurrences', esc(`×${m.attempts}`)) : ''}
      ${qname ? this.row('Name', esc(qname)) : ''}
      ${q ? this.row('Query sent', esc(fmtTime(q.ts))) : ''}
      ${r ? this.row('Answered', esc(fmtTime(r.ts))) : ''}
      ${q && r ? this.row('Lookup time', esc(`${((r.ts - q.ts) * 1000).toFixed(1)} ms`)) : ''}
      ${this.row('Client', q ? `${esc(q.src)}:${esc(q.sport)}` : '—')}
      ${this.row('Resolver', esc(q ? q.dst : r?.src))}
      ${this.row('Txn id', esc(ref.dns_id ?? '—'))}
      <div class="detail-actions">
        <button type="button" data-action="focus-incident">Fly to incident</button>
        ${wsFilter ? `<button type="button" data-action="copy-filter" data-filter="${esc(wsFilter)}">Copy Wireshark</button>` : ''}
      </div>
    `;
  }

  toast(message, kind = 'info') {
    const colors = {
      info: 'border-cyan-500/60 text-cyan-200',
      error: 'border-red-500/60 text-red-200',
      success: 'border-emerald-500/60 text-emerald-200',
    };
    const host = this.el['toasts'];
    while (host.children.length >= 2) host.firstElementChild.remove();
    const div = document.createElement('div');
    div.className = `panel pointer-events-auto px-3.5 py-2 text-xs border-l-4 ${colors[kind]} shadow-xl flex items-start gap-2.5 max-w-md`;
    const span = document.createElement('span');
    span.className = 'leading-snug';
    span.textContent = message;
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'text-slate-400 hover:text-slate-100 leading-none text-sm shrink-0 cursor-pointer';
    close.setAttribute('aria-label', 'Dismiss notification');
    close.textContent = '×';
    const dismiss = () => {
      if (!div.isConnected) return;
      div.style.transition = 'opacity .3s';
      div.style.opacity = '0';
      setTimeout(() => div.remove(), 300);
    };
    close.onclick = dismiss;
    div.append(span, close);
    host.appendChild(div);
    setTimeout(dismiss, kind === 'error' ? 8500 : 4500);
  }
}
