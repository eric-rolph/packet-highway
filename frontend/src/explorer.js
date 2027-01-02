import { flowKeyOf, PROTO_CSS } from './config.js';
import { computeBuckets } from './histogram.js';
import { esc, fmtDur } from './ui.js';
import { fmtBytes } from './stats.js';

const PAGE = 40;
const byId = id => document.getElementById(id);
const isReset = p => p.flags?.includes('R');
const dnsError = p => p.dns_qr === 1 && (p.dns_rcode === 2 || p.dns_rcode === 3);

export function filterPackets(packets, { query = '', proto, dir, flow, kind }) {
  const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return packets.filter(p => {
    if ((proto && p.proto !== proto) || (dir && p.dir !== dir)) return false;
    if (flow && flowKeyOf(p) !== flow) return false;
    if (kind === 'rst' && !isReset(p)) return false;
    if (kind === 'dns' && !dnsError(p)) return false;
    if (!terms.length) return true;
    const values = [
      p.src, p.dst, p.smac, p.dmac, p.proto, p.transport,
      p.sni, p.dns_qname, p.dns_qtype,
      Array.isArray(p.dns_answers) ? p.dns_answers.join(' ') : '',
      p.http_info, p.quic, p.tls_ver, p.tls_alpn, p.l2,
    ].join(' ').toLowerCase();
    return terms.every(t => {
      if (t.startsWith('#')) return t === `#${p.id}`;
      if (/^\d+$/.test(t)) return Number(t) === p.sport || Number(t) === p.dport;
      return values.includes(t);
    });
  });
}

function endpoint(ip, port) {
  if (port == null) return ip;
  return `${ip?.includes(':') ? '[' + ip + ']' : ip}:${port}`;
}

export class Explorer {
  constructor(ui, jump, clearHighlight, { getLiveSnapshot } = {}) {
    this.ui = ui;
    this.jump = jump;
    this.clearHighlight = clearHighlight;
    this.getLiveSnapshot = getLiveSnapshot;
    this.liveMode = false;
    this.panel = byId('explorer');
    this.toggle = byId('inspect');
    this.liveToggle = byId('btn-live-inspect');
    this.refreshBtn = byId('x-refresh');
    this.titleEl = byId('x-title');
    this.results = byId('x-results');
    this.query = byId('x-query');
    this.proto = byId('x-proto');
    this.dir = byId('x-dir');
    this.kinds = [...byId('x-kinds').children];
    this.toggle.onclick = () => this.panel.hidden ? this.open() : this.close();
    if (this.liveToggle) {
      this.liveToggle.onclick = () => {
        if (!this.panel.hidden && this.liveMode) this.close();
        else this.openLive();
      };
    }
    if (this.refreshBtn) {
      this.refreshBtn.onclick = () => { if (this.liveMode) this.openLive(); };
    }
    byId('x-close').onclick = () => {
      const target = this.liveMode ? this.liveToggle : this.toggle;
      this.close();
      target?.focus();
    };
    byId('x-prev').onclick = () => this.render(this.page - 1);
    byId('x-next').onclick = () => this.render(this.page + 1);
    byId('x-flow').onclick = () => { this.flow = null; this.filter(); };
    byId('x-reset').onclick = () => { this.reset(); this.filter(); };
    byId('x-save').onclick = () => this.save();
    this.proto.onchange = this.dir.onchange = () => this.filter();
    this.query.oninput = () => this.filter();
    for (const btn of this.kinds) btn.onclick = () => { this.kind = btn.dataset.kind; this.filter(); };
    this.results.onclick = e => {
      const btn = e.target.closest('[data-row]');
      if (!btn) return;
      this.selected = this.matches[Number(btn.dataset.row)];
      this.jump(this.selected, this.liveMode);
      this.render(this.page, true);
    };
    ui.addConversation = p => {
      if (!flowKeyOf(p)) return;
      byId('detail-body').append(this.conversationButton(p));
    };
  }

  conversationButton(p) {
    const b = document.createElement('button');
    b.className = 'conversation tool';
    b.textContent = 'Follow conversation';
    b.onclick = () => {
      this.reset();
      this.flow = flowKeyOf(p);
      this.open();
      this.selected = p;
      this.jump(p, this.liveMode);
      this.render(Math.max(0, Math.floor(this.matches.indexOf(p) / PAGE)), true);
    };
    return b;
  }

  load(data) {
    this.close();
    this.liveMode = false;
    this.data = data;
    this.toggle.hidden = false;
    if (this.titleEl) this.titleEl.textContent = 'Capture packets';
    if (this.refreshBtn) this.refreshBtn.hidden = true;
    this.proto.replaceChildren(new Option('All protocols', ''));
    const protocols = new Set(data.packets.map(p => p.proto));
    for (const name of [...protocols].sort()) this.proto.add(new Option(name, name));
    this.reset();
  }

  openLive() {
    const snap = this.getLiveSnapshot?.();
    if (!snap || !snap.packets.length) {
      this.ui.toast('No live packets captured yet — wait a moment and retry.', 'info');
      return;
    }
    this.liveMode = true;
    this.data = snap;
    if (this.titleEl) this.titleEl.textContent = 'Live packets (buffer)';
    if (this.refreshBtn) this.refreshBtn.hidden = false;
    const prevProto = this.proto.value;
    this.proto.replaceChildren(new Option('All protocols', ''));
    const protocols = new Set(snap.packets.map(p => p.proto));
    for (const name of [...protocols].sort()) this.proto.add(new Option(name, name));
    if ([...protocols].includes(prevProto)) this.proto.value = prevProto;
    this.ui.showDetail(null);
    if (this.ui.compact.matches) this.ui.toggleSidebar(false);
    this.panel.hidden = false;
    this.liveToggle?.setAttribute('aria-expanded', 'true');
    this.filter();
    if (!this.ui.compact.matches) this.query.focus();
  }

  clearSelection() {
    if (!this.selected) return;
    this.selected = null;
    this.render(this.page);
  }

  reset() {
    this.query.value = this.dir.value = this.proto.value = this.kind = '';
    this.flow = null;
  }

  open() {
    this.liveMode = false;
    if (this.titleEl) this.titleEl.textContent = 'Capture packets';
    if (this.refreshBtn) this.refreshBtn.hidden = true;
    this.ui.showDetail(null);
    if (this.ui.compact.matches) this.ui.toggleSidebar(false);
    this.panel.hidden = false;
    this.toggle.setAttribute('aria-expanded', 'true');
    this.filter();
    if (!this.ui.compact.matches) this.query.focus();
  }

  close() {
    if (this.panel.hidden) return;
    this.panel.hidden = true;
    this.toggle.setAttribute('aria-expanded', 'false');
    this.liveToggle?.setAttribute('aria-expanded', 'false');
    this.clearHighlight();
    if (!this.liveMode && this.data) {
      this.ui.setHistogram(computeBuckets(this.data.packets, this.data.meta));
    }
    this.results.replaceChildren();
    this.matches = [];
    this.selected = null;
  }

  filter() {
    if (!this.data) return;
    const filter = { proto: this.proto.value, dir: this.dir.value, query: this.query.value, flow: this.flow };
    const base = filterPackets(this.data.packets, filter);
    this.matches = this.kind ? filterPackets(base, { kind: this.kind }) : base;
    const counts = [base.length, base.filter(isReset).length, base.filter(dnsError).length];
    this.kinds.forEach((btn, i) => {
      btn.setAttribute('aria-pressed', String(btn.dataset.kind === this.kind));
      btn.textContent = `${['All', 'Resets', 'DNS errors'][i]} ${counts[i].toLocaleString()}`;
    });
    byId('x-flow').hidden = !this.flow;
    byId('x-count').textContent = `${this.matches.length.toLocaleString()} pkts · ${fmtBytes(this.matches.reduce((n, p) => n + p.size, 0))}`;
    byId('x-save').disabled = !this.matches.length;
    if (!this.liveMode) {
      this.ui.setHistogram(computeBuckets(this.matches, this.data.meta));
    }
    this.selected = null;
    this.clearHighlight();
    this.render(0);
  }

  render(page, focus = false) {
    this.page = page;
    const start = page * PAGE;
    const end = Math.min(start + PAGE, this.matches.length);
    byId('x-page').textContent = end ? `${start + 1}–${end} of ${this.matches.length.toLocaleString()}` : 'No results';
    byId('x-prev').disabled = page === 0;
    byId('x-next').disabled = end === this.matches.length;
    this.results.innerHTML = this.matches.slice(start, end).map((p, i) => {
      const label = isReset(p) ? 'RST' : dnsError(p) ? (p.dns_rcode === 2 ? 'SERVFAIL' : 'NXDOMAIN') : (p.quic || p.flags);
      const route = `${endpoint(p.src, p.sport)} → ${endpoint(p.dst, p.dport)}`;
      const name = p.dns_qname || p.sni || p.http_info;
      return `<button class="packet" data-row="${start + i}" aria-expanded="${p === this.selected}">
        <span class="packet-line"><time>${fmtDur(p.ts - this.data.meta.start)}</time>
        <b style="color:${PROTO_CSS[p.proto] ?? '#fff'}">${p.dir === 'in' ? '↓' : '↑'} ${esc(p.proto)}</b>
        <span>${esc(label || '')}</span><small>${fmtBytes(p.size)}</small></span>
        <span class="route" title="${esc(route)}">${esc(route)}</span>
        ${name ? `<span class="route">${esc(name)}</span>` : ''}
      </button>`;
    }).join('') || '<p>No matching packets. Clear a filter to see more traffic.</p>';
    const active = this.results.querySelector('[aria-expanded="true"]');
    if (active) {
      const detail = document.createElement('div');
      detail.className = 'inspection';
      detail.innerHTML = this.ui.packetDetail(this.selected);
      if (!this.flow && flowKeyOf(this.selected)) detail.prepend(this.conversationButton(this.selected));
      active.after(detail);
    }
    if (focus && active) active.focus({ preventScroll: true });
    this.results.scrollTop = active ? active.offsetTop : 0;
  }

  save() {
    const packets = this.matches.map(({ _sni, retrans, raw_hex, layer_offs, ...summary }) => summary);
    const blob = new Blob([JSON.stringify({ start: this.data.meta.start, packets })], { type: 'application/json' });
    const link = document.createElement('a');
    link.download = 'packet-highway-selection.json';
    link.href = URL.createObjectURL(blob);
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  }
}
