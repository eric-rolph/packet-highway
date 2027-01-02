// Live radial Host Constellation Radar (top remote hosts / SNIs around LOCALHOST).
// Pure Canvas 2D — click any node to spotlight that host on the 3D highway.
import { FAIL_RED } from './config.js';

const toHex = (n) => '#' + n.toString(16).padStart(6, '0');

export class TopologyRadar {
  constructor(canvas, { onHostClick } = {}) {
    this.canvas = canvas;
    this.onHostClick = onHostClick;
    this.nodes = [];
    this.phase = 0;

    canvas.addEventListener('click', (e) => {
      if (!this.onHostClick || !this.nodes.length) return;
      const r = canvas.getBoundingClientRect();
      const x = e.clientX - r.left;
      const y = e.clientY - r.top;
      for (const n of this.nodes) {
        if (Math.hypot(x - n.x, y - n.y) <= n.r + 10) {
          this.onHostClick(n.ip);
          return;
        }
      }
    });
    canvas.addEventListener('pointermove', (e) => {
      const r = canvas.getBoundingClientRect();
      const x = e.clientX - r.left;
      const y = e.clientY - r.top;
      const hit = this.nodes.some((n) => Math.hypot(x - n.x, y - n.y) <= n.r + 10);
      canvas.style.cursor = hit ? 'pointer' : '';
    });
  }

  render(snap, { vantage = 'LOCALHOST', sniMap = null, badIps = new Set(), activeHost = null } = {}) {
    const canvas = this.canvas;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = canvas.clientWidth || 260;
    const h = canvas.clientHeight || 190;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const g = canvas.getContext('2d');
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, w, h);

    const cx = w / 2;
    const cy = h / 2 + 2;
    const rad = Math.min(w, h) * 0.28;
    this.phase = (this.phase + 0.08) % 1;

    // Subtle concentric radar rings
    g.strokeStyle = 'rgba(102, 229, 246, 0.14)';
    g.lineWidth = 1;
    for (const k of [0.5, 0.85, 1.18]) {
      g.beginPath();
      g.arc(cx, cy, rad * k, 0, Math.PI * 2);
      g.stroke();
    }

    // Build top remote hosts from full allTalkers list (skip local vantage IP)
    const sourceList = snap?.allTalkers ?? snap?.topTalkers ?? [];
    const talkers = sourceList.filter((t) => t.ip !== vantage && t.ip !== '192.168.1.42').slice(0, 10);
    const maxB = talkers[0]?.bytes || 1;
    this.nodes = [];

    talkers.forEach((tk, i) => {
      const ang = (i / Math.max(talkers.length, 1)) * Math.PI * 2 - Math.PI / 2;
      const dist = rad * (0.78 + (1 - tk.bytes / maxB) * 0.34);
      const x = cx + Math.cos(ang) * dist;
      const y = cy + Math.sin(ang) * dist;
      const r = 4.2 + (tk.bytes / maxB) * 5.2;
      const bad = badIps.has(tk.ip);
      const isInbound = (tk.bytesIn ?? 0) >= (tk.bytesOut ?? 0);
      // True road color semantics: Cyan = inbound dominant, Pink = outbound dominant, Red = alert
      const color = bad ? toHex(FAIL_RED) : isInbound ? '#66e5f6' : '#f0abfc';
      const label = sniMap?.get(tk.ip) || tk.ip;
      this.nodes.push({ ip: tk.ip, label, x, y, r, color, bad, isInbound });

      // Curved arc line to center
      const mx = (cx + x) * 0.5 + (y - cy) * 0.14;
      const my = (cy + y) * 0.5 - (x - cx) * 0.14;
      g.beginPath();
      g.moveTo(cx, cy);
      g.quadraticCurveTo(mx, my, x, y);
      g.strokeStyle = activeHost === tk.ip
        ? '#ffffff'
        : bad ? 'rgba(239,68,68,0.68)'
        : isInbound ? 'rgba(102,229,246,0.45)' : 'rgba(240,171,252,0.45)';
      g.lineWidth = activeHost === tk.ip ? 2 : 1.15;
      g.stroke();

      // Traveling pulse dot moves in TRUE dominant direction:
      // Inbound (remote -> YOU): u goes 1 -> 0; Outbound (YOU -> remote): u goes 0 -> 1
      const rawU = (this.phase + i * 0.23) % 1;
      const u = isInbound ? (1 - rawU) : rawU;
      const inv = 1 - u;
      const px = inv * inv * cx + 2 * inv * u * mx + u * u * x;
      const py = inv * inv * cy + 2 * inv * u * my + u * u * y;
      g.beginPath();
      g.arc(px, py, 2, 0, Math.PI * 2);
      g.fillStyle = color;
      g.fill();
    });

    // Center hub
    g.beginPath();
    g.arc(cx, cy, 9, 0, Math.PI * 2);
    g.fillStyle = '#0e283c';
    g.fill();
    g.strokeStyle = '#66e5f6';
    g.lineWidth = 2;
    g.stroke();
    g.fillStyle = '#ecf4ff';
    g.font = 'bold 8px ui-monospace, Consolas, monospace';
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    g.fillText('YOU', cx, cy);

    // Draw remote nodes & crisp truncated labels
    g.font = '9px ui-monospace, Consolas, monospace';
    for (const n of this.nodes) {
      g.beginPath();
      g.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      g.fillStyle = activeHost === n.ip ? '#ffffff' : n.color;
      g.globalAlpha = activeHost && activeHost !== n.ip ? 0.35 : 0.92;
      g.fill();
      g.globalAlpha = 1;
      if (n.bad || activeHost === n.ip) {
        g.strokeStyle = n.bad ? toHex(FAIL_RED) : '#66e5f6';
        g.lineWidth = 1.5;
        g.stroke();
      }
      const short = n.label.length > 15 ? n.label.slice(0, 14) + '…' : n.label;
      const tw = g.measureText(short).width;
      const onRight = n.x >= cx + 8;
      const onLeft = n.x <= cx - 8;
      let lx, ly;
      if (onRight && n.x + n.r + 5 + tw <= w - 6) {
        g.textAlign = 'left';
        lx = n.x + n.r + 5;
        ly = n.y;
      } else if (onLeft && n.x - n.r - 5 - tw >= 6) {
        g.textAlign = 'right';
        lx = n.x - n.r - 5;
        ly = n.y;
      } else {
        g.textAlign = 'center';
        lx = Math.max(tw / 2 + 6, Math.min(w - tw / 2 - 6, n.x));
        ly = n.y < cy ? Math.max(10, n.y - n.r - 7) : Math.min(h - 8, n.y + n.r + 10);
      }
      g.fillStyle = '#d8e6f6';
      g.fillText(short, lx, ly);
    }

    if (!this.nodes.length) {
      g.fillStyle = '#95aac4';
      g.font = '11px system-ui, sans-serif';
      g.textAlign = 'center';
      g.fillText('Waiting for remote hosts…', cx, cy + 32);
    }
  }
}
