// Browser Standalone Engine for Packet Highway (GitHub Pages / zero-backend mode).
// Provides:
//   1. Live synthetic highway traffic stream matching backend/packets.py schema
//   2. 60-second multi-incident sample capture for PCAP scrubber demo
//   3. Pure-JS binary .pcap / .pcapng parser (Ethernet, Linux SLL, Raw IP, IPv4/IPv6,
//      TCP flags/seq/TLS SNI, UDP, ICMP, ARP, DNS qname/rcode) running 100% locally.

const LOCAL_IP = '192.168.1.42';
const LOCAL_MAC = 'aa:bb:cc:11:22:42';
const GW_MAC = 'aa:bb:cc:00:00:01';

const PORT_CLASSES = [
  ['DNS', new Set([53, 5353, 5355])],
  ['HTTPS', new Set([443, 8443])],
  ['HTTP', new Set([80, 8080, 8000, 8008])],
  ['SSH', new Set([22])],
  ['RDP', new Set([3389])],
  ['SMB', new Set([445, 139, 137, 138])],
  ['FTP', new Set([20, 21])],
  ['SNMP', new Set([161, 162])],
  ['DHCP', new Set([67, 68, 546, 547])],
  ['NTP', new Set([123])],
  ['SYSLOG', new Set([514, 6514])],
  ['VPN', new Set([1194, 51820, 500, 4500])],
  ['MAIL', new Set([25, 110, 143, 465, 587, 993, 995])],
];

const DEMO_HOSTS = [
  { ip: '140.82.114.4', sni: 'api.github.com', port: 443, proto: 'HTTPS' },
  { ip: '104.18.32.7', sni: 'cdn.cloudflare.com', port: 443, proto: 'HTTPS' },
  { ip: '172.64.155.209', sni: 'api.openai.com', port: 443, proto: 'HTTPS' },
  { ip: '151.101.1.69', sni: 'pypi.org', port: 443, proto: 'HTTPS' },
  { ip: '142.250.190.78', sni: 'youtube.com', port: 443, proto: 'HTTPS' },
  { ip: '198.51.100.22', sni: null, port: 22, proto: 'SSH' },
  { ip: '192.168.1.10', sni: null, port: 445, proto: 'SMB' },
  { ip: '203.0.113.55', sni: null, port: 51820, proto: 'VPN' },
  { ip: '1.1.1.1', sni: null, port: 53, proto: 'DNS' },
  { ip: '162.159.200.1', sni: null, port: 123, proto: 'NTP' },
];

const DEMO_DOMAINS = [
  'api.github.com', 'cdn.cloudflare.com', 'pypi.org', 'api.openai.com',
  'registry.npmjs.org', 'fonts.gstatic.com', 'telemetry.internal.local',
];

function classify(transport, sport, dport) {
  if (transport === 'ICMP') return 'ICMP';
  for (const [name, ports] of PORT_CLASSES) {
    if ((sport && ports.has(sport)) || (dport && ports.has(dport))) return name;
  }
  if (transport === 'TCP' || transport === 'UDP' || transport === 'ARP') return transport;
  return 'OTHER';
}

export function isPrivateIp(ip) {
  if (!ip) return false;
  const lower = ip.toLowerCase();
  return (
    lower.startsWith('10.') ||
    lower.startsWith('192.168.') ||
    lower.startsWith('127.') ||
    lower === '::1' ||
    lower === '0:0:0:0:0:0:0:1' ||
    lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(lower)
  );
}

function inferDir(src, dst, refSet) {
  if (src && refSet.has(src)) return 'out';
  if (dst && refSet.has(dst)) return 'in';
  const sp = isPrivateIp(src);
  const dp = isPrivateIp(dst);
  if (sp && !dp) return 'out';
  if (dp && !sp) return 'in';
  return 'out';
}

function makePkt(overrides) {
  return {
    id: 0,
    ts: Date.now() / 1000,
    src: LOCAL_IP,
    dst: '140.82.114.4',
    smac: LOCAL_MAC,
    dmac: GW_MAC,
    sport: 52000,
    dport: 443,
    transport: 'TCP',
    proto: 'HTTPS',
    size: 512,
    flags: 'PA',
    ttl: 64,
    l2: 'ETH',
    vlan: null,
    icmp_type: null,
    icmp_code: null,
    icmp_id: null,
    icmp_seq: null,
    arp_op: null,
    dns_id: null,
    dns_qr: null,
    dns_rcode: null,
    dns_qname: null,
    dns_qtype: null,
    dns_answers: null,
    dns_ttl: null,
    seq: null,
    ack: null,
    win: null,
    mss: null,
    plen: null,
    sni: null,
    tls_ver: null,
    tls_alpn: null,
    quic: null,
    http_info: null,
    raw_hex: null,
    layer_offs: null,
    dir: 'out',
    ...overrides,
  };
}

const DOMAIN_TO_IP = Object.fromEntries(DEMO_HOSTS.filter((h) => h.sni).map((h) => [h.sni, h.ip]));

function hexBytes(u8, off, len) {
  let s = '';
  const n = Math.min(len, u8.length - off);
  for (let i = 0; i < n; i++) s += u8[off + i].toString(16).padStart(2, '0');
  return s;
}

function ipToBytes(ip) {
  const m = ip?.split('.');
  if (!m || m.length !== 4) return [192, 168, 1, 42];
  return m.map((x) => parseInt(x, 10) & 255);
}

/** Generate a realistic minimal synthetic frame header preview for Demo mode Hex/ASCII view. */
function synthFramePreview(p) {
  if (!p.src || p.src.includes(':')) return { raw_hex: null, layer_offs: null };
  const isTcp = p.transport === 'TCP';
  const isUdp = p.transport === 'UDP';
  const l4Len = isTcp ? 20 : isUdp ? 8 : p.transport === 'ICMP' ? 8 : 0;
  const total = 14 + 20 + l4Len + 16;
  const buf = new Uint8Array(total);
  const dv = new DataView(buf.buffer);
  const dmac = (p.dmac || GW_MAC).split(':').map((x) => parseInt(x, 16) || 0);
  const smac = (p.smac || LOCAL_MAC).split(':').map((x) => parseInt(x, 16) || 0);
  buf.set(dmac.slice(0, 6), 0);
  buf.set(smac.slice(0, 6), 6);
  dv.setUint16(12, p.transport === 'ARP' ? 0x0806 : 0x0800, false);
  // IPv4 header
  buf[14] = 0x45;
  dv.setUint16(16, Math.min(p.size || 60, 65535), false);
  buf[22] = p.ttl ?? 64;
  buf[23] = isTcp ? 6 : isUdp ? 17 : p.transport === 'ICMP' ? 1 : 0;
  buf.set(ipToBytes(p.src), 26);
  buf.set(ipToBytes(p.dst), 30);
  if (isTcp) {
    dv.setUint16(34, p.sport ?? 0, false);
    dv.setUint16(36, p.dport ?? 0, false);
    dv.setUint32(38, p.seq ?? 0, false);
    dv.setUint32(42, p.ack ?? 0, false);
    buf[46] = 0x50;
    const f = p.flags || '';
    buf[47] = (f.includes('F') ? 1 : 0) | (f.includes('S') ? 2 : 0) | (f.includes('R') ? 4 : 0) |
              (f.includes('P') ? 8 : 0) | (f.includes('A') ? 16 : 0) | (f.includes('U') ? 32 : 0) |
              (f.includes('E') ? 64 : 0) | (f.includes('C') ? 128 : 0);
    dv.setUint16(48, p.win ?? 65535, false);
  } else if (isUdp) {
    dv.setUint16(34, p.sport ?? 0, false);
    dv.setUint16(36, p.dport ?? 0, false);
    dv.setUint16(38, Math.max(8, (p.size || 42) - 34), false);
  } else if (p.transport === 'ICMP') {
    buf[34] = p.icmp_type ?? 8;
    buf[35] = p.icmp_code ?? 0;
    dv.setUint16(38, p.icmp_id ?? 1, false);
    dv.setUint16(40, p.icmp_seq ?? 1, false);
  }
  const tag = (p.sni || p.dns_qname || p.http_info || p.quic || p.proto || '').slice(0, 16);
  const l4PayloadOff = 14 + 20 + l4Len;
  for (let i = 0; i < tag.length && l4PayloadOff + i < total; i++) {
    buf[l4PayloadOff + i] = tag.charCodeAt(i) & 0x7f;
  }
  return { raw_hex: hexBytes(buf, 0, Math.min(total, l4PayloadOff + Math.max(tag.length, 4))), layer_offs: [14, l4Len ? 34 : -1, l4Len ? l4PayloadOff : -1] };
}

const SCAN_PORTS = [21, 22, 23, 25, 80, 110, 139, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017];
const ATTACKER_IPS = ['203.0.113.42', '198.51.100.77', '45.33.32.156', '91.198.174.192', '185.220.101.8'];
const BAD_DOMAINS = [
  'broken-cdn.invalid.example', 'old-auth.corp.local', 'db-replica-09.dead.example',
  'api-v1.deprecated.example', 'dnssec-fail.broken.test', 'typo-githb.example',
];

export class SynthEmitter {
  constructor() {
    this.pid = 1;
    this.dnsId = 0x1000;
    this.sport = 49152;
    this.seq = 10000;
    this.pending = [];
    this.scenario = 'normal';
    this.intensity = 1;
    this.scanIdx = 0;
  }

  setScenario(id) {
    this.scenario = id || 'normal';
  }

  setIntensity(mult) {
    const n = Number(mult);
    this.intensity = Number.isFinite(n) ? Math.min(Math.max(n, 0.5), 3) : 1;
  }

  nextPort() {
    this.sport = 49152 + ((this.sport - 49151) % 15000);
    return this.sport;
  }

  injectBurst(scenarioId, now) {
    const prev = this.scenario;
    this.scenario = scenarioId || prev;
    const out = [];
    const count = scenarioId === 'stream4k' ? 6 : 8;
    for (let i = 0; i < count; i++) out.push(...this.emitScenarioPacket(now, this.scenario));
    this.scenario = prev;
    return out;
  }

  emitScenarioPacket(now, scenario) {
    const out = [];
    if (scenario === 'synflood') {
      const attacker = ATTACKER_IPS[Math.floor(Math.random() * ATTACKER_IPS.length)];
      const targetPort = Math.random() < 0.7 ? 443 : 8443;
      let firstSp = 0;
      for (let k = 0; k < 4; k++) {
        // Distinct ephemeral port per spoofed SYN — prevents bogus SYN-retry counts
        const sp = this.nextPort();
        if (k === 0) firstSp = sp;
        const p = makePkt({
          id: this.pid++, ts: now, src: attacker, dst: LOCAL_IP,
          smac: GW_MAC, dmac: LOCAL_MAC, sport: sp, dport: targetPort,
          proto: 'HTTPS', transport: 'TCP', size: 66, flags: 'S',
          seq: (this.seq += 100), ack: 0, win: 64240, mss: 1460, plen: 0, dir: 'in',
        });
        Object.assign(p, synthFramePreview(p));
        out.push(p);
      }
      if (Math.random() < 0.35) {
        const rst = makePkt({
          src: LOCAL_IP, dst: attacker, sport: targetPort, dport: firstSp,
          proto: 'HTTPS', transport: 'TCP', size: 60, flags: 'RA', seq: 0, ack: 1, win: 0, plen: 0, dir: 'out',
        });
        Object.assign(rst, synthFramePreview(rst));
        this.pending.push({ at: now + 0.02, pkt: rst });
      }
      return out;
    }

    if (scenario === 'dnsoutage') {
      const resolver = Math.random() < 0.65 ? '1.1.1.1' : '8.8.8.8';
      const qid = (this.dnsId = (this.dnsId + 1) & 0xffff);
      const sp = this.nextPort();
      const roll = Math.random();
      const qname = BAD_DOMAINS[Math.floor(Math.random() * BAD_DOMAINS.length)];
      const q = makePkt({
        id: this.pid++, ts: now, src: LOCAL_IP, dst: resolver, sport: sp, dport: 53,
        proto: 'DNS', transport: 'UDP', size: 86, flags: '',
        dns_id: qid, dns_qr: 0, dns_rcode: 0, dns_qname: qname, dns_qtype: 'A', dir: 'out',
      });
      Object.assign(q, synthFramePreview(q));
      out.push(q);
      if (roll < 0.45) {
        const r = makePkt({
          src: resolver, dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 53, dport: sp,
          proto: 'DNS', transport: 'UDP', size: 124, flags: '',
          dns_id: qid, dns_qr: 1, dns_rcode: 3, dns_qname: qname, dns_qtype: 'A', dir: 'in',
        });
        Object.assign(r, synthFramePreview(r));
        this.pending.push({ at: now + 0.03, pkt: r });
      } else if (roll < 0.78) {
        const r = makePkt({
          src: resolver, dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 53, dport: sp,
          proto: 'DNS', transport: 'UDP', size: 112, flags: '',
          dns_id: qid, dns_qr: 1, dns_rcode: 2, dns_qname: qname, dns_qtype: 'A', dir: 'in',
        });
        Object.assign(r, synthFramePreview(r));
        this.pending.push({ at: now + 0.05, pkt: r });
      }
      // else: silent timeout!
      return out;
    }

    if (scenario === 'portscan') {
      const scanner = '198.51.100.99';
      const sp = this.nextPort();
      const port = SCAN_PORTS[this.scanIdx++ % SCAN_PORTS.length];
      const s = makePkt({
        id: this.pid++, ts: now, src: scanner, dst: LOCAL_IP,
        smac: GW_MAC, dmac: LOCAL_MAC, sport: sp, dport: port,
        proto: classify('TCP', sp, port), transport: 'TCP',
        size: 66, flags: 'S', seq: (this.seq += 64), ack: 0, win: 1024, mss: 1460, plen: 0, dir: 'in',
      });
      Object.assign(s, synthFramePreview(s));
      out.push(s);
      const r = makePkt({
        src: LOCAL_IP, dst: scanner, sport: port, dport: sp,
        proto: classify('TCP', port, sp), transport: 'TCP',
        size: 60, flags: 'RA', seq: 0, ack: s.seq + 1, win: 0, plen: 0, dir: 'out',
      });
      Object.assign(r, synthFramePreview(r));
      this.pending.push({ at: now + 0.02, pkt: r });
      return out;
    }

    if (scenario === 'stream4k') {
      const h = DEMO_HOSTS[Math.random() < 0.65 ? 4 : 1]; // youtube.com or cloudflare
      const sp = this.nextPort();
      const isQuic = Math.random() < 0.45;
      for (let k = 0; k < 10; k++) {
        const p = makePkt({
          id: this.pid++, ts: now, src: h.ip, dst: LOCAL_IP,
          smac: GW_MAC, dmac: LOCAL_MAC, sport: 443, dport: sp,
          proto: 'HTTPS', transport: isQuic ? 'UDP' : 'TCP',
          size: 1320 + Math.floor(Math.random() * 140),
          flags: isQuic ? '' : 'PA', seq: isQuic ? null : (this.seq += 1380),
          ack: isQuic ? null : 1001, win: isQuic ? null : 65535, plen: isQuic ? null : 1380,
          sni: h.sni, quic: isQuic ? 'QUIC v1' : null, dir: 'in',
        });
        Object.assign(p, synthFramePreview(p));
        out.push(p);
      }
      return out;
    }

    if (scenario === 'packetloss') {
      const h = DEMO_HOSTS[0];
      const sp = this.nextPort();
      const baseSeq = (this.seq += 5000);
      const p1 = makePkt({
        id: this.pid++, ts: now, src: h.ip, dst: LOCAL_IP,
        smac: GW_MAC, dmac: LOCAL_MAC, sport: 443, dport: sp,
        proto: 'HTTPS', transport: 'TCP', size: 1454, flags: 'PA',
        seq: baseSeq, ack: 4001, win: 64240, plen: 1400, sni: h.sni, dir: 'in',
      });
      Object.assign(p1, synthFramePreview(p1));
      out.push(p1);
      const p2 = makePkt({
        src: h.ip, dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 443, dport: sp,
        proto: 'HTTPS', transport: 'TCP', size: 1454, flags: 'PA',
        seq: baseSeq, ack: 4001, win: 64240, plen: 1400, sni: h.sni, dir: 'in',
      });
      Object.assign(p2, synthFramePreview(p2));
      this.pending.push({ at: now + 0.08, pkt: p2 });
      for (let k = 0; k < 6; k++) {
        const b = makePkt({
          id: this.pid++, ts: now, src: LOCAL_IP, dst: '255.255.255.255',
          smac: LOCAL_MAC, dmac: 'ff:ff:ff:ff:ff:ff', sport: 68, dport: 67,
          proto: 'DHCP', transport: 'UDP', size: 342, flags: '', dir: 'out',
        });
        Object.assign(b, synthFramePreview(b));
        out.push(b);
      }
      return out;
    }

    return out;
  }

  emitBurst(now) {
    const out = [];
    // Flush scheduled follow-ups (SYN-ACK, ACK, DNS replies, payload bursts)
    const due = [];
    const keep = [];
    for (const item of this.pending) {
      if (item.at <= now) due.push(item);
      else keep.push(item);
    }
    this.pending = keep;
    due.sort((a, b) => a.at - b.at);
    for (const item of due) {
      out.push({ ...item.pkt, id: this.pid++, ts: item.at });
    }

    // Inject active incident scenario packets ahead of background traffic
    if (this.scenario && this.scenario !== 'normal') {
      const rounds = Math.max(1, Math.round(this.intensity));
      for (let i = 0; i < rounds; i++) out.push(...this.emitScenarioPacket(now, this.scenario));
      if (Math.random() > 0.35) return out;
    }

    const r = Math.random();
    const emit = (overrides) => {
      const p = makePkt(overrides);
      Object.assign(p, synthFramePreview(p));
      return p;
    };
    if (r < 0.39) {
      // HTTPS / TLS 1.3 flow (ClientHello + inbound response stream)
      const h = DEMO_HOSTS[Math.floor(Math.random() * 5)];
      const sp = this.nextPort();
      const s0 = (this.seq += 4000);
      out.push(emit({
        id: this.pid++, ts: now, src: LOCAL_IP, dst: h.ip, sport: sp, dport: 443,
        proto: 'HTTPS', transport: 'TCP', size: 74, flags: 'S', seq: s0, ack: 0, win: 64240, mss: 1460, plen: 0, dir: 'out',
      }));
      this.pending.push({
        at: now + 0.03 + Math.random() * 0.04,
        pkt: emit({
          src: h.ip, dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 443, dport: sp,
          proto: 'HTTPS', transport: 'TCP', size: 74, flags: 'SA', seq: 80000, ack: s0 + 1, win: 65535, mss: 1460, plen: 0, dir: 'in',
        }),
      });
      this.pending.push({
        at: now + 0.08,
        pkt: emit({
          src: LOCAL_IP, dst: h.ip, sport: sp, dport: 443, proto: 'HTTPS', transport: 'TCP',
          size: 312, flags: 'PA', seq: s0 + 1, ack: 80001, win: 64240, plen: 258,
          sni: h.sni, tls_ver: 'TLS 1.3', tls_alpn: 'h2', dir: 'out',
        }),
      });
      const chunks = 2 + Math.floor(Math.random() * 5);
      for (let k = 0; k < chunks; k++) {
        this.pending.push({
          at: now + 0.14 + k * 0.05,
          pkt: emit({
            src: h.ip, dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 443, dport: sp,
            proto: 'HTTPS', transport: 'TCP', size: 900 + Math.floor(Math.random() * 560),
            flags: 'PA', seq: 80001 + k * 1400, ack: s0 + 259, win: 65535, plen: 1400, sni: h.sni, dir: 'in',
          }),
        });
      }
      if (Math.random() < 0.04) {
        this.pending.push({
          at: now + 0.35,
          pkt: emit({
            src: h.ip, dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 443, dport: sp,
            proto: 'HTTPS', transport: 'TCP', size: 1454, flags: 'PA', seq: 80001, ack: s0 + 259, win: 65535, plen: 1400, dir: 'in',
          }),
        });
      }
    } else if (r < 0.44) {
      // Cleartext HTTP request/response (orange vans — highlights unencrypted traffic!)
      const sp = this.nextPort();
      const s0 = (this.seq += 1200);
      out.push(emit({
        id: this.pid++, ts: now, src: LOCAL_IP, dst: '93.184.216.34', sport: sp, dport: 80,
        proto: 'HTTP', transport: 'TCP', size: 164, flags: 'PA', seq: s0, ack: 4401, win: 64240, plen: 110,
        http_info: 'GET /health HTTP/1.1 · example.com', dir: 'out',
      }));
      this.pending.push({
        at: now + 0.04,
        pkt: emit({
          src: '93.184.216.34', dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 80, dport: sp,
          proto: 'HTTP', transport: 'TCP', size: 680, flags: 'PA', seq: 4401, ack: s0 + 110, win: 65535, plen: 626,
          http_info: 'HTTP/1.1 200 OK', dir: 'in',
        }),
      });
    } else if (r < 0.62) {
      // DNS lookup + reply (with QTYPE + resolved A answers!)
      const qid = (this.dnsId = (this.dnsId + 1) & 0xffff);
      const sp = this.nextPort();
      const bad = Math.random() < 0.08;
      const qname = bad ? 'stale-node.internal.example' : DEMO_DOMAINS[Math.floor(Math.random() * DEMO_DOMAINS.length)];
      const ans = !bad && DOMAIN_TO_IP[qname] ? [DOMAIN_TO_IP[qname]] : (!bad ? ['93.184.216.34'] : null);
      out.push(emit({
        id: this.pid++, ts: now, src: LOCAL_IP, dst: '1.1.1.1', sport: sp, dport: 53,
        proto: 'DNS', transport: 'UDP', size: 84, flags: '', dns_id: qid, dns_qr: 0,
        dns_rcode: 0, dns_qname: qname, dns_qtype: 'A', dir: 'out',
      }));
      this.pending.push({
        at: now + 0.02 + Math.random() * 0.05,
        pkt: emit({
          src: '1.1.1.1', dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 53, dport: sp,
          proto: 'DNS', transport: 'UDP', size: 132, flags: '', dns_id: qid, dns_qr: 1,
          dns_rcode: bad ? 3 : 0, dns_qname: qname, dns_qtype: 'A',
          dns_answers: ans, dns_ttl: ans ? 300 : null, dir: 'in',
        }),
      });
    } else if (r < 0.76) {
      // QUIC UDP/443 drones
      const h = DEMO_HOSTS[Math.floor(Math.random() * 5)];
      const sp = this.nextPort();
      const inbound = Math.random() < 0.65;
      out.push(emit({
        id: this.pid++, ts: now,
        src: inbound ? h.ip : LOCAL_IP, dst: inbound ? LOCAL_IP : h.ip,
        sport: inbound ? 443 : sp, dport: inbound ? sp : 443,
        proto: 'HTTPS', transport: 'UDP', size: inbound ? 1280 : 420, flags: '',
        sni: h.sni, quic: Math.random() < 0.3 ? 'QUIC v1' : 'QUIC 1-RTT', dir: inbound ? 'in' : 'out',
      }));
    } else if (r < 0.85) {
      // SSH / SMB / VPN freight
      const h = DEMO_HOSTS[5 + Math.floor(Math.random() * 3)];
      const inbound = Math.random() < 0.5;
      const tr = h.proto === 'VPN' ? 'UDP' : 'TCP';
      out.push(emit({
        id: this.pid++, ts: now,
        src: inbound ? h.ip : LOCAL_IP, dst: inbound ? LOCAL_IP : h.ip,
        sport: inbound ? h.port : 53110, dport: inbound ? 53110 : h.port,
        proto: h.proto, transport: tr, size: 180 + Math.floor(Math.random() * 1100),
        flags: tr === 'TCP' ? 'PA' : '', win: tr === 'TCP' ? 64240 : null, dir: inbound ? 'in' : 'out',
      }));
    } else if (r < 0.92) {
      // ICMP patrol police car
      const icmpSeq = (this.pid & 0xff) + 1;
      out.push(emit({
        id: this.pid++, ts: now, src: LOCAL_IP, dst: '8.8.8.8', sport: null, dport: null,
        proto: 'ICMP', transport: 'ICMP', size: 98, flags: '', icmp_type: 8, icmp_code: 0,
        icmp_id: 0x1a2b, icmp_seq: icmpSeq, dir: 'out',
      }));
      this.pending.push({
        at: now + 0.04,
        pkt: emit({
          src: '8.8.8.8', dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: null, dport: null,
          proto: 'ICMP', transport: 'ICMP', size: 98, flags: '', icmp_type: 0, icmp_code: 0,
          icmp_id: 0x1a2b, icmp_seq: icmpSeq, dir: 'in',
        }),
      });
    } else if (r < 0.96) {
      // NTP drone or ARP cart
      if (Math.random() < 0.5) {
        out.push(emit({
          id: this.pid++, ts: now, src: LOCAL_IP, dst: '162.159.200.1', sport: 123, dport: 123,
          proto: 'NTP', transport: 'UDP', size: 90, flags: '', dir: 'out',
        }));
      } else {
        out.push(emit({
          id: this.pid++, ts: now, src: LOCAL_IP, dst: '192.168.1.1', sport: null, dport: null,
          proto: 'ARP', transport: 'ARP', size: 60, flags: '', arp_op: 'who-has', dir: 'out',
        }));
      }
    } else {
      // Refused TCP port probe (SYN -> RST) so breakdown shoulder feature shines
      const sp = this.nextPort();
      out.push(emit({
        id: this.pid++, ts: now, src: LOCAL_IP, dst: '198.51.100.99', sport: sp, dport: 8443,
        proto: 'HTTPS', transport: 'TCP', size: 66, flags: 'S', seq: (this.seq += 100), ack: 0, win: 64240, mss: 1460, plen: 0, dir: 'out',
      }));
      this.pending.push({
        at: now + 0.03,
        pkt: emit({
          src: '198.51.100.99', dst: LOCAL_IP, smac: GW_MAC, dmac: LOCAL_MAC, sport: 8443, dport: sp,
          proto: 'HTTPS', transport: 'TCP', size: 60, flags: 'RA', seq: 0, ack: 1, win: 0, plen: 0, dir: 'in',
        }),
      });
    }
    return out;
  }
}

export class BrowserDemoStream {
  constructor(handlers) {
    this.h = handlers;
    this.timer = null;
    this.emitter = new SynthEmitter();
  }

  start() {
    if (this.timer) return;
    this.h.onHello?.({ type: 'hello', mode: 'demo', browserOnly: true });
    // Populate the road immediately with a short synthetic history.
    if (this.h.onHistory) {
      const now = Date.now() / 1000;
      const packets = [];
      for (let i = 150; i >= 0; i--) packets.push(...this.emitter.emitBurst(now - i * 0.095));
      this.h.onHistory(packets, now);
    }
    this.timer = setInterval(() => {
      const now = Date.now() / 1000;
      const items = this.emitter.emitBurst(now);
      if (this.emitter.scenario === 'normal' && this.emitter.intensity > 1) {
        const extra = Math.floor(this.emitter.intensity) - 1;
        for (let k = 0; k < extra; k++) items.push(...this.emitter.emitBurst(now));
      }
      if (items.length) this.h.onPackets?.(items, 0);
    }, 95);
  }

  setScenario(id) {
    this.emitter.setScenario(id);
    if (this.running && id && id !== 'normal') {
      const volley = this.emitter.injectBurst(id, Date.now() / 1000);
      if (volley.length) this.h.onPackets?.(volley, 0);
    }
  }

  setIntensity(mult) {
    this.emitter.setIntensity(mult);
  }

  injectIncident(id) {
    const volley = this.emitter.injectBurst(id ?? this.emitter.scenario, Date.now() / 1000);
    if (volley.length) this.h.onPackets?.(volley, 0);
  }

  stop() {
    if (!this.timer) return;
    clearInterval(this.timer);
    this.timer = null;
    this.h.onClose?.();
  }

  get running() {
    return this.timer !== null;
  }
}

export function generateSampleTimeline() {
  const emitter = new SynthEmitter();
  const t0 = Math.floor(Date.now() / 1000) - 60;
  const packets = [];
  for (let i = 0; i < 420; i++) {
    const t = t0 + (i / 420) * 60.0;
    const batch = emitter.emitBurst(t);
    for (const p of batch) packets.push(p);
  }
  packets.sort((a, b) => a.ts - b.ts);
  const start = packets[0].ts;
  const end = packets[packets.length - 1].ts;
  return {
    meta: {
      filename: 'browser-sample-traffic.pcap',
      count: packets.length,
      truncated: false,
      limit: 50000,
      start,
      end,
      duration: Math.max(end - start, 0.001),
      vantage: LOCAL_IP,
    },
    packets,
  };
}

// ------------------------------------------------------------------ Binary PCAP / PCAPNG parser

function formatMac(u8, off) {
  let s = '';
  for (let i = 0; i < 6; i++) {
    if (i) s += ':';
    s += u8[off + i].toString(16).padStart(2, '0');
  }
  return s;
}

function formatIPv4(u8, off) {
  return `${u8[off]}.${u8[off + 1]}.${u8[off + 2]}.${u8[off + 3]}`;
}

export function formatIPv6(dv, off) {
  const parts = [];
  for (let i = 0; i < 8; i++) parts.push(dv.getUint16(off + i * 2, false).toString(16));
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (parts[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return parts.join(':');
  const left = parts.slice(0, bestStart).join(':');
  const right = parts.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

const DNS_QTYPES = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX',
  16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY',
};

const TEXT_DEC = new TextDecoder('utf-8', { fatal: false });

/** RFC 1035 DNS name reader with 0xc0 compression pointer support + loop guard. */
function readDnsName(u8, dnsBase, start, end) {
  let p = start;
  let nextPos = null;
  const labels = [];
  for (let guard = 0; guard < 32 && p < end; guard++) {
    const l = u8[p];
    if (l === 0) {
      if (nextPos === null) nextPos = p + 1;
      break;
    }
    if ((l & 0xc0) === 0xc0) {
      if (p + 1 >= end) break;
      const ptr = ((l & 0x3f) << 8) | u8[p + 1];
      if (nextPos === null) nextPos = p + 2;
      if (dnsBase + ptr >= end || dnsBase + ptr === p) break;
      p = dnsBase + ptr;
      continue;
    }
    p++;
    if (p + l > end) break;
    labels.push(TEXT_DEC.decode(u8.subarray(p, p + l)));
    p += l;
  }
  return { name: labels.length ? labels.join('.').slice(0, 120) : null, endPos: nextPos ?? p };
}

function parseDns(u8, dv, off, end) {
  if (end - off < 12) return null;
  const id = (u8[off] << 8) | u8[off + 1];
  const fl = (u8[off + 2] << 8) | u8[off + 3];
  const qr = (fl >> 15) & 1;
  const rcode = fl & 0x0f;
  const qdcount = (u8[off + 4] << 8) | u8[off + 5];
  const ancount = (u8[off + 6] << 8) | u8[off + 7];
  let qname = null;
  let qtype = null;
  let p = off + 12;
  for (let qi = 0; qi < qdcount && p < end; qi++) {
    const res = readDnsName(u8, off, p, end);
    p = res.endPos;
    if (p + 4 > end) break;
    const qt = (u8[p] << 8) | u8[p + 1];
    if (qi === 0) {
      qname = res.name;
      qtype = DNS_QTYPES[qt] ?? `TYPE${qt}`;
    }
    p += 4;
  }
  let answers = null;
  let ttl = null;
  if (qr === 1 && ancount > 0) {
    answers = [];
    for (let ai = 0; ai < Math.min(ancount, 8) && p < end; ai++) {
      const rname = readDnsName(u8, off, p, end);
      p = rname.endPos;
      if (p + 10 > end) break;
      const rtype = (u8[p] << 8) | u8[p + 1];
      const rttl = dv.getUint32(p + 4, false);
      const rdlen = (u8[p + 8] << 8) | u8[p + 9];
      p += 10;
      if (p + rdlen > end) break;
      if (answers.length < 4) {
        if (rtype === 1 && rdlen === 4) {
          answers.push(formatIPv4(u8, p));
          ttl = ttl === null ? rttl : Math.min(ttl, rttl);
        } else if (rtype === 28 && rdlen === 16) {
          answers.push(formatIPv6(dv, p));
          ttl = ttl === null ? rttl : Math.min(ttl, rttl);
        } else if (rtype === 5 || rtype === 2 || rtype === 12) {
          const target = readDnsName(u8, off, p, p + rdlen).name;
          if (target) {
            answers.push(target);
            ttl = ttl === null ? rttl : Math.min(ttl, rttl);
          }
        } else if (rtype === 16 && rdlen > 1) {
          const tlen = u8[p];
          if (1 + tlen <= rdlen) {
            answers.push(TEXT_DEC.decode(u8.subarray(p + 1, p + 1 + tlen)).slice(0, 64));
          }
        }
      }
      p += rdlen;
    }
    if (!answers.length) answers = null;
  }
  return { id, qr, rcode, qname, qtype, answers, ttl };
}

function extractTlsInfo(u8, off, end) {
  const len = end - off;
  if (len < 60 || u8[off] !== 0x16 || u8[off + 1] !== 0x03 || u8[off + 5] !== 0x01) return null;
  let i = off + 9;
  const legacyMinor = u8[i + 1];
  let tls_ver = legacyMinor === 3 ? 'TLS 1.2' : legacyMinor === 2 ? 'TLS 1.1' : legacyMinor === 1 ? 'TLS 1.0' : 'TLS';
  let sni = null;
  let tls_alpn = null;
  i += 2 + 32;
  if (i >= end) return null;
  i += 1 + u8[i];
  if (i + 2 > end) return null;
  i += 2 + ((u8[i] << 8) | u8[i + 1]);
  if (i + 1 > end) return null;
  i += 1 + u8[i];
  if (i + 2 > end) return null;
  const extEnd = Math.min(i + 2 + ((u8[i] << 8) | u8[i + 1]), end);
  i += 2;
  while (i + 4 <= extEnd) {
    const etype = (u8[i] << 8) | u8[i + 1];
    const elen = (u8[i + 2] << 8) | u8[i + 3];
    i += 4;
    if (etype === 0 && i + 5 <= extEnd) {
      const nlen = (u8[i + 3] << 8) | u8[i + 4];
      if (i + 5 + nlen <= extEnd) {
        sni = TEXT_DEC.decode(u8.subarray(i + 5, i + 5 + nlen)).slice(0, 120);
      }
    } else if (etype === 0x0010 && i + 3 <= extEnd) {
      // ALPN protocol list (take first entry, e.g. 'h2', 'http/1.1')
      const alen = u8[i + 2];
      if (i + 3 + alen <= extEnd) {
        tls_alpn = TEXT_DEC.decode(u8.subarray(i + 3, i + 3 + alen)).slice(0, 24);
      }
    } else if (etype === 0x002b && i + 1 <= extEnd) {
      // supported_versions: check for TLS 1.3 (0x0304)
      const listLen = u8[i];
      for (let j = i + 1; j + 1 < i + 1 + listLen && j + 1 < extEnd; j += 2) {
        if (u8[j] === 0x03 && u8[j + 1] === 0x04) { tls_ver = 'TLS 1.3'; break; }
      }
    }
    i += elen;
  }
  return { sni, tls_ver, tls_alpn };
}

function detectQuic(u8, dv, off, end) {
  if (end - off < 6) return null;
  const b0 = u8[off];
  if (b0 & 0x80) {
    const ver = dv.getUint32(off + 1, false);
    if (ver === 0x00000001) return 'QUIC v1';
    if (ver === 0x6b3343cf) return 'QUIC v2';
    return 'QUIC Long';
  }
  if (b0 & 0x40) return 'QUIC 1-RTT';
  return null;
}

const HTTP_PREFIXES = ['GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'PATCH ', 'OPTIONS ', 'HTTP/'];
function extractHttpInfo(u8, off, end) {
  const len = Math.min(end - off, 512);
  if (len < 8) return null;
  const head = TEXT_DEC.decode(u8.subarray(off, Math.min(off + 10, end)));
  if (!HTTP_PREFIXES.some((pfx) => head.startsWith(pfx))) return null;
  const txt = TEXT_DEC.decode(u8.subarray(off, off + len));
  const lines = txt.split(/\r?\n/);
  const first = (lines[0] || '').trim().slice(0, 72);
  const hostLine = lines.find((ln) => ln.toLowerCase().startsWith('host:'));
  const host = hostLine ? hostLine.slice(5).trim().slice(0, 64) : null;
  return host ? `${first} · ${host}` : first;
}

function isVantageCandidate(ip) {
  if (!ip) return false;
  const lower = ip.toLowerCase();
  if (lower === '255.255.255.255' || lower === '0.0.0.0' || lower === '::' || lower === '0:0:0:0:0:0:0:0') return false;
  if (lower.startsWith('169.254.') || lower.startsWith('fe80:')) return false;
  const first = parseInt(lower, 10);
  if (first >= 224 && first <= 239) return false;
  if (lower.includes(':') && lower.startsWith('ff')) return false;
  return true;
}

function decodeFrame(u8, dv, off, capLen, origLen, linkType, ts, pid) {
  const end = off + capLen;
  let l3Off = off;
  let ethType = null;
  let smac = null;
  let dmac = null;
  let l2 = 'ETH';
  let vlan = null;

  if (linkType === 1) {
    // Ethernet II (with up to 4 stacked 802.1Q / QinQ VLAN tags)
    if (capLen < 14) return null;
    l2 = 'ETH';
    dmac = formatMac(u8, off);
    smac = formatMac(u8, off + 6);
    ethType = dv.getUint16(off + 12, false);
    l3Off = off + 14;
    for (let t = 0; t < 4 && (ethType === 0x8100 || ethType === 0x88a8 || ethType === 0x9100) && l3Off + 4 <= end; t++) {
      if (vlan === null) vlan = dv.getUint16(l3Off, false) & 0x0fff;
      ethType = dv.getUint16(l3Off + 2, false);
      l3Off += 4;
    }
  } else if (linkType === 113) {
    if (capLen < 16) return null;
    l2 = 'SLL';
    ethType = dv.getUint16(off + 14, false);
    l3Off = off + 16;
  } else if (linkType === 276) {
    if (capLen < 20) return null;
    l2 = 'SLL2';
    ethType = dv.getUint16(off, false);
    l3Off = off + 20;
  } else if (linkType === 0) {
    if (capLen < 4) return null;
    l2 = 'LOOP';
    const fam = dv.getUint32(off, true);
    ethType = fam === 2 ? 0x0800 : 0x86dd;
    l3Off = off + 4;
  } else if (linkType === 101) {
    if (capLen < 1) return null;
    l2 = 'RAW';
    const ver = u8[off] >> 4;
    ethType = ver === 6 ? 0x86dd : 0x0800;
  } else {
    return null;
  }

  let src = null, dst = null, ttl = null, transport = 'OTHER', protoNum = null;
  let l4Off = null;
  let ipEnd = end;
  let arp_op = null;

  if (ethType === 0x0806 && l3Off + 28 <= end) {
    transport = 'ARP';
    const op = dv.getUint16(l3Off + 6, false);
    arp_op = op === 1 ? 'who-has' : op === 2 ? 'is-at' : `op-${op}`;
    src = formatIPv4(u8, l3Off + 14);
    dst = formatIPv4(u8, l3Off + 24);
  } else if (ethType === 0x0800 && l3Off + 20 <= end) {
    const ihl = (u8[l3Off] & 0x0f) * 4;
    if (ihl < 20 || l3Off + ihl > end) return null;
    const totalLen = dv.getUint16(l3Off + 2, false);
    if (totalLen >= ihl) ipEnd = Math.min(end, l3Off + totalLen);
    ttl = u8[l3Off + 8];
    protoNum = u8[l3Off + 9];
    src = formatIPv4(u8, l3Off + 12);
    dst = formatIPv4(u8, l3Off + 16);
    l4Off = l3Off + ihl;
  } else if (ethType === 0x86dd && l3Off + 40 <= end) {
    const payloadLen = dv.getUint16(l3Off + 4, false);
    if (payloadLen > 0) ipEnd = Math.min(end, l3Off + 40 + payloadLen);
    protoNum = u8[l3Off + 6];
    ttl = u8[l3Off + 7];
    src = formatIPv6(dv, l3Off + 8);
    dst = formatIPv6(dv, l3Off + 24);
    l4Off = l3Off + 40;
    // Walk IPv6 extension headers (Hop-by-Hop, Routing, Fragment, Dest Options)
    for (let h = 0; h < 8 && l4Off + 2 <= ipEnd; h++) {
      if (protoNum === 0 || protoNum === 43 || protoNum === 60) {
        protoNum = u8[l4Off];
        l4Off += (u8[l4Off + 1] + 1) * 8;
      } else if (protoNum === 44 && l4Off + 8 <= ipEnd) {
        protoNum = u8[l4Off];
        l4Off += 8;
      } else {
        break;
      }
    }
  } else {
    return null;
  }

  let sport = null, dport = null, flags = '', seq = null, ack = null, win = null, mss = null;
  let plen = null, sni = null, tls_ver = null, tls_alpn = null, quic = null, http_info = null;
  let icmp_type = null, icmp_code = null, icmp_id = null, icmp_seq = null;
  let l4PayloadOff = null;

  if (l4Off !== null && l4Off <= ipEnd) {
    if (protoNum === 6 && l4Off + 20 <= ipEnd) {
      transport = 'TCP';
      sport = dv.getUint16(l4Off, false);
      dport = dv.getUint16(l4Off + 2, false);
      seq = dv.getUint32(l4Off + 4, false);
      ack = dv.getUint32(l4Off + 8, false);
      const dataOff = Math.max(20, (u8[l4Off + 12] >> 4) * 4);
      const fl = u8[l4Off + 13];
      // All 8 TCP flags including ECN (ECE / CWR)
      flags = (fl & 0x01 ? 'F' : '') + (fl & 0x02 ? 'S' : '') + (fl & 0x04 ? 'R' : '') +
              (fl & 0x08 ? 'P' : '') + (fl & 0x10 ? 'A' : '') + (fl & 0x20 ? 'U' : '') +
              (fl & 0x40 ? 'E' : '') + (fl & 0x80 ? 'C' : '');
      win = dv.getUint16(l4Off + 14, false);
      if (dataOff > 20 && fl & 0x02) {
        let oi = l4Off + 20;
        const optEnd = Math.min(l4Off + dataOff, ipEnd);
        while (oi < optEnd) {
          const kind = u8[oi];
          if (kind === 0) break;
          if (kind === 1) { oi++; continue; }
          if (oi + 1 >= optEnd) break;
          const olen = u8[oi + 1];
          if (olen < 2 || oi + olen > optEnd) break;
          if (kind === 2 && olen === 4) { mss = dv.getUint16(oi + 2, false); break; }
          oi += olen;
        }
      }
      l4PayloadOff = l4Off + dataOff;
      plen = Math.max(0, ipEnd - l4PayloadOff);
      if (plen > 50 && u8[l4PayloadOff] === 0x16) {
        const tls = extractTlsInfo(u8, l4PayloadOff, ipEnd);
        if (tls) { sni = tls.sni; tls_ver = tls.tls_ver; tls_alpn = tls.tls_alpn; }
      } else if (plen >= 8 && (dport === 80 || dport === 8080 || dport === 8000 || dport === 8008 ||
                 sport === 80 || sport === 8080 || sport === 8000 || sport === 8008)) {
        http_info = extractHttpInfo(u8, l4PayloadOff, ipEnd);
      }
    } else if (protoNum === 17 && l4Off + 8 <= ipEnd) {
      transport = 'UDP';
      sport = dv.getUint16(l4Off, false);
      dport = dv.getUint16(l4Off + 2, false);
      l4PayloadOff = l4Off + 8;
      if ((sport === 443 || dport === 443 || sport === 8443 || dport === 8443) && ipEnd - l4PayloadOff >= 6) {
        quic = detectQuic(u8, dv, l4PayloadOff, ipEnd);
      }
    } else if ((protoNum === 1 || protoNum === 58) && l4Off + 2 <= ipEnd) {
      transport = 'ICMP';
      icmp_type = u8[l4Off];
      icmp_code = u8[l4Off + 1];
      const isEcho = (protoNum === 1 && (icmp_type === 0 || icmp_type === 8)) ||
                     (protoNum === 58 && (icmp_type === 128 || icmp_type === 129));
      if (isEcho && l4Off + 8 <= ipEnd) {
        icmp_id = dv.getUint16(l4Off + 4, false);
        icmp_seq = dv.getUint16(l4Off + 6, false);
      }
    }
  }

  let proto = classify(transport, sport, dport);
  if (transport === 'OTHER' && (protoNum === 50 || protoNum === 51)) proto = 'VPN';

  let dns_id = null, dns_qr = null, dns_rcode = null, dns_qname = null;
  let dns_qtype = null, dns_answers = null, dns_ttl = null;
  if (proto === 'DNS' && l4PayloadOff !== null && l4PayloadOff < ipEnd) {
    const dnsOff = transport === 'TCP' ? l4PayloadOff + 2 : l4PayloadOff;
    const d = parseDns(u8, dv, dnsOff, ipEnd);
    if (d) {
      dns_id = d.id; dns_qr = d.qr; dns_rcode = d.rcode; dns_qname = d.qname;
      dns_qtype = d.qtype; dns_answers = d.answers; dns_ttl = d.ttl;
    }
  }

  const raw_hex = hexBytes(u8, off, Math.min(capLen, 96));
  const layer_offs = [l3Off - off, l4Off !== null ? l4Off - off : -1, l4PayloadOff !== null ? l4PayloadOff - off : -1];

  return makePkt({
    id: pid, ts, src, dst, smac, dmac, sport, dport, transport, proto,
    size: origLen, flags, ttl, l2, vlan,
    icmp_type, icmp_code, icmp_id, icmp_seq, arp_op,
    dns_id, dns_qr, dns_rcode, dns_qname, dns_qtype, dns_answers, dns_ttl,
    seq, ack, win, mss, plen, sni, tls_ver, tls_alpn, quic, http_info,
    raw_hex, layer_offs, dir: 'out',
  });
}

export function parsePcapBuffer(buffer, filename = 'capture.pcap', limit = 50000) {
  const u8 = new Uint8Array(buffer);
  const dv = new DataView(buffer);
  if (u8.length < 24) throw new Error('File too small to be a valid PCAP/PCAPNG capture.');

  const magic = dv.getUint32(0, false);
  const packets = [];
  let truncated = false;

  if (magic === 0x0a0d0d0a) {
    // PCAPNG
    let off = 0;
    const ifaces = [];
    let le = true;
    while (off + 12 <= u8.length) {
      const btype = dv.getUint32(off, le);
      if (btype === 0x0a0d0d0a) {
        const bom = dv.getUint32(off + 8, true);
        le = bom === 0x1a2b3c4d;
        ifaces.length = 0;
      }
      const blen = dv.getUint32(off + 4, le);
      if (blen < 12 || off + blen > u8.length) break;
      if (btype === 0x00000001 && blen >= 20) {
        const linkType = dv.getUint16(off + 8, le);
        let tsResBig = 1_000_000n; // default: 10^-6 s (microseconds)
        let optOff = off + 16;
        const optEnd = off + blen - 4;
        while (optOff + 4 <= optEnd) {
          const optCode = dv.getUint16(optOff, le);
          const optLen = dv.getUint16(optOff + 2, le);
          optOff += 4;
          if (optCode === 0) break;
          if (optOff + optLen > optEnd) break;
          if (optCode === 9 && optLen >= 1) {
            const resol = u8[optOff];
            const exp = resol & 0x7f;
            if ((resol & 0x80) === 0) {
              if (exp <= 18) tsResBig = 10n ** BigInt(exp);
            } else {
              if (exp <= 60) tsResBig = 1n << BigInt(exp);
            }
          }
          optOff += (optLen + 3) & ~3;
        }
        ifaces.push({ linkType, tsResBig });
      } else if (btype === 0x00000006 && blen >= 32) {
        if (packets.length >= limit) { truncated = true; break; }
        const ifaceId = dv.getUint32(off + 8, le);
        const tsHi = dv.getUint32(off + 12, le);
        const tsLo = dv.getUint32(off + 16, le);
        const iface = ifaces[ifaceId] ?? { linkType: 1, tsResBig: 1_000_000n };
        const rawTs = (BigInt(tsHi) << 32n) | BigInt(tsLo);
        const ts = Number(rawTs / iface.tsResBig) + Number(rawTs % iface.tsResBig) / Number(iface.tsResBig);
        const capLen = dv.getUint32(off + 20, le);
        const origLen = dv.getUint32(off + 24, le);
        const linkType = iface.linkType;
        if (off + 28 + capLen <= off + blen) {
          const p = decodeFrame(u8, dv, off + 28, capLen, origLen, linkType, ts, packets.length);
          if (p) packets.push(p);
        }
      }
      off += blen;
    }
  } else {
    // Classic libpcap
    let le = false;
    let nano = false;
    if (magic === 0xd4c3b2a1) { le = true; }
    else if (magic === 0x4d3cb2a1) { le = true; nano = true; }
    else if (magic === 0xa1b2c3d4) { le = false; }
    else if (magic === 0xa1b23c4d) { le = false; nano = true; }
    else throw new Error('Unrecognized capture format (expected .pcap or .pcapng).');

    const linkType = dv.getUint32(20, le);
    let off = 24;
    while (off + 16 <= u8.length) {
      if (packets.length >= limit) { truncated = true; break; }
      const tsSec = dv.getUint32(off, le);
      const tsSub = dv.getUint32(off + 4, le);
      const capLen = dv.getUint32(off + 8, le);
      const origLen = dv.getUint32(off + 12, le);
      off += 16;
      if (off + capLen > u8.length) break;
      const ts = tsSec + tsSub / (nano ? 1e9 : 1e6);
      const p = decodeFrame(u8, dv, off, capLen, origLen, linkType, ts, packets.length);
      if (p) packets.push(p);
      off += capLen;
    }
  }

  if (!packets.length) throw new Error('No parseable IP/ARP packets found in this capture.');

  // Infer vantage point (most frequent unicast address, private preferred)
  const counts = new Map();
  for (const p of packets) {
    if (p.src) counts.set(p.src, (counts.get(p.src) || 0) + 1);
    if (p.dst) counts.set(p.dst, (counts.get(p.dst) || 0) + 1);
  }
  const ranked = [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([ip]) => ip)
    .filter(isVantageCandidate);
  const vantage = ranked.find(isPrivateIp) ?? ranked[0] ?? null;
  const ref = new Set(vantage ? [vantage] : []);
  for (const p of packets) p.dir = inferDir(p.src, p.dst, ref);

  packets.sort((a, b) => a.ts - b.ts);
  const start = packets[0].ts;
  const end = packets[packets.length - 1].ts;
  return {
    meta: {
      filename,
      count: packets.length,
      truncated,
      limit,
      start,
      end,
      duration: Math.max(end - start, 0.001),
      vantage,
    },
    packets,
  };
}
