// Shared constants: protocol taxonomy, lanes, colors, vehicle types.
// The legend is GENERATED from this file (see LEGEND below), so swatches in
// the UI always match what's rendered on the road.
//
// TIMING MODEL: every vehicle in a lane moves at the SAME constant speed
// (the lane's speed below). Position is therefore an exact linear function
// of arrival time — the road is a scrolling timeline, and the spacing
// between same-lane vehicles IS their real inter-arrival spacing. Because
// speeds never differ within a lane, overtaking (and therefore collision/
// ghosting) is geometrically impossible. Near-simultaneous arrivals take
// the parallel sub-lane; bursts beyond both sub-lanes become convoys.

// Theme: 'night' (default) or 'colorblind' — a deuteranopia-oriented palette
// (Okabe-Ito based) that never leans on red-vs-green. Picked at load from
// ?theme= or localStorage; the legend regenerates from whatever is active.
export let THEME = (() => {
  try {
    const q = new URLSearchParams(location.search).get('theme');
    return (q ?? localStorage.getItem('ph-theme')) === 'colorblind' ? 'colorblind' : 'night';
  } catch {
    return 'night';
  }
})();

function buildProtoColors(cb) {
  return cb ? {
    HTTPS:  0x0072b2, // blue
    HTTP:   0xe69f00, // orange
    DNS:    0xf0e442, // yellow
    ICMP:   0xf1f5f9, // white
    SSH:    0x56b4e9, // sky
    RDP:    0xcc79a7, // mauve
    SNMP:   0x009e73, // teal-green
    DHCP:   0x35c297,
    NTP:    0x88ccee,
    SYSLOG: 0xaa4499,
    VPN:    0x7c6fd0,
    MAIL:   0x44aa99,
    SMB:    0xddaa33,
    FTP:    0xb85c7a,
    TCP:    0x94a3b8,
    UDP:    0xbbbbdd,
    ARP:    0xd6d3d1,
    OTHER:  0x64748b,
  } : {
    HTTPS:  0x10b981, // emerald — encrypted web (incl. QUIC)
    HTTP:   0xf97316, // orange  — cleartext web (deliberately "warning" colored)
    DNS:    0xfacc15, // yellow
    ICMP:   0xf1f5f9, // white   — police cars
    SSH:    0x38bdf8, // sky
    RDP:    0x818cf8, // indigo
    SNMP:   0x2dd4bf, // teal
    DHCP:   0xa3e635, // lime
    NTP:    0x22d3ee, // cyan
    SYSLOG: 0xd946ef, // fuchsia
    VPN:    0x8b5cf6, // violet
    MAIL:   0x0891b2, // dark cyan
    SMB:    0xfb7185, // rose
    FTP:    0xf43f5e, // crimson
    TCP:    0x94a3b8, // slate — unclassified TCP (also TCP control bodies)
    UDP:    0xc4b5fd, // lavender — unclassified UDP
    ARP:    0xd6d3d1, // warm gray
    OTHER:  0x64748b,
  };
}

function buildFlagColors(cb) {
  return cb
    ? { S: 0xe69f00, SA: 0x56b4e9, F: 0xcc79a7, FA: 0xcc79a7, R: 0xd55e00, RA: 0xd55e00 }
    : { S: 0xfbbf24, SA: 0x4ade80, F: 0xc084fc, FA: 0xc084fc, R: 0xf87171, RA: 0xf87171 };
}

function buildLaneRepr(colors) {
  return {
    WEB: colors.HTTPS, DNS: colors.DNS, MGMT: colors.SSH,
    INFRA: colors.SNMP, FILE: colors.SMB, OTHER: colors.TCP,
    ICMP: colors.ICMP,
  };
}

function buildLegend(cb, failRed) {
  const failCss = '#' + failRed.toString(16).padStart(6, '0');
  return [
    { proto: 'DNS',   text: 'DNS — motorcycles (fast lane)' },
    { proto: 'HTTPS', text: 'HTTPS/QUIC — vans/trucks · length = bytes' },
    { proto: 'HTTP',  text: 'HTTP (cleartext) — vans/trucks' },
    { proto: 'ICMP',  text: `ICMP — police cars (errors ride ${cb ? 'vermillion' : 'red'})` },
    { proto: 'SSH',   text: 'SSH — sedans (MGMT lane)' },
    { proto: 'RDP',   text: 'RDP — sedans (MGMT lane)' },
    { proto: 'SMB',   text: 'SMB/FTP — cargo vans (FILE lane)' },
    { proto: 'SNMP',  text: 'SNMP — drones (INFRA lane)' },
    { proto: 'DHCP',  text: 'DHCP · NTP · syslog — drones' },
    { proto: 'UDP',   text: 'Other UDP — drones (airborne)' },
    { proto: 'TCP',   text: 'Other TCP — sedans' },
    { proto: 'ARP',   text: 'ARP/L2 — maintenance carts' },
    { css: failCss,   text: `${cb ? 'Vermillion' : 'Red'} bodies = failures (NXDOMAIN/SERVFAIL bikes, ICMP errors)` },
  ];
}

export const PROTO_COLORS = buildProtoColors(THEME === 'colorblind');
export const PROTO_CSS = Object.fromEntries(
  Object.entries(PROTO_COLORS).map(([k, v]) => [k, '#' + v.toString(16).padStart(6, '0')])
);
// TCP control car body colors (opening / accepted / closing / reset)
export const FLAG_COLORS = buildFlagColors(THEME === 'colorblind');

// Lane speed = world units/sec for EVERY vehicle in that lane (see header).
export const LANES = [
  { key: 'WEB',   label: 'WEB · 80/443',       speed: 46 },
  { key: 'DNS',   label: 'DNS · 53',           speed: 92 },
  { key: 'MGMT',  label: 'MGMT · 22/3389',     speed: 62 },
  { key: 'INFRA', label: 'INFRA · SNMP/NTP',   speed: 52 },
  { key: 'FILE',  label: 'FILE · 445/21',      speed: 46 },
  { key: 'OTHER', label: 'OTHER',              speed: 58 },
  { key: 'ICMP',  label: 'ICMP',               speed: 70 },
];
export const LANE_SPEED = Object.fromEntries(LANES.map((l) => [l.key, l.speed]));

export const PROTO_LANE = {
  HTTP: 'WEB', HTTPS: 'WEB',
  DNS: 'DNS',
  SSH: 'MGMT', RDP: 'MGMT',
  SNMP: 'INFRA', DHCP: 'INFRA', NTP: 'INFRA', SYSLOG: 'INFRA', VPN: 'INFRA', MAIL: 'INFRA',
  SMB: 'FILE', FTP: 'FILE',
  ICMP: 'ICMP',
};

export const HIGHWAY = {
  length: 620,
  laneWidth: 8.4,   // wide enough for two sub-lanes
  medianWidth: 11,
  shoulder: 8,
};
export const HALF_LEN = HIGHWAY.length / 2;

// Two sub-lanes per protocol lane absorb near-simultaneous arrivals.
export const SUBLANE_OFFSET = 2.1;

export function laneOffset(i) {
  return HIGHWAY.medianWidth / 2 + (i + 0.5) * HIGHWAY.laneWidth;
}

/** World X of a sub-lane center. dir 'in' drives on +X, 'out' on -X. */
export function sublaneX(laneCenterX, dir, sub) {
  const sign = dir === 'in' ? 1 : -1;
  return laneCenterX + (sub === 0 ? -1 : 1) * sign * SUBLANE_OFFSET;
}

export function laneFor(p) {
  if (p.transport === 'ICMP') return 'ICMP';
  return PROTO_LANE[p.proto] ?? 'OTHER';
}

/** TCP control packets (handshake/teardown) — flag MEMBERSHIP, not equality,
 *  so ECN-marked handshakes ("SEC"/"SAE") classify correctly. */
export function isControl(p) {
  if (p.transport !== 'TCP' || !p.flags || p.size > 120) return false;
  return p.flags.includes('S') || p.flags.includes('F') || p.flags.includes('R');
}

/** Canonical flow key for a packet (transport and order-independent endpoints), or null. */
export function flowKeyOf(p) {
  if (!p || p.sport == null || p.dport == null) return null;
  const a = `${p.src}:${p.sport}`;
  const b = `${p.dst}:${p.dport}`;
  const pair = a < b ? `${a}|${b}` : `${b}|${a}`;
  return `${p.transport}|${pair}`;
}

// Vehicle metaphors:
//   motorcycle — DNS: small queries weaving through fast
//   van/truck  — payload carriers (web, file transfer), length scales w/ bytes
//   sedan      — generic / interactive TCP (SSH, RDP)
//   police     — ICMP: the network's patrol & diagnostics (red/blue strobes;
//                error messages like unreachable/TTL-exceeded ride red-bodied)
//   signal     — TCP control packets (SYN/SYN-ACK/FIN/RST), flag-colored strobe
//   drone      — UDP: connectionless, never touches the road
//   cart       — L2 housekeeping (ARP etc.): slow maintenance vehicle
//   convoy     — aggregate of a traffic burst (N packets as one road-train)
const VAN_PROTOS = new Set(['SMB', 'FTP', 'VPN', 'MAIL']);
export function vehicleTypeFor(p) {
  if (isControl(p)) return 'signal';
  if (p.transport === 'ICMP') return 'police';
  if (p.proto === 'DNS') return 'motorcycle';
  if (p.proto === 'HTTP' || p.proto === 'HTTPS') return p.size > 900 ? 'truck' : 'van';
  if (VAN_PROTOS.has(p.proto)) return 'van';
  if (p.transport === 'TCP') return 'sedan';
  if (p.transport === 'UDP') return 'drone';
  return 'cart';
}

// cap = instance pool size, len = visual length at scale 1 (for spacing math)
export const TYPE_SPECS = {
  motorcycle: { cap: 280, len: 3.2 },
  van:        { cap: 260, len: 5.6 },
  truck:      { cap: 160, len: 8.6 },
  sedan:      { cap: 320, len: 5.0 },
  police:     { cap: 140, len: 5.0 },
  signal:     { cap: 220, len: 3.8 },
  drone:      { cap: 200, len: 2.4 },
  cart:       { cap: 140, len: 3.2 },
  convoy:     { cap: 120, len: 11.0 },
};

export const FLAG_NAMES = {
  F: 'FIN', S: 'SYN', R: 'RST', P: 'PSH', A: 'ACK', U: 'URG', E: 'ECE', C: 'CWR',
};

// Failure tint shared by DNS-failure motorcycles, ICMP error cruisers,
// retransmissions, and shoulder wrecks. Vermillion under the CB theme.
export let FAIL_RED = THEME === 'colorblind' ? 0xd55e00 : 0xef4444;

// Representative color per lane, for the stacked scrubber histogram.
export const LANE_REPR = buildLaneRepr(PROTO_COLORS);

/** Broadcast / multicast destination (L2 or L3). */
export function isBroadcast(p) {
  if (p.dmac === 'ff:ff:ff:ff:ff:ff') return true;
  const d = p.dst ?? '';
  if (d === '255.255.255.255') return true;
  const first = parseInt(d, 10);
  if (first >= 224 && first <= 239) return true;
  return d.includes(':') && d.toLowerCase().startsWith('ff');
}

// Rows for the auto-generated legend (color always = PROTO_COLORS).
export const LEGEND = buildLegend(THEME === 'colorblind', FAIL_RED);

/** Switch between 'night' and 'colorblind' palettes in place (no reload). */
export function setTheme(nextTheme) {
  const cb = nextTheme === 'colorblind';
  THEME = cb ? 'colorblind' : 'night';
  FAIL_RED = cb ? 0xd55e00 : 0xef4444;
  const nextProto = buildProtoColors(cb);
  for (const [k, v] of Object.entries(nextProto)) {
    PROTO_COLORS[k] = v;
    PROTO_CSS[k] = '#' + v.toString(16).padStart(6, '0');
  }
  Object.assign(FLAG_COLORS, buildFlagColors(cb));
  Object.assign(LANE_REPR, buildLaneRepr(PROTO_COLORS));
  const nextLegend = buildLegend(cb, FAIL_RED);
  LEGEND.splice(0, LEGEND.length, ...nextLegend);
  try { localStorage.setItem('ph-theme', THEME); } catch { /* private mode */ }
  return THEME;
}

// Live synthetic incident scenarios (browser standalone / demo mode)
export const SCENARIOS = [
  { id: 'normal',     label: 'Normal Traffic',   short: 'Normal',      desc: 'Balanced web, DNS, SSH, ICMP & QUIC' },
  { id: 'synflood',   label: 'SYN Flood / DDoS', short: 'SYN Flood',   desc: 'Massive unanswered SYNs & breakdowns' },
  { id: 'dnsoutage',  label: 'DNS Outage',       short: 'DNS Outage',  desc: 'NXDOMAIN, SERVFAIL & resolver timeouts' },
  { id: 'portscan',   label: 'Port Scan Sweep',  short: 'Port Scan',   desc: 'Rapid sequential port probes → RST wall' },
  { id: 'stream4k',   label: '4K Burst Flood',   short: '4K Burst',    desc: 'Heavy inbound HTTPS/QUIC road-trains' },
  { id: 'packetloss', label: 'Loss & Storm',     short: 'Packet Loss', desc: 'TCP retransmissions & broadcast flood' },
];

// Dynamic visual atmosphere presets (hotkey R cycles through them)
export const ATMOSPHERE_ORDER = ['twilight', 'rain', 'midnight', 'sunset'];
export const ATMOSPHERES = {
  twilight: {
    label: 'Twilight',
    bg: 0x081528,
    fog: 0x55466a,
    fogNear: 285,
    fogFar: 1100,
    hemiSky: 0xb5caff,
    hemiGround: 0x402749,
    hemiInt: 0.82,
    sunColor: 0xffe2d4,
    sunInt: 1.28,
    rimColor: 0x80adff,
    rimInt: 0.87,
    bloom: 0.55,
    exposure: 1.15,
    envInt: 0.35,
    rain: false,
    sky: {
      horizonA: [0.18, 0.135, 0.29],
      horizonB: [1.25, 0.34, 0.18],
      mid:      [0.054, 0.05, 0.165],
      zenith:   [0.005, 0.012, 0.05],
      cloud:    [0.23, 0.075, 0.055],
      sun:      [1.8, 1.28, 0.8],
      sunGlow:  [0.45, 0.23, 0.16],
      sunInt:   1.0,
    },
    water: {
      deep: [0.006, 0.021, 0.057],
      reflA: [0.065, 0.19, 0.38],
      reflB: [0.54, 0.15, 0.11],
      sun: [0.24, 0.1, 0.064],
    },
  },
  rain: {
    label: 'Cyber Rain',
    bg: 0x050c19,
    fog: 0x262f4d,
    fogNear: 195,
    fogFar: 820,
    hemiSky: 0x74a4ff,
    hemiGround: 0x2f1842,
    hemiInt: 0.65,
    sunColor: 0x99ccff,
    sunInt: 0.72,
    rimColor: 0xff5eb8,
    rimInt: 1.15,
    bloom: 0.72,
    exposure: 1.22,
    envInt: 0.42,
    rain: true,
    sky: {
      horizonA: [0.07, 0.11, 0.24],
      horizonB: [0.24, 0.12, 0.34],
      mid:      [0.02, 0.036, 0.095],
      zenith:   [0.003, 0.007, 0.024],
      cloud:    [0.12, 0.16, 0.28],
      sun:      [0.55, 0.75, 1.05],
      sunGlow:  [0.14, 0.2, 0.35],
      sunInt:   0.38,
    },
    water: {
      deep: [0.004, 0.014, 0.038],
      reflA: [0.06, 0.28, 0.48],
      reflB: [0.46, 0.09, 0.32],
      sun: [0.08, 0.16, 0.28],
    },
  },
  midnight: {
    label: 'Midnight',
    bg: 0x02060f,
    fog: 0x0e1830,
    fogNear: 260,
    fogFar: 1080,
    hemiSky: 0x6280be,
    hemiGround: 0x161229,
    hemiInt: 0.56,
    sunColor: 0xaad0ff,
    sunInt: 0.68,
    rimColor: 0x38bdf8,
    rimInt: 0.95,
    bloom: 0.68,
    exposure: 1.18,
    envInt: 0.3,
    rain: false,
    sky: {
      horizonA: [0.025, 0.048, 0.125],
      horizonB: [0.085, 0.115, 0.26],
      mid:      [0.009, 0.016, 0.055],
      zenith:   [0.001, 0.003, 0.015],
      cloud:    [0.04, 0.075, 0.16],
      sun:      [1.2, 1.38, 1.75],
      sunGlow:  [0.16, 0.24, 0.42],
      sunInt:   0.62,
    },
    water: {
      deep: [0.002, 0.008, 0.025],
      reflA: [0.04, 0.2, 0.42],
      reflB: [0.24, 0.08, 0.28],
      sun: [0.1, 0.16, 0.3],
    },
  },
  sunset: {
    label: 'Sunset',
    bg: 0x1c1226,
    fog: 0x804c5c,
    fogNear: 300,
    fogFar: 1180,
    hemiSky: 0xffc6a8,
    hemiGround: 0x4d2336,
    hemiInt: 0.92,
    sunColor: 0xffb38a,
    sunInt: 1.65,
    rimColor: 0xc084fc,
    rimInt: 0.78,
    bloom: 0.58,
    exposure: 1.12,
    envInt: 0.4,
    rain: false,
    sky: {
      horizonA: [0.42, 0.16, 0.28],
      horizonB: [1.65, 0.46, 0.14],
      mid:      [0.18, 0.065, 0.18],
      zenith:   [0.02, 0.018, 0.075],
      cloud:    [0.52, 0.16, 0.11],
      sun:      [2.2, 1.35, 0.65],
      sunGlow:  [0.68, 0.26, 0.14],
      sunInt:   1.28,
    },
    water: {
      deep: [0.018, 0.016, 0.042],
      reflA: [0.16, 0.14, 0.32],
      reflB: [0.78, 0.24, 0.1],
      sun: [0.46, 0.18, 0.08],
    },
  },
};
