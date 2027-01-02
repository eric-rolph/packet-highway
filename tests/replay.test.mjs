import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Playback } from '../frontend/src/playback.js';
import { Replay } from '../frontend/src/replay.js';
import { StatsEngine } from '../frontend/src/stats.js';
import { FlowTracker } from '../frontend/src/flows.js';
import { DnsTracker } from '../frontend/src/dns.js';
import { flowKeyOf } from '../frontend/src/config.js';
import { filterPackets } from '../frontend/src/explorer.js';
import { fmtDur, wiresharkFilterFor } from '../frontend/src/ui.js';
import { computeBuckets } from '../frontend/src/histogram.js';

const syn = {
  id: 1, ts: 100, src: '2001:db8::1', dst: '2001:db8::2', sport: 5000, dport: 443,
  proto: 'HTTPS', transport: 'TCP', flags: 'S', size: 64, dir: 'out',
};
const rst = {
  ...syn, id: 2, ts: 100.5, src: syn.dst, dst: syn.src, sport: 443, dport: 5000,
  flags: 'RA', dir: 'in',
};
const query = {
  ...syn, id: 3, proto: 'DNS', transport: 'UDP', flags: '', ts: 100.5, dport: 53,
  dns_id: 21, dns_qr: 0, dns_qname: 'old.example',
};
const nx = {
  ...query, id: 4, ts: 101, dns_qr: 1, dns_rcode: 3, src: query.dst, dst: query.src,
  sport: query.dport, dport: query.sport, dir: 'in',
};
const packets = [syn, rst, query, nx, { ...syn, ts: 105, id: 5, sport: 5050 },
  { ...query, ts: 105, id: 6 }, { ...syn, ts: 200, id: 7, sport: 9000 }];
const data = { meta: { start: 100, end: 200, duration: 100 }, packets };

function setup() {
  const pb = new Playback();
  pb.load(data);
  const traffic = {
    pendingAgg: new Map(), seen: [], events: [],
    ingest(p) { this.seen.push([p.id, this.captureTime]); },
    spawnFlare(e) { this.events.push([e.kind, this.captureTime]); },
    spawnDnsFlare(e) { this.spawnFlare(e); },
    update(dt, t) { this.t = t; },
  };
  const stats = new StatsEngine(), dns = new DnsTracker(), flows = new FlowTracker();
  const replay = new Replay({ traffic, stats, dns, flows, sampleStatus() {} });
  function seek(t) {
    stats.reset(); dns.reset(); flows.reset();
    traffic.seen = []; traffic.events = [];
    pb.seek(t);
    replay.restore(pb);
  }
  return { pb, traffic, stats, dns, flows, replay, seek };
}

test('paused seek includes ties, restores evidence and resumes without counting twice', () => {
  const { pb, traffic, stats, dns, flows, replay, seek } = setup();
  seek(100.5);
  assert.equal(pb.playing, false);
  assert.deepEqual(traffic.seen, [[1, 100], [2, 100.5], [3, 100.5]]);
  assert.deepEqual(pb.tick(100), []);
  assert.equal(flows.counts.refused, 1);
  assert.equal(dns.pending.size, 1);
  assert.equal(stats.totalPkts, 3);
  pb.playing = true;
  pb.speed = 16;
  replay.advance(pb.tick(0.25), pb.t);
  assert.equal(traffic.t, 104.5);
  assert.equal(stats.totalPkts, 4);
  assert.equal(dns.counts.nxdomain, 1);
  seek(100);
  assert.equal(stats.totalPkts, 1);
  assert.equal(flows.counts.refused, 0);
  assert.equal(dns.counts.nxdomain, 0);
});

test('sparse seeks restore expired requests, omit stale vehicles, and stop at EOF', () => {
  const { pb, traffic, flows, dns, stats, seek } = setup();
  seek(111);
  assert.deepEqual(traffic.events.slice(-2), [['halfopen', 108], ['dnstimeout', 110]]);
  pb.playing = true;
  seek(200);
  assert.equal(pb.playing, false);
  assert.equal(pb.progress, 1);
  assert.equal(flows.counts.halfOpen, 1);
  assert.equal(dns.counts.timeouts, 1);
  assert.deepEqual(traffic.seen, [[7, 200]]);
  assert.deepEqual(traffic.events, []);
  assert.equal(stats.totalPkts, 7);
  assert.equal(stats.snapshot(200).protoDist[0].pkts, 1);
});

test('instant captures finish without invalid progress and duration rolls over cleanly', () => {
  const pb = new Playback();
  pb.load({ meta: { start: 100, end: 100, duration: 0 }, packets: [syn] });
  pb.playing = true;
  assert.deepEqual(pb.tick(0), [syn]);
  assert.equal(pb.progress, 1);
  assert.equal(pb.playing, false);
  assert.equal(fmtDur(59.99), '1:00.0');
});

test('conversation matches both directions, distinguishing UDP from TCP on identical ports', () => {
  const mixed = [...packets, { ...syn, transport: 'UDP' }];
  assert.deepEqual(filterPackets(mixed, { flow: flowKeyOf(syn) }), [syn, rst]);
  assert.deepEqual(filterPackets(mixed, { kind: 'rst', dir: 'in' }), [rst]);
  assert.deepEqual(filterPackets(packets, { query: 'OLD.Example 53', kind: 'dns' }), [nx]);
  assert.deepEqual(filterPackets(packets, { query: '#3' }), [query]);
  assert.deepEqual(filterPackets(packets, { query: '44' }), []);
  assert.deepEqual(filterPackets(packets, { query: 'db8::1', proto: 'DNS', dir: 'in' }), [nx]);
  const h = computeBuckets([nx], data.meta, 100);
  assert.equal(h.tickDns[1], 1);
  assert.equal(h.totals.reduce((n, v) => n + v, 0), 1);
});

test('GitHub Pages and the portable file never probe a backend or post a capture', async () => {
  const { fetch, location } = globalThis;
  try {
    let requests = 0;
    globalThis.fetch = async () => { requests++; throw Error('offline'); };
    for (const url of ['file:///packet-highway.html', 'https://example.github.io/packet-highway/']) {
      globalThis.location = new URL(url);
      const sources = await import(`../frontend/src/sources.js?test=${globalThis.location.protocol}`);
      assert.equal(sources.isBrowserStandalone(), true);
      assert.deepEqual(await sources.fetchInterfaces(), []);
      await assert.rejects(sources.uploadPcap({ name: 'empty.pcap', arrayBuffer: async () => new ArrayBuffer(0) }));
    }
    assert.equal(requests, 0);
  } finally {
    globalThis.fetch = fetch;
    globalThis.location = location;
  }
});
test('fast replay and a direct seek agree on late replies and refreshed SYN deadlines', () => {
  const stream = [
    syn, { ...syn, ts: 101, sport: 5001 }, { ...syn, ts: 102 },
    { ...rst, ts: 104.05, dport: 5001 }, { ...rst, ts: 104.1 },
  ];
  const { pb, replay, seek, flows } = setup();
  pb.load({ meta: { start: 100, end: 104.1, duration: 4.1 }, packets: stream });
  seek(100);
  pb.playing = true;
  pb.speed = 16;
  replay.advance(pb.tick(1), pb.t);
  const counts = { ...flows.counts };
  assert.equal(counts.halfOpen, 1);
  assert.equal(counts.refused, 1);
  assert.equal(counts.synRetries, 1);
  seek(104.1);
  assert.deepEqual(flows.counts, counts);
});

test('sparse 50,000-packet capture keeps full totals and only the current graph window', () => {
  const { pb, stats, seek, traffic } = setup();
  const stream = Array.from({ length: 50000 }, (_, id) => ({
    ...syn, id, ts: 100 + id, transport: 'UDP', flags: '',
  }));
  pb.load({ meta: { start: 100, end: 50099, duration: 49999 }, packets: stream });
  seek(50099);
  assert.equal(stats.totalPkts, 50000);
  assert.equal(stats.totalBytes, 50000 * syn.size);
  assert.equal(stats.buckets.size, 60);
  assert.equal(stats.snapshot(50099).protoDist[0].pkts, 60);
  assert(traffic.seen.length <= 16);
});

test('setTheme updates palette, FAIL_RED, and LEGEND live in place without reload', async () => {
  const cfg = await import('../frontend/src/config.js');
  const prevTheme = cfg.THEME;
  try {
    cfg.setTheme('colorblind');
    assert.equal(cfg.THEME, 'colorblind');
    assert.equal(cfg.FAIL_RED, 0xd55e00);
    assert.equal(cfg.PROTO_COLORS.HTTPS, 0x0072b2);
    assert.equal(cfg.LEGEND.at(-1).css, '#d55e00');
    assert.match(cfg.LEGEND.at(-1).text, /vermillion/i);

    cfg.setTheme('night');
    assert.equal(cfg.THEME, 'night');
    assert.equal(cfg.FAIL_RED, 0xef4444);
    assert.equal(cfg.PROTO_COLORS.HTTPS, 0x10b981);
    assert.equal(cfg.LEGEND.at(-1).css, '#ef4444');
    assert.match(cfg.LEGEND.at(-1).text, /red/i);
  } finally {
    cfg.setTheme(prevTheme);
  }
});

test('wiresharkFilterFor emits symmetric bidirectional ports for inbound & outbound packets', () => {
  const f = wiresharkFilterFor({
    transport: 'TCP', src: '140.82.114.4', dst: '192.168.1.42', sport: 443, dport: 51234,
  });
  assert.equal(f, 'tcp && ip.addr == 140.82.114.4 && ip.addr == 192.168.1.42 && tcp.port == 443 && tcp.port == 51234');
});
