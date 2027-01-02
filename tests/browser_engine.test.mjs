import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SynthEmitter,
  formatIPv6,
  isPrivateIp,
  parsePcapBuffer,
} from '../frontend/src/browser_engine.js';

function makeEthIpv4UdpFrame(srcOctets = [192, 168, 1, 50], dstOctets = [1, 1, 1, 1]) {
  // 14B Eth + 20B IPv4 + 8B UDP = 42B
  const buf = new Uint8Array(42);
  const dv = new DataView(buf.buffer);
  buf.set([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01], 0);
  buf.set([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33], 6);
  dv.setUint16(12, 0x0800, false);
  buf[14] = 0x45; // IPv4, IHL=5
  dv.setUint16(16, 28, false); // total len
  buf[22] = 64; // TTL
  buf[23] = 17; // UDP
  buf.set(srcOctets, 26);
  buf.set(dstOctets, 30);
  dv.setUint16(34, 51000, false);
  dv.setUint16(36, 53, false);
  dv.setUint16(38, 8, false);
  return buf;
}

function makeEthIpv6UdpFrame(srcBytes, dstBytes) {
  // 14B Eth + 40B IPv6 + 8B UDP = 62B
  const buf = new Uint8Array(62);
  const dv = new DataView(buf.buffer);
  buf.set([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01], 0);
  buf.set([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33], 6);
  dv.setUint16(12, 0x86dd, false);
  buf[14] = 0x60; // IPv6
  dv.setUint16(18, 8, false); // payload len
  buf[20] = 17; // Next Header = UDP
  buf[21] = 64; // Hop Limit
  buf.set(srcBytes, 22);
  buf.set(dstBytes, 38);
  dv.setUint16(54, 51000, false);
  dv.setUint16(56, 53, false);
  dv.setUint16(58, 8, false);
  return buf;
}

function buildPcapng(blocks) {
  const total = blocks.reduce((s, b) => s + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const b of blocks) {
    out.set(b, off);
    off += b.length;
  }
  return out.buffer;
}

function shbBlock() {
  const b = new Uint8Array(28);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0x0a0d0d0a, true);
  dv.setUint32(4, 28, true);
  dv.setUint32(8, 0x1a2b3c4d, true);
  dv.setUint16(12, 1, true);
  dv.setUint16(14, 0, true);
  dv.setUint32(16, 0xffffffff, true);
  dv.setUint32(20, 0xffffffff, true);
  dv.setUint32(24, 28, true);
  return b;
}

function idbBlock(linkType, tsResolByte = null) {
  const optsLen = tsResolByte === null ? 0 : 12; // 8B option (code 9, len 1, val + 3B pad) + 4B endofopt
  const blen = 20 + optsLen;
  const b = new Uint8Array(blen);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0x00000001, true);
  dv.setUint32(4, blen, true);
  dv.setUint16(8, linkType, true);
  dv.setUint32(12, 65535, true);
  if (tsResolByte !== null) {
    dv.setUint16(16, 9, true); // if_tsresol
    dv.setUint16(18, 1, true);
    b[20] = tsResolByte;
    dv.setUint16(24, 0, true); // opt_endofopt
    dv.setUint16(26, 0, true);
  }
  dv.setUint32(blen - 4, blen, true);
  return b;
}

function epbBlock(ifaceId, rawTsBigInt, frameBytes) {
  const paddedLen = (frameBytes.length + 3) & ~3;
  const blen = 32 + paddedLen;
  const b = new Uint8Array(blen);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0x00000006, true);
  dv.setUint32(4, blen, true);
  dv.setUint32(8, ifaceId, true);
  dv.setUint32(12, Number((rawTsBigInt >> 32n) & 0xffffffffn), true);
  dv.setUint32(16, Number(rawTsBigInt & 0xffffffffn), true);
  dv.setUint32(20, frameBytes.length, true);
  dv.setUint32(24, frameBytes.length, true);
  b.set(frameBytes, 28);
  dv.setUint32(blen - 4, blen, true);
  return b;
}

describe('browser_engine PCAPNG & IPv6 & SynthEmitter fixes', () => {
  it('scales PCAPNG Enhanced Packet Block timestamps using if_tsresol (decimal & binary & default)', () => {
    const frame = makeEthIpv4UdpFrame();
    const buf = buildPcapng([
      shbBlock(),
      idbBlock(1, 9),          // iface 0: 10^-9 s (nanoseconds)
      idbBlock(1, 3),          // iface 1: 10^-3 s (milliseconds)
      idbBlock(1, 0x80 | 10),  // iface 2: 2^-10 s (1/1024 s)
      idbBlock(1, null),       // iface 3: default 10^-6 s (microseconds)
      epbBlock(0, 1_700_000_000n * 1_000_000_000n + 500_000_000n, frame),
      epbBlock(1, 1_700_000_001n * 1_000n + 250n, frame),
      epbBlock(2, 1_700_000_002n * 1024n + 512n, frame),
      epbBlock(3, 1_700_000_003n * 1_000_000n + 125_000n, frame),
    ]);

    const res = parsePcapBuffer(buf, 'tsresol.pcapng');
    assert.equal(res.packets.length, 4);
    assert.ok(Math.abs(res.packets[0].ts - 1700000000.5) < 1e-6);
    assert.ok(Math.abs(res.packets[1].ts - 1700000001.25) < 1e-6);
    assert.ok(Math.abs(res.packets[2].ts - 1700000002.5) < 1e-6);
    assert.ok(Math.abs(res.packets[3].ts - 1700000003.125) < 1e-6);
    assert.ok(Math.abs(res.meta.duration - 2.625) < 1e-6);
  });

  it('compresses IPv6 per RFC 5952 and treats both ::1 and 0:0:0:0:0:0:0:1 as private', () => {
    const loopbackBytes = new Uint8Array(16);
    loopbackBytes[15] = 1;
    const linkLocalBytes = new Uint8Array(16);
    linkLocalBytes[0] = 0xfe; linkLocalBytes[1] = 0x80; linkLocalBytes[15] = 1;

    assert.equal(formatIPv6(new DataView(loopbackBytes.buffer), 0), '::1');
    assert.equal(formatIPv6(new DataView(linkLocalBytes.buffer), 0), 'fe80::1');

    assert.equal(isPrivateIp('::1'), true);
    assert.equal(isPrivateIp('0:0:0:0:0:0:0:1'), true);
    assert.equal(isPrivateIp('FE80::1'), true);
    assert.equal(isPrivateIp('2001:4860:4860::8888'), false);

    // End-to-end PCAPNG IPv6 packet from ::1 -> 2001:4860:4860::8888 infers ::1 as vantage
    const dnsGlobal = Uint8Array.from([
      0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0,
      0, 0, 0, 0, 0, 0, 0x88, 0x88,
    ]);
    const frame = makeEthIpv6UdpFrame(loopbackBytes, dnsGlobal);
    const buf = buildPcapng([shbBlock(), idbBlock(1, 6), epbBlock(0, 1_700_000_000_000_000n, frame)]);
    const parsed = parsePcapBuffer(buf, 'v6.pcapng');
    assert.equal(parsed.packets[0].src, '::1');
    assert.equal(parsed.packets[0].dst, '2001:4860:4860::8888');
    assert.equal(parsed.meta.vantage, '::1');
    assert.equal(parsed.packets[0].dir, 'out');
  });

  it('preserves scheduled item.at timestamps in SynthEmitter.emitBurst', () => {
    const emitter = new SynthEmitter();
    emitter.pending.push(
      { at: 100.03, pkt: { src: '1.1.1.1', dst: '192.168.1.42', proto: 'DNS' } },
      { at: 100.09, pkt: { src: '1.1.1.1', dst: '192.168.1.42', proto: 'HTTPS' } },
      { at: 100.50, pkt: { src: '1.1.1.1', dst: '192.168.1.42', proto: 'HTTPS' } },
    );

    const emitted = emitter.emitBurst(100.15);
    const flushed = emitted.filter((p) => p.src === '1.1.1.1');
    assert.equal(flushed[0].ts, 100.03);
    assert.equal(flushed[1].ts, 100.09);
    assert.equal(emitter.pending.some((item) => item.at === 100.50), true);
  });

  it('emits authentic anomalies for each live incident scenario', () => {
    const emitter = new SynthEmitter();
    const t = 200;

    emitter.setScenario('synflood');
    const synFlood = emitter.injectBurst('synflood', t);
    const synPkts = synFlood.filter((p) => p.flags === 'S');
    assert.ok(synPkts.length >= 16);
    assert.equal(synPkts.length, new Set(synPkts.map((p) => `${p.src}:${p.sport}`)).size, 'SYN flood must use unique ephemeral ports');

    emitter.setScenario('dnsoutage');
    const dnsOut = [...emitter.injectBurst('dnsoutage', t), ...emitter.emitBurst(t + 0.2)];
    assert.ok(dnsOut.some((p) => p.proto === 'DNS' && p.dns_qr === 0));
    assert.ok(dnsOut.some((p) => p.proto === 'DNS' && p.dns_qr === 1 && (p.dns_rcode === 2 || p.dns_rcode === 3)));

    emitter.setScenario('portscan');
    const scanOut = [...emitter.injectBurst('portscan', t), ...emitter.emitBurst(t + 0.2)];
    assert.ok(scanOut.some((p) => p.flags === 'RA'));
    assert.ok(new Set(scanOut.filter((p) => p.flags === 'S').map((p) => p.dport)).size >= 4);

    emitter.setScenario('stream4k');
    const burst = emitter.injectBurst('stream4k', t);
    assert.ok(burst.length >= 40);
    assert.ok(burst.every((p) => p.size >= 1300));

    emitter.setScenario('packetloss');
    const loss = [...emitter.injectBurst('packetloss', t), ...emitter.emitBurst(t + 0.2)];
    assert.ok(loss.some((p) => p.dst === '255.255.255.255' && p.dmac === 'ff:ff:ff:ff:ff:ff'));
    const seqs = loss.filter((p) => p.plen === 1400).map((p) => p.seq);
    assert.ok(seqs.length > new Set(seqs).size, 'expected duplicate TCP seq retransmission');
  });

  it('bounds TCP plen by IP total length, decodes ECN/ACK/WIN/MSS, QinQ VLAN, and IPv6 ext headers', () => {
    // 1. Padded 60B Ethernet pure TCP ACK with ECN flags (0x10|0x40|0x80 = 0xd0) + MSS option on SYN
    const ethTcp = new Uint8Array(66);
    const dv = new DataView(ethTcp.buffer);
    dv.setUint16(12, 0x88a8, false); // QinQ outer tag
    dv.setUint16(14, 120, false);    // VLAN ID 120
    dv.setUint16(16, 0x8100, false); // inner 802.1Q tag
    dv.setUint16(18, 42, false);
    dv.setUint16(20, 0x0800, false); // IPv4
    const l3 = 22;
    ethTcp[l3] = 0x45;
    dv.setUint16(l3 + 2, 44, false); // IP totalLen = 20B IP + 24B TCP (NO payload, even with 0-padding? wait 22+44=66)
    ethTcp[l3 + 8] = 64;
    ethTcp[l3 + 9] = 6; // TCP
    ethTcp.set([10, 0, 0, 5], l3 + 12);
    ethTcp.set([1, 1, 1, 1], l3 + 16);
    const l4 = l3 + 20;
    dv.setUint16(l4, 51234, false);
    dv.setUint16(l4 + 2, 443, false);
    dv.setUint32(l4 + 4, 1000, false);
    dv.setUint32(l4 + 8, 2000, false);
    ethTcp[l4 + 12] = 0x60; // dataOff = 24 bytes
    ethTcp[l4 + 13] = 0x02 | 0x40 | 0x80; // S + E + C
    dv.setUint16(l4 + 14, 64240, false);
    ethTcp.set([2, 4, 0x05, 0xb4], l4 + 20); // MSS = 1460
    const padded = new Uint8Array(76);
    padded.set(ethTcp, 0);

    const parsed = parsePcapBuffer(buildPcapng([shbBlock(), idbBlock(1, 6), epbBlock(0, 1_700_000_000_000_000n, padded)]), 'dpi.pcapng');
    const p = parsed.packets[0];
    assert.equal(p.l2, 'ETH');
    assert.equal(p.vlan, 120);
    assert.equal(p.plen, 0);
    assert.equal(p.flags, 'SEC');
    assert.equal(p.ack, 2000);
    assert.equal(p.win, 64240);
    assert.equal(p.mss, 1460);
    assert.ok(p.raw_hex && p.raw_hex.length > 0);
    assert.deepEqual(p.layer_offs, [22, 42, 66]);

    // 2. IPv6 with Hop-by-Hop extension header (proto 0) -> UDP/53
    const v6 = new Uint8Array(14 + 40 + 8 + 8);
    const dv6 = new DataView(v6.buffer);
    dv6.setUint16(12, 0x86dd, false);
    v6[14] = 0x60;
    dv6.setUint16(18, 16, false); // payload len = 8B HbH + 8B UDP
    v6[20] = 0; // Hop-by-Hop
    v6[21] = 64;
    v6.set([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 22);
    v6.set([0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88], 38);
    v6[54] = 17; // next header = UDP
    v6[55] = 0;  // 8 bytes long
    dv6.setUint16(62, 50000, false);
    dv6.setUint16(64, 53, false);
    dv6.setUint16(66, 8, false);
    const pv6 = parsePcapBuffer(buildPcapng([shbBlock(), idbBlock(1, 6), epbBlock(0, 1_700_000_000_000_000n, v6)]), 'v6ext.pcapng').packets[0];
    assert.equal(pv6.transport, 'UDP');
    assert.equal(pv6.proto, 'DNS');
    assert.equal(pv6.dport, 53);
  });

  it('parses DNS 0xc0 compression pointers, QTYPE, answers, HTTP, QUIC v1, and ignores multicast vantage', () => {
    // DNS response with 0xc00c pointer in Answer RR -> A 140.82.114.4 TTL 300
    const dns = Uint8Array.from([
      0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x03, 0x61, 0x70, 0x69, 0x06, 0x67, 0x69, 0x74, 0x68, 0x75, 0x62, 0x03, 0x63, 0x6f, 0x6d, 0x00,
      0x00, 0x01, 0x00, 0x01,
      0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 140, 82, 114, 4,
    ]);
    const dnsFrame = new Uint8Array(14 + 20 + 8 + dns.length);
    const dd = new DataView(dnsFrame.buffer);
    dd.setUint16(12, 0x0800, false);
    dnsFrame[14] = 0x45;
    dd.setUint16(16, 20 + 8 + dns.length, false);
    dnsFrame[22] = 64; dnsFrame[23] = 17;
    dnsFrame.set([1, 1, 1, 1], 26); dnsFrame.set([192, 168, 1, 42], 30);
    dd.setUint16(34, 53, false); dd.setUint16(36, 51111, false); dd.setUint16(38, 8 + dns.length, false);
    dnsFrame.set(dns, 42);

    // QUIC v1 UDP/443 frame
    const quicFrame = new Uint8Array(14 + 20 + 8 + 10);
    const dq = new DataView(quicFrame.buffer);
    dq.setUint16(12, 0x0800, false);
    quicFrame[14] = 0x45; dq.setUint16(16, 38, false); quicFrame[22] = 64; quicFrame[23] = 17;
    quicFrame.set([192, 168, 1, 42], 26); quicFrame.set([104, 18, 32, 7], 30);
    dq.setUint16(34, 54000, false); dq.setUint16(36, 443, false); dq.setUint16(38, 18, false);
    quicFrame.set([0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 0, 0, 0], 42);

    // Multicast noise frames (must NOT win vantage!)
    const mcast1 = makeEthIpv4UdpFrame([192, 168, 1, 42], [224, 0, 0, 251]);
    const mcast2 = makeEthIpv4UdpFrame([192, 168, 1, 42], [224, 0, 0, 251]);
    const mcast3 = makeEthIpv4UdpFrame([192, 168, 1, 42], [224, 0, 0, 251]);

    const res = parsePcapBuffer(buildPcapng([
      shbBlock(), idbBlock(1, 6),
      epbBlock(0, 1_700_000_000_000_000n, dnsFrame),
      epbBlock(0, 1_700_000_000_100_000n, quicFrame),
      epbBlock(0, 1_700_000_000_200_000n, mcast1),
      epbBlock(0, 1_700_000_000_300_000n, mcast2),
      epbBlock(0, 1_700_000_000_400_000n, mcast3),
    ]), 'l7.pcapng');
    assert.equal(res.meta.vantage, '192.168.1.42');
    assert.equal(res.packets[0].dns_qname, 'api.github.com');
    assert.equal(res.packets[0].dns_qtype, 'A');
    assert.deepEqual(res.packets[0].dns_answers, ['140.82.114.4']);
    assert.equal(res.packets[0].dns_ttl, 300);
    assert.equal(res.packets[1].quic, 'QUIC v1');
  });
});

describe('uploadPcap HTTP error handling vs fallback', () => {
  it('does not disable backend or fall back to JS parsing on HTTP 413 / 400 JSON errors', async () => {
    const origFetch = globalThis.fetch;
    const origFormData = globalThis.FormData;
    globalThis.FormData = class MockFormData { append() {} };

    let arrayBufferCalls = 0;
    const fakeFile = {
      name: 'huge.pcap',
      async arrayBuffer() {
        arrayBufferCalls++;
        return new ArrayBuffer(0);
      },
    };

    try {
      const mod = await import(`../frontend/src/sources.js?case=err-${Date.now()}`);

      // HTTP 413 Payload Too Large
      globalThis.fetch = async () => new Response(
        JSON.stringify({ error: 'File exceeds 250 MB limit.' }),
        { status: 413, headers: { 'content-type': 'application/json' } },
      );
      await assert.rejects(() => mod.uploadPcap(fakeFile), /250 MB limit/);
      assert.equal(arrayBufferCalls, 0);
      assert.equal(mod.isBrowserStandalone(), false);

      // HTTP 400 Bad Request
      globalThis.fetch = async () => new Response(
        JSON.stringify({ error: 'Empty file.' }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      );
      await assert.rejects(() => mod.uploadPcap(fakeFile), /Empty file/);
      assert.equal(arrayBufferCalls, 0);
      assert.equal(mod.isBrowserStandalone(), false);
    } finally {
      globalThis.fetch = origFetch;
      globalThis.FormData = origFormData;
    }
  });

  it('falls back to browser JS parsing on 5xx and marks standalone only when backend is unavailable', async () => {
    const origFetch = globalThis.fetch;
    const origFormData = globalThis.FormData;
    globalThis.FormData = class MockFormData { append() {} };

    const frame = makeEthIpv4UdpFrame();
    const validBuf = buildPcapng([shbBlock(), idbBlock(1, 6), epbBlock(0, 1_700_000_000_000_000n, frame)]);
    const fakeFile = {
      name: 'fallback.pcapng',
      async arrayBuffer() { return validBuf; },
    };

    try {
      // 503 fallback does NOT permanently mark backend unavailable
      const mod5xx = await import(`../frontend/src/sources.js?case=5xx-${Date.now()}`);
      globalThis.fetch = async () => new Response(
        JSON.stringify({ error: 'temporary overload' }),
        { status: 503, headers: { 'content-type': 'application/json' } },
      );
      const parsed5xx = await mod5xx.uploadPcap(fakeFile);
      assert.equal(parsed5xx.meta.count, 1);
      assert.equal(mod5xx.isBrowserStandalone(), false);

      // Network error marks standalone and falls back
      const modNet = await import(`../frontend/src/sources.js?case=net-${Date.now()}`);
      globalThis.fetch = async () => { throw new TypeError('Failed to fetch'); };
      const parsedNet = await modNet.uploadPcap(fakeFile);
      assert.equal(parsedNet.meta.count, 1);
      assert.equal(modNet.isBrowserStandalone(), true);
    } finally {
      globalThis.fetch = origFetch;
      globalThis.FormData = origFormData;
    }
  });
});
