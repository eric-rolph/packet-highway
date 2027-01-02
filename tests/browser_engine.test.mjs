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
    assert.ok(synFlood.filter((p) => p.flags === 'S').length >= 16);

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
