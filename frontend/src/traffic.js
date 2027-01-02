// Turns packet summaries into vehicles.
//
// TIMING-FAITHFUL ROAD: every vehicle in a lane moves at the lane's constant
// speed, so a vehicle's distance from its entry gate is exactly
// (now - arrival_time) × lane_speed — the road is a scrolling timeline and
// same-lane spacing IS real inter-arrival spacing. Packets don't brake, and
// neither do vehicles; because same-lane speeds never differ, overtaking
// (the only way vehicles could ghost through each other) cannot happen.
//
// Collision avoidance is purely positional, at admission time:
//   * a packet arriving while the previous one still occupies the entry
//     window takes the parallel SUB-lane (two files per lane);
//   * if both files are occupied, the burst accumulates into a CONVOY —
//     one road-train = N packets (click it for the breakdown), the same
//     packet→flow shift sFlow/NetFlow make at scale.
// Every packet always counts in the dashboard stats; only visuals aggregate.
import * as THREE from 'three';
import {
  FAIL_RED, FLAG_COLORS, HALF_LEN, HIGHWAY, LANES, LANE_REPR, LANE_SPEED,
  PROTO_COLORS, TYPE_SPECS, flowKeyOf, laneFor, sublaneX, vehicleTypeFor,
} from './config.js';
import { FlarePool, LabelPool, VehiclePool } from './vehicles.js';

const MAX_CONVOY_SAMPLES = 8;
const GAP_BUFFER = 2.4; // bumper-to-bumper clearance at spawn, world units

// ICMP messages that are error reports, not probes (ride with red bodies)
const ICMP_ERR_V4 = new Set([3, 5, 11, 12]);
const ICMP_ERR_V6 = new Set([1, 2, 3, 4]);

function hash01(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967296;
}

function dimColor(hex) {
  const r = ((hex >> 16) & 255) * 0.34 | 0;
  const g = ((hex >> 8) & 255) * 0.34 | 0;
  const b = (hex & 255) * 0.34 | 0;
  return (r << 16) | (g << 8) | b;
}

export class TrafficController {
  constructor(scene, laneX) {
    this.laneX = laneX;
    this.pools = {};
    this.frustum = new THREE.Frustum();
    this.viewProjection = new THREE.Matrix4();
    for (const type of Object.keys(TYPE_SPECS)) this.pools[type] = new VehiclePool(scene, type);
    this.flares = new FlarePool(scene);
    this.queue = [];            // live batches: [{due, pkt}], due is monotonic
    this.tails = new Map();     // `${lane}|${dir}|${sub}` -> last spawned rec
    this.lastSub = new Map();   // `${lane}|${dir}` -> sub used last (alternate files)
    this.pendingAgg = new Map();// `${lane}|${dir}` -> accumulating burst
    this.spawned = 0;
    this.aggregatedPkts = 0;    // packets that rode inside a convoy
    this.highlight = null;      // {type:'flow'|'host'|'proto'|'dir'|'lane', key}
    this.onEvent = null;        // optional { onFailure(kind, x, z, color, meta) }
    this.shoulderX = HIGHWAY.medianWidth / 2 + LANES.length * HIGHWAY.laneWidth + HIGHWAY.shoulder * 0.55;

    // floating ×N labels over convoys
    this.labels = new LabelPool(scene);
    this.labeled = new Map();   // labelIdx -> convoy rec

    // per-lane utilization glow: bursts read as literal lane heat
    this.laneLoad = new Map();  // `${lane}|${dir}` -> decaying packet count
    this.lastLoad = new Map();
    this.glow = [];
    for (const lane of LANES) {
      for (const dirKey of ['in', 'out']) {
        const mat = new THREE.MeshBasicMaterial({
          color: LANE_REPR[lane.key], transparent: true, opacity: 0,
          depthWrite: false, blending: THREE.AdditiveBlending,
        });
        const strip = new THREE.Mesh(
          new THREE.PlaneGeometry(HIGHWAY.laneWidth - 1.4, HIGHWAY.length), mat);
        strip.rotation.x = -Math.PI / 2;
        strip.position.set(laneX[lane.key][dirKey], 0.045, 0);
        strip.raycast = () => {};
        scene.add(strip);
        this.glow.push({ key: `${lane.key}|${dirKey}`, mat });
      }
    }
  }

  prepareView(camera) {
    this.viewProjection.multiplyMatrices(camera.projectionMatrix, camera.matrixWorldInverse);
    this.frustum.setFromProjectionMatrix(this.viewProjection);
    for (const pool of Object.values(this.pools)) pool.prepareView(camera, this.frustum);
  }

  get meshes() { return [...Object.values(this.pools).map((p) => p.mesh), this.flares.mesh, this.flares.dnsMesh]; }
  get recycled() { return Object.values(this.pools).reduce((n, p) => n + p.recycled, 0); }
  activeCount() { return Object.values(this.pools).reduce((n, p) => n + p.active.size, 0); }

  /** PCAP playback path. */
  ingest(pkt) { this.schedule(pkt); }

  /** Live path: spread a batch over `spreadMs` so arrivals look continuous. */
  ingestBatch(items, spreadMs = 100) {
    const now = performance.now();
    const step = spreadMs / Math.max(items.length, 1);
    for (let i = 0; i < items.length; i++) this.queue.push({ due: now + i * step, pkt: items[i] });
  }

  /** True when a vehicle of length `len` fits at the entry of this sub-lane. */
  roomIn(laneKey, sub, len) {
    const tail = this.tails.get(`${laneKey}|${sub}`);
    if (!tail || tail.gone) return true;
    const gap = tail.arrival == null
      ? tail.z * tail.dirSign + HALF_LEN + 4
      : (this.captureTime - tail.arrival) * tail.speed;
    return gap >= (tail.len + len) / 2 + GAP_BUFFER;
  }

  schedule(pkt) {
    const lane = laneFor(pkt);
    const key = `${lane}|${pkt.dir}`;
    this.laneLoad.set(key, this.decayedLoad(key, 0) + 1);
    const agg = this.pendingAgg.get(key);
    if (agg) {
      this.addToAgg(agg, pkt); // a burst is in progress — join it
      return;
    }
    if (!this.spawnVehicle(pkt, lane)) {
      this.pendingAgg.set(key, this.newAgg(lane, pkt));
    }
  }

  newAgg(lane, pkt) {
    const agg = {
      aggregate: true, lane, dir: pkt.dir, count: 0, bytes: 0,
      tsFirst: pkt.ts, tsLast: pkt.ts, protos: {}, samples: [],
      synCount: 0, rstCount: 0, retransCount: 0, dnsErrCount: 0, finCount: 0,
    };
    this.addToAgg(agg, pkt);
    return agg;
  }

  addToAgg(agg, pkt) {
    agg.count++;
    agg.bytes += pkt.size;
    agg.tsLast = pkt.ts;
    agg.protos[pkt.proto] = (agg.protos[pkt.proto] ?? 0) + 1;
    if (pkt.retrans) agg.retransCount++;
    if (pkt.flags) {
      if (pkt.flags.includes('R')) agg.rstCount++;
      else if (pkt.flags.includes('S') && !pkt.flags.includes('A')) agg.synCount++;
      else if (pkt.flags.includes('F')) agg.finCount++;
    }
    if (pkt.dns_qr === 1 && (pkt.dns_rcode === 2 || pkt.dns_rcode === 3)) agg.dnsErrCount++;
    if (agg.samples.length < MAX_CONVOY_SAMPLES) agg.samples.push(pkt);
  }

  convoyAppearance(agg) {
    const failCount = (agg.rstCount ?? 0) + (agg.retransCount ?? 0) + (agg.dnsErrCount ?? 0);
    if (failCount > 0 && failCount >= agg.count * 0.35) {
      const suffix = agg.rstCount >= agg.retransCount && agg.rstCount >= agg.dnsErrCount ? 'RST'
        : agg.dnsErrCount >= agg.retransCount ? 'DNS!' : 'RTX';
      return { color: FAIL_RED, suffix };
    }
    if ((agg.synCount ?? 0) >= agg.count * 0.5) {
      return { color: FLAG_COLORS.S, suffix: 'SYN' };
    }
    let dominant = 'OTHER', max = 0;
    for (const [proto, n] of Object.entries(agg.protos)) {
      if (n > max) { max = n; dominant = proto; }
    }
    return { color: PROTO_COLORS[dominant] ?? PROTO_COLORS.OTHER, suffix: '' };
  }

  /** Pending bursts flush as soon as their lane has entry room again. */
  flushAggs() {
    for (const [key, agg] of this.pendingAgg) {
      const ok = agg.count === 1
        ? this.spawnVehicle(agg.samples[0], agg.lane)
        : this.spawnConvoy(agg);
      if (ok) this.pendingAgg.delete(key);
    }
  }

  /** Pick a sub-lane with room (alternating files for visual balance). */
  pickSub(laneKey, len) {
    const prefer = 1 - (this.lastSub.get(laneKey) ?? 1);
    if (this.roomIn(laneKey, prefer, len)) return prefer;
    if (this.roomIn(laneKey, 1 - prefer, len)) return 1 - prefer;
    return -1;
  }

  /** Common placement path. Returns the spawned rec, or null when full. */
  place(type, lane, dirKey, { color, beaconColor, scaleL = 1, meta }) {
    const spec = TYPE_SPECS[type];
    const len = spec.len * scaleL;
    const laneKey = `${lane}|${dirKey}`;
    const dirSign = dirKey === 'in' ? 1 : -1;
    const center = this.laneX[lane][dirKey];
    const speed = LANE_SPEED[lane];
    // Repeated visits to a packet should preserve its lateral placement.
    const jitter = this.captureTime == null ? Math.random()
      : hash01(`${laneKey}/${meta.id ?? meta.tsFirst}`);

    if (type === 'drone') {
      // airborne: altitude separation, no sub-lane bookkeeping needed —
      // same lane speed still means drones never overlap their own kind
      // longitudinally if spawned apart; altitude varies the rest
      const rec = this.pools.drone.spawn({
        x: center + (jitter - 0.5) * 2.4, dirSign, speed, color, scaleL, meta,
        len: spec.len, yBase: 3.0 + (jitter * 13 % 1) * 2.4,
      });
      this.afterSpawn(this.pools.drone, rec, lane, dirKey, -1);
      return rec;
    }

    const sub = this.pickSub(laneKey, len);
    if (sub === -1) return null;
    const rec = this.pools[type].spawn({
      x: sublaneX(center, dirKey, sub) + (jitter - 0.5) * 0.7,
      dirSign, speed, color, scaleL, meta, len: spec.len, yBase: 0,
      beaconColor,
    });
    this.tails.set(`${laneKey}|${sub}`, rec);
    this.lastSub.set(laneKey, sub);
    this.afterSpawn(this.pools[type], rec, lane, dirKey, sub);
    return rec;
  }

  afterSpawn(pool, rec, lane, dirKey, sub) {
    rec.lane = lane;
    rec.dir = dirKey;
    rec.sub = sub;
    this.spawned++;
    if (this.captureTime != null) {
      rec.arrival = this.captureTime;
      rec.bobPhase = rec.x;
    }
    if (this.highlight) pool.tint(rec.idx, this.displayColor(rec));
  }

  spawnVehicle(pkt, lane = laneFor(pkt)) {
    const type = vehicleTypeFor(pkt);
    let color = PROTO_COLORS[pkt.proto] ?? PROTO_COLORS.OTHER;
    let beaconColor;
    if (type === 'signal') {
      // whole body takes the flag color — readable at any distance:
      // amber = opening (SYN), green = accepted (SYN-ACK),
      // purple = closing (FIN), red = reset (RST)
      const flag = pkt.flags.includes('R') ? 'R' : pkt.flags.includes('F') ? 'F'
        : pkt.flags.includes('A') ? 'SA' : 'S';
      color = FLAG_COLORS[flag];
      beaconColor = 0xffffff;
    } else if (type === 'police') {
      const v6 = !!pkt.src && pkt.src.includes(':');
      const err = pkt.icmp_type != null
        && (v6 ? ICMP_ERR_V6 : ICMP_ERR_V4).has(pkt.icmp_type);
      color = err ? FAIL_RED : PROTO_COLORS.ICMP;     // error reports ride red
      beaconColor = 0xffffff;                         // tinted red/blue per frame
    } else if (pkt.dns_qr === 1 && (pkt.dns_rcode === 2 || pkt.dns_rcode === 3)) {
      color = FAIL_RED;                               // failed-lookup motorcycle
    }
    if (pkt.retrans) color = FAIL_RED;                // the same truck, twice
    let scaleL = 1;
    if (type === 'van') scaleL = Math.min(1 + pkt.size / 1200, 1.8);
    else if (type === 'truck') scaleL = Math.min(0.9 + pkt.size / 2200, 2.2);

    return this.place(type, lane, pkt.dir, { color, beaconColor, scaleL, meta: pkt });
  }

  spawnConvoy(agg) {
    const { color, suffix } = this.convoyAppearance(agg);
    // log scale: engineers think in orders of magnitude, and a linear cap
    // would make a 30-packet burst look like a 3000-packet flood
    const scaleL = Math.min(0.8 + Math.log10(1 + agg.count) * 0.85, 3.2);
    const rec = this.place('convoy', agg.lane, agg.dir, {
      color, scaleL, meta: agg,
    });
    if (rec) {
      this.aggregatedPkts += agg.count;
      if (agg.count >= 5 || suffix) {
        const borderHex = suffix ? '#' + color.toString(16).padStart(6, '0') : '#50dbef';
        const li = this.labels.acquire('×' + agg.count + (suffix ? ' ' + suffix : ''), borderHex);
        if (li >= 0) this.labeled.set(li, rec);
      }
    }
    return !!rec;
  }

  /** Roadside flare for a failed handshake; stacks per target service. */
  spawnFlare(event) {
    const syn = event.syn;
    const key = `${syn.dst}:${syn.dport}`;
    const dirSign = syn.dir === 'in' ? 1 : -1;
    const side = syn.dir === 'in' ? 1 : -1;
    const x = side * this.shoulderX;
    const z = dirSign * HALF_LEN * (0.12 + 0.76 * hash01(key));
    const color = event.kind === 'refused' ? FAIL_RED : 0xfbbf24;
    const meta = { flowEvent: event.kind, syn, rst: event.rst ?? null };
    this.flares.spawn({ at: this.captureTime, x, z, color, meta, key });
    this.onEvent?.onFailure?.(event.kind, x, z, color, meta);
  }

  /** Roadside flare for a DNS failure; stacks per name (NXDOMAIN) or server. */
  spawnDnsFlare(event) {
    const ref = event.query ?? event.resp;
    if (!ref) return;
    const key = event.kind === 'nxdomain'
      ? `dns:${event.resp?.dns_qname ?? ref.dns_qname ?? '?'}`
      : `dns:${event.kind === 'dnstimeout' ? ref.dst : ref.src}`; // server
    const dirSign = ref.dir === 'in' ? 1 : -1;
    const side = ref.dir === 'in' ? 1 : -1;
    const x = side * this.shoulderX;
    const z = dirSign * HALF_LEN * (0.12 + 0.76 * hash01(key));
    const color = event.kind === 'nxdomain' ? FAIL_RED
      : event.kind === 'servfail' ? (FAIL_RED === 0xef4444 ? 0xf43f5e : FAIL_RED) : 0xfbbf24;
    const meta = { flowEvent: event.kind, dns: true, query: event.query, resp: event.resp, syn: ref };
    this.flares.spawn({ at: this.captureTime, x, z, color, meta, key });
    this.onEvent?.onFailure?.(event.kind, x, z, color, meta);
  }

  _colorForPacket(type, pkt) {
    let color = PROTO_COLORS[pkt.proto] ?? PROTO_COLORS.OTHER;
    if (type === 'signal') {
      const flag = pkt.flags?.includes('R') ? 'R' : pkt.flags?.includes('F') ? 'F'
        : pkt.flags?.includes('A') ? 'SA' : 'S';
      color = FLAG_COLORS[flag];
    } else if (type === 'police') {
      const v6 = !!pkt.src && pkt.src.includes(':');
      const err = pkt.icmp_type != null
        && (v6 ? ICMP_ERR_V6 : ICMP_ERR_V4).has(pkt.icmp_type);
      color = err ? FAIL_RED : PROTO_COLORS.ICMP;
    } else if (pkt.dns_qr === 1 && (pkt.dns_rcode === 2 || pkt.dns_rcode === 3)) {
      color = FAIL_RED;
    }
    if (pkt.retrans) color = FAIL_RED;
    return color;
  }

  /** Re-tint all live vehicles, flares, and lane glows in place after theme switch. */
  recolorTheme() {
    for (const [type, pool] of Object.entries(this.pools)) {
      for (const rec of pool.active.values()) {
        const m = rec.meta;
        if (!m) continue;
        if (m.aggregate) {
          rec.baseColor = this.convoyAppearance(m).color;
        } else {
          rec.baseColor = this._colorForPacket(type, m);
        }
        pool.tint(rec.idx, this.displayColor(rec));
      }
    }
    for (const rec of this.flares.active.values()) {
      const kind = rec.meta?.flowEvent;
      const color = kind === 'refused' || kind === 'nxdomain' ? FAIL_RED
        : kind === 'servfail' ? (FAIL_RED === 0xef4444 ? 0xf43f5e : FAIL_RED)
        : 0xfbbf24;
      this.flares.setInstanceColor(rec, color);
    }
    for (const g of this.glow) {
      const laneKey = g.key.split('|')[0];
      g.mat.color.setHex(LANE_REPR[laneKey] ?? PROTO_COLORS.OTHER);
    }
  }

  /** Normalized inbound/outbound lane load for kinetic chevrons & portal curtains. */
  getDirectionLoad() {
    let inSum = 0, outSum = 0;
    for (const [k, v] of this.laneLoad) {
      if (k.endsWith('|in')) inSum += v;
      else outSum += v;
    }
    return { inLoad: Math.min(inSum / 55, 1.5), outLoad: Math.min(outSum / 55, 1.5) };
  }

  /** Click-to-spotlight: sel = {type:'flow'|'host'|'proto'|'dir'|'lane', key} or null.
   *  Matching vehicles keep their color, the rest of the road dims. */
  setHighlight(sel) {
    if (sel?.key === this.highlight?.key && sel?.type === this.highlight?.type) return;
    this.highlight = sel ?? null;
    for (const pool of Object.values(this.pools)) {
      for (const rec of pool.active.values()) pool.tint(rec.idx, this.displayColor(rec));
    }
  }

  displayColor(rec) {
    if (!this.highlight) return rec.baseColor;
    const m = rec.meta;
    const { type, key } = this.highlight;
    let match = false;
    if (m) {
      if (m.aggregate) {
        if (type === 'proto') match = !!m.protos?.[key];
        else if (type === 'dir') match = m.dir === key;
        else if (type === 'lane') match = m.lane === key;
        else match = m.samples.some((s) => type === 'flow' ? flowKeyOf(s) === key : s.src === key || s.dst === key);
      } else if (type === 'flow') {
        match = flowKeyOf(m) === key;
      } else if (type === 'proto') {
        match = m.proto === key;
      } else if (type === 'dir') {
        match = m.dir === key;
      } else if (type === 'lane') {
        match = laneFor(m) === key;
      } else {
        match = m.src === key || m.dst === key;
      }
    }
    return match ? rec.baseColor : dimColor(rec.baseColor);
  }

  // Synthetic history uses capture timestamps. Continue the same vehicles
  // on the monotonic live clock with their current positions and flare ages.
  resumeLive(t, now) {
    this.captureTime = null;
    for (const pool of Object.values(this.pools)) {
      for (const rec of pool.active.values()) {
        rec.arrival = null;
        rec.born = t - 0.25;
      }
    }
    for (const rec of this.flares.active.values()) {
      rec.born = t - (now - rec.born);
    }
  }

  decayedLoad(key, dt) {
    if (this.captureTime != null) {
      dt = this.captureTime - (this.lastLoad.get(key) ?? this.captureTime);
      this.lastLoad.set(key, this.captureTime);
    }
    return (this.laneLoad.get(key) ?? 0) * Math.exp(-dt / 1.5);
  }

  update(dt, t) {
    const now = performance.now();
    if (this.queue.length) {
      let i = 0;
      while (i < this.queue.length && this.queue[i].due <= now) i++;
      if (i > 0) for (const { pkt } of this.queue.splice(0, i)) this.schedule(pkt);
      if (this.queue.length > 4000) this.queue.length = 0; // backgrounded tab — drop stale spawns
    }
    if (this.captureTime == null) this.flushAggs();
    for (const pool of Object.values(this.pools)) pool.update(dt, t);
    this.flares.update(dt, t);

    // convoy count labels track their vehicles
    for (const [li, rec] of this.labeled) {
      if (rec.gone) {
        this.labels.release(li);
        this.labeled.delete(li);
      } else {
        this.labels.position(li, rec.x, 5.6, rec.z);
      }
    }

    // lane glow follows a decaying per-lane packet rate
    for (const g of this.glow) {
      const v = this.decayedLoad(g.key, dt);
      this.laneLoad.set(g.key, v);
      g.mat.opacity = Math.min(v / 60, 1) * 0.095;
    }
  }

  clear() {
    this.captureTime = null;
    this.aggregatedPkts = this.spawned = 0;
    this.queue.length = 0;
    this.tails.clear();
    this.lastSub.clear();
    this.pendingAgg.clear();
    this.highlight = null;
    for (const li of this.labeled.keys()) this.labels.release(li);
    this.labeled.clear();
    this.lastLoad.clear();
    this.laneLoad.clear();
    for (const g of this.glow) g.mat.opacity = 0;
    for (const pool of Object.values(this.pools)) pool.clear();
    this.flares.clear();
  }
}
