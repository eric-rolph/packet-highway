import { HIGHWAY, LANES } from './config.js';

// Leave room for a convoy to clear the entry as well as the slowest vehicle
// to cross the road. Older packets still contribute to the analysis.
const ROAD_SECONDS = (HIGHWAY.length + 20) / Math.min(...LANES.map(l => l.speed)) + 2;

// Replay uses capture time for admissions, timeout checks and animation.
// A seek rebuilds the analysis from the start, but only draws recent traffic.
export class Replay {
  constructor({ traffic, stats, flows, dns, sampleStatus }) {
    Object.assign(this, { traffic, stats, flows, dns, sampleStatus });
  }

  restore(pb) {
    const target = pb.t;
    pb.i = 0;
    this.last = target;
    this.advance(pb.consumeThrough(target), target);
    if (pb.atEnd) pb.playing = false;
  }

  advance(packets, target) {
    const { traffic, stats, flows, dns } = this;
    const cutoff = target - ROAD_SECONDS;
    const windowStart = Math.floor(target) - stats.windowSec + 1;
    const advanceTo = (now) => {
      // Flush waiting convoys at capture-time intervals even at 16x.
      while (traffic.pendingAgg.size && this.nextFlush <= now) {
        traffic.captureTime = this.nextFlush;
        traffic.flushAggs();
        // Ensure progress even for unusually large PCAPNG timestamps.
        this.nextFlush += Math.max(1 / 30, Math.abs(this.nextFlush) * Number.EPSILON);
      }
      // Packet timestamps are sorted. Stop each scan at the first unexpired
      // request so a late reply is handled the same at any replay speed.
      for (const event of flows.tick(now, true)) {
        if (event.at < cutoff) continue;
        traffic.captureTime = event.at;
        traffic.spawnFlare(event);
      }
      for (const event of dns.tick(now, true)) {
        const at = event.query.ts + dns.timeoutSec;
        if (at < cutoff) continue;
        traffic.captureTime = at;
        traffic.spawnDnsFlare(event);
      }
      this.sampleStatus(now);
      traffic.captureTime = now;
    };

    for (const p of packets) {
      advanceTo(p.ts);
      stats.add(p, windowStart);
      const ev = flows.add(p);
      const lookup = dns.add(p);
      if (p.ts < cutoff) continue;
      if (ev) traffic.spawnFlare(ev);
      if (lookup) traffic.spawnDnsFlare(lookup);
      if (!traffic.pendingAgg.size) this.nextFlush = p.ts + 1 / 30;
      traffic.ingest(p);
    }
    advanceTo(target);
    traffic.update(Math.max(0, target - (this.last ?? target)), target);
    this.last = target;
  }
}
