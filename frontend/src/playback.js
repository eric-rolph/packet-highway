// PCAP timeline playback engine: play / pause / scrub / variable speed.
// Owns a virtual clock `t` in capture-time seconds; tick() returns the
// packets whose timestamps were crossed since the last frame.

export class Playback {
  constructor() {
    this.packets = [];
    this.meta = null;
    this.t = 0;
    this.i = 0;
    this.playing = false;
    this.speed = 1;
  }

  load(data) {
    this.packets = data.packets;
    this.meta = data.meta;
    this.t = this.meta.start;
    this.i = 0;
    this.playing = false;
  }

  get loaded() { return !!this.meta; }
  get progress() {
    if (!this.meta) return 0;
    if (this.atEnd) return 1;
    return (this.t - this.meta.start) / (this.meta.end - this.meta.start);
  }
  get atEnd() { return this.meta && this.t >= this.meta.end; }

  seekFrac(frac) {
    if (!this.meta) return;
    const clamped = Number.isFinite(frac) ? Math.min(Math.max(frac, 0), 1) : 0;
    this.seek(clamped === 1 ? this.meta.end : this.meta.start + clamped * (this.meta.end - this.meta.start));
  }

  seek(t) {
    this.t = Math.min(Math.max(t, this.meta.start), this.meta.end);
    // binary search: first packet with ts >= t
    let lo = 0, hi = this.packets.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.packets[mid].ts < this.t) lo = mid + 1;
      else hi = mid;
    }
    this.i = lo;
  }

  // Include every packet at the requested instant, even with duplicate timestamps.
  consumeThrough(t) {
    const from = this.i;
    while (this.i < this.packets.length && this.packets[this.i].ts <= t) this.i++;
    return this.packets.slice(from, this.i);
  }

  /** Advance by dt wall-seconds; returns packets crossed. */
  tick(dt) {
    if (!this.playing || !this.meta) return [];
    this.t += dt * this.speed;
    if (this.t >= this.meta.end) {
      this.t = this.meta.end;
      this.playing = false;
    }
    return this.consumeThrough(this.t);
  }
}
