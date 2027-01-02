// Procedural Web Audio soundscape for Packet Highway (zero external files).
// Generates a subtle ambient expressway hum modulated by throughput plus
// pentatonic micro-sonification of live packets and muted anomaly alerts.

const SCALE = [146.83, 174.61, 196.0, 220.0, 261.63, 293.66, 349.23, 392.0, 440.0, 523.25, 587.33];

export class Soundscape {
  constructor() {
    this.ctx = null;
    this.enabled = false;
    this.master = null;
    this.humGain = null;
    this.humFilter = null;
    this.lastNote = 0;
    this.lastAlert = 0;
  }

  _ensure() {
    if (this.ctx) return true;
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return false;
    this.ctx = new AC();
    this.master = this.ctx.createGain();
    this.master.gain.value = 0.0;
    this.master.connect(this.ctx.destination);

    // Subtle soft ambient drone + filtered noise breeze
    const sub = this.ctx.createOscillator();
    sub.type = 'sine';
    sub.frequency.value = 55;
    this.humGain = this.ctx.createGain();
    this.humGain.gain.value = 0.04;
    this.humFilter = this.ctx.createBiquadFilter();
    this.humFilter.type = 'lowpass';
    this.humFilter.frequency.value = 180;
    sub.connect(this.humFilter);
    this.humFilter.connect(this.humGain);
    this.humGain.connect(this.master);
    sub.start();

    return true;
  }

  toggle() {
    if (!this.enabled) {
      if (!this._ensure()) return false;
      if (this.ctx.state === 'suspended') this.ctx.resume().catch(() => {});
      this.enabled = true;
      this.master.gain.setTargetAtTime(0.28, this.ctx.currentTime, 0.12);
    } else {
      this.enabled = false;
      if (this.master && this.ctx) {
        this.master.gain.setTargetAtTime(0.0, this.ctx.currentTime, 0.08);
      }
    }
    return this.enabled;
  }

  updateAmbient(bpsTotal, active) {
    if (!this.enabled || !this.ctx || !this.humFilter) return;
    if (!active || document.hidden) {
      this.master.gain.setTargetAtTime(0.0, this.ctx.currentTime, 0.15);
      return;
    }
    this.master.gain.setTargetAtTime(0.28, this.ctx.currentTime, 0.15);
    const load = Math.min(bpsTotal / 2e6, 1);
    this.humFilter.frequency.setTargetAtTime(140 + load * 320, this.ctx.currentTime, 0.25);
    this.humGain.gain.setTargetAtTime(0.035 + load * 0.06, this.ctx.currentTime, 0.25);
  }

  playPacket(p) {
    if (!this.enabled || !this.ctx || document.hidden || !p) return;
    const now = this.ctx.currentTime;
    if (now - this.lastNote < 0.12) return; // cap <= 8 notes/sec
    this.lastNote = now;

    const osc = this.ctx.createOscillator();
    const g = this.ctx.createGain();
    let freq = SCALE[Math.floor(Math.random() * SCALE.length)];
    let dur = 0.09;
    let vol = 0.06;

    if (p.proto === 'DNS') {
      osc.type = 'sine';
      freq = SCALE[7 + (Math.floor(Math.random() * 4))];
      dur = 0.07;
      vol = 0.055;
    } else if (p.proto === 'ICMP') {
      osc.type = 'sine';
      freq = 659.25;
      dur = 0.14;
      vol = 0.045;
    } else if (p.transport === 'UDP') {
      osc.type = 'sine';
      freq = SCALE[4 + Math.floor(Math.random() * 5)];
      dur = 0.11;
      vol = 0.04;
    } else {
      osc.type = 'triangle';
      const idx = p.size > 900 ? 1 + Math.floor(Math.random() * 3) : 3 + Math.floor(Math.random() * 5);
      freq = SCALE[idx];
      dur = p.size > 900 ? 0.14 : 0.08;
      vol = 0.05;
    }

    osc.frequency.setValueAtTime(freq, now);
    g.gain.setValueAtTime(0.0001, now);
    g.gain.exponentialRampToValueAtTime(vol, now + 0.012);
    g.gain.exponentialRampToValueAtTime(0.0001, now + dur);

    osc.connect(g);
    g.connect(this.master);
    osc.start(now);
    osc.stop(now + dur + 0.02);
  }

  playFailure(kind) {
    if (!this.enabled || !this.ctx || document.hidden) return;
    const now = this.ctx.currentTime;
    if (now - this.lastAlert < 0.28) return;
    this.lastAlert = now;

    const osc = this.ctx.createOscillator();
    const g = this.ctx.createGain();
    if (kind === 'halfopen' || kind === 'dnstimeout') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(110, now);
      osc.frequency.exponentialRampToValueAtTime(62, now + 0.18);
      g.gain.setValueAtTime(0.09, now);
      g.gain.exponentialRampToValueAtTime(0.0001, now + 0.2);
      osc.connect(g); g.connect(this.master);
      osc.start(now); osc.stop(now + 0.22);
    } else {
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(220, now);
      osc.frequency.exponentialRampToValueAtTime(140, now + 0.09);
      const filt = this.ctx.createBiquadFilter();
      filt.type = 'lowpass';
      filt.frequency.value = 650;
      g.gain.setValueAtTime(0.045, now);
      g.gain.exponentialRampToValueAtTime(0.0001, now + 0.1);
      osc.connect(filt); filt.connect(g); g.connect(this.master);
      osc.start(now); osc.stop(now + 0.12);
    }
  }
}
