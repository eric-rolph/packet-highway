// Pooled zero-allocation 3D VFX engine for Packet Highway:
//   - Luminous parabolic Conversation / Flow Arcs connecting active packets
//   - Incident Shockwave Rings on TCP resets, refusals, half-open, DNS failures & retrans
//   - Smoldering Breakdown Ember particles rising above shoulder failures
//   - Single draw-call Cyber Rain weather system wrapped around the camera
//   - Floating 3D Callout Badge for the selected vehicle / breakdown
import * as THREE from 'three';
import { FAIL_RED, HALF_LEN, PROTO_COLORS, flowKeyOf } from './config.js';

const ARC_POOL = 24;
const ARC_SEGMENTS = 28;
const SHOCK_POOL = 20;
const SPARK_COUNT = 180;
const RAIN_COUNT = 1200;

export class HighwayEffects {
  constructor(scene) {
    this.scene = scene;
    this._initFlowArcs();
    this._initShockwaves();
    this._initSparks();
    this._initRain();
    this._initCallout();
    this._tmpA = new THREE.Vector3();
    this._tmpB = new THREE.Vector3();
  }

  _initFlowArcs() {
    this.arcs = [];
    this.arcGroup = new THREE.Group();
    this.arcGroup.renderOrder = 5;
    for (let i = 0; i < ARC_POOL; i++) {
      const positions = new Float32Array((ARC_SEGMENTS + 1) * 3);
      const progress = new Float32Array(ARC_SEGMENTS + 1);
      for (let s = 0; s <= ARC_SEGMENTS; s++) progress[s] = s / ARC_SEGMENTS;
      const geo = new THREE.BufferGeometry();
      geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
      geo.setAttribute('aProg', new THREE.BufferAttribute(progress, 1));
      const mat = new THREE.ShaderMaterial({
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
        uniforms: {
          uTime: { value: 0 },
          uPhase: { value: i * 0.41 },
          uColor: { value: new THREE.Color(0x38bdf8) },
          uOpacity: { value: 0.72 },
        },
        vertexShader: `
          attribute float aProg;
          varying float vProg;
          void main() {
            vProg = aProg;
            gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.);
          }`,
        fragmentShader: `
          varying float vProg;
          uniform float uTime, uPhase, uOpacity;
          uniform vec3 uColor;
          void main() {
            float endFade = smoothstep(0., 0.08, vProg) * smoothstep(1., 0.92, vProg);
            float pulse = pow(1. - abs(fract(vProg - uTime * 0.85 - uPhase) - 0.5) * 2., 4.);
            float bright = 0.28 + 1.35 * pulse;
            gl_FragColor = vec4(uColor * bright, uOpacity * endFade * (0.35 + 0.65 * pulse));
          }`,
      });
      const line = new THREE.Line(geo, mat);
      line.visible = false;
      line.frustumCulled = false;
      line.raycast = () => {};
      this.arcGroup.add(line);
      this.arcs.push({ line, geo, mat, positions });
    }
    this.scene.add(this.arcGroup);
  }

  _writeArc(slot, ax, ay, az, bx, by, bz, lift, colorHex, opacity, t) {
    const pos = slot.positions;
    const mx = (ax + bx) * 0.5;
    const mz = (az + bz) * 0.5;
    const my = Math.max(ay, by) + lift;
    for (let s = 0; s <= ARC_SEGMENTS; s++) {
      const u = s / ARC_SEGMENTS;
      const inv = 1 - u;
      pos[s * 3]     = inv * inv * ax + 2 * inv * u * mx + u * u * bx;
      pos[s * 3 + 1] = inv * inv * ay + 2 * inv * u * my + u * u * by;
      pos[s * 3 + 2] = inv * inv * az + 2 * inv * u * mz + u * u * bz;
    }
    slot.geo.attributes.position.needsUpdate = true;
    slot.mat.uniforms.uColor.value.setHex(colorHex);
    slot.mat.uniforms.uOpacity.value = opacity;
    slot.mat.uniforms.uTime.value = t;
    slot.line.visible = true;
  }

  _initShockwaves() {
    const geo = new THREE.RingGeometry(0.75, 1.0, 36);
    geo.rotateX(-Math.PI / 2);
    this.shocks = [];
    this.shockCursor = 0;
    for (let i = 0; i < SHOCK_POOL; i++) {
      const mat = new THREE.MeshBasicMaterial({
        color: FAIL_RED,
        transparent: true,
        opacity: 0,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
        side: THREE.DoubleSide,
      });
      const mesh = new THREE.Mesh(geo, mat);
      mesh.visible = false;
      mesh.position.y = 0.16;
      mesh.raycast = () => {};
      this.scene.add(mesh);
      this.shocks.push({ mesh, mat, age: 99, maxAge: 1.15, maxScale: 16 });
    }
  }

  spawnShockwave(x, z, colorHex = FAIL_RED, maxScale = 15) {
    const s = this.shocks[this.shockCursor];
    this.shockCursor = (this.shockCursor + 1) % SHOCK_POOL;
    s.mesh.position.set(x, 0.18, z);
    s.mesh.scale.setScalar(1);
    s.mat.color.setHex(colorHex);
    s.mat.opacity = 0.85;
    s.age = 0;
    s.maxScale = maxScale;
    s.mesh.visible = true;
  }

  _initSparks() {
    const pos = new Float32Array(SPARK_COUNT * 3);
    const col = new Float32Array(SPARK_COUNT * 3);
    const data = [];
    for (let i = 0; i < SPARK_COUNT; i++) {
      pos[i * 3 + 1] = -999;
      data.push({ life: 0, maxLife: 1, vx: 0, vy: 0, vz: 0 });
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    geo.setAttribute('color', new THREE.BufferAttribute(col, 3));
    const mat = new THREE.PointsMaterial({
      size: 0.72,
      vertexColors: true,
      transparent: true,
      opacity: 0.78,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      sizeAttenuation: true,
    });
    this.sparks = new THREE.Points(geo, mat);
    this.sparks.frustumCulled = false;
    this.sparks.raycast = () => {};
    this.sparkPos = pos;
    this.sparkCol = col;
    this.sparkData = data;
    this.sparkCursor = 0;
    this.sparkAccum = 0;
    this.scene.add(this.sparks);
  }

  _emitSpark(x, y, z, colorHex) {
    const i = this.sparkCursor;
    this.sparkCursor = (this.sparkCursor + 1) % SPARK_COUNT;
    const d = this.sparkData[i];
    d.life = 0;
    d.maxLife = 0.9 + Math.random() * 1.1;
    d.vx = (Math.random() - 0.5) * 1.8;
    d.vy = 2.8 + Math.random() * 4.2;
    d.vz = (Math.random() - 0.5) * 1.8;
    this.sparkPos[i * 3] = x + (Math.random() - 0.5) * 1.4;
    this.sparkPos[i * 3 + 1] = y + 0.5;
    this.sparkPos[i * 3 + 2] = z + (Math.random() - 0.5) * 1.4;
    const c = new THREE.Color(colorHex);
    this.sparkCol[i * 3] = c.r * 1.3;
    this.sparkCol[i * 3 + 1] = c.g * 1.1;
    this.sparkCol[i * 3 + 2] = c.b * 0.9;
  }

  _initRain() {
    const pos = new Float32Array(RAIN_COUNT * 2 * 3);
    const seed = new Float32Array(RAIN_COUNT * 2);
    for (let i = 0; i < RAIN_COUNT; i++) {
      const rx = (Math.random() - 0.5) * 260;
      const ry = Math.random() * 110;
      const rz = (Math.random() - 0.5) * 260;
      const len = 2.8 + Math.random() * 2.6;
      const i0 = i * 6;
      pos[i0] = rx; pos[i0 + 1] = ry; pos[i0 + 2] = rz;
      pos[i0 + 3] = rx + 0.55; pos[i0 + 4] = ry - len; pos[i0 + 5] = rz + 0.25;
      seed[i * 2] = i * 0.017;
      seed[i * 2 + 1] = i * 0.017;
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    geo.setAttribute('aSeed', new THREE.BufferAttribute(seed, 1));
    this.rainMat = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      uniforms: {
        uTime: { value: 0 },
        uOpacity: { value: 0 },
        uCam: { value: new THREE.Vector3() },
      },
      vertexShader: `
        attribute float aSeed;
        uniform float uTime;
        uniform vec3 uCam;
        void main() {
          vec3 box = vec3(240., 105., 240.);
          vec3 p = position;
          p.y -= uTime * (68. + mod(aSeed * 19., 18.));
          p.x += uTime * 9.5;
          p = mod(p - uCam + box * 0.5, box) + uCam - box * 0.5;
          p.y = max(p.y, -10.);
          gl_Position = projectionMatrix * modelViewMatrix * vec4(p, 1.);
        }`,
      fragmentShader: `
        uniform float uOpacity;
        void main() {
          gl_FragColor = vec4(0.55, 0.78, 1.0, uOpacity);
        }`,
    });
    this.rain = new THREE.LineSegments(geo, this.rainMat);
    this.rain.visible = false;
    this.rain.frustumCulled = false;
    this.rain.raycast = () => {};
    this.scene.add(this.rain);
  }

  _initCallout() {
    this.calloutCanvas = document.createElement('canvas');
    this.calloutCanvas.width = 512;
    this.calloutCanvas.height = 96;
    this.calloutTex = new THREE.CanvasTexture(this.calloutCanvas);
    this.calloutTex.colorSpace = THREE.SRGBColorSpace;
    const mat = new THREE.SpriteMaterial({
      map: this.calloutTex,
      transparent: true,
      depthWrite: false,
      depthTest: false,
    });
    this.callout = new THREE.Sprite(mat);
    this.callout.scale.set(16, 3, 1);
    this.callout.visible = false;
    this.callout.renderOrder = 20;
    this.callout.raycast = () => {};
    this.calloutText = '';
    this.scene.add(this.callout);
  }

  _updateCallout(picker, camera) {
    const sel = picker?.selected;
    if (!sel || !sel.rec || sel.rec.gone) {
      this.callout.visible = false;
      this.calloutText = '';
      return;
    }
    const r = sel.rec;
    const m = r.meta;
    if (!m) { this.callout.visible = false; return; }

    let text = '';
    let accent = '#38bdf8';
    if (m.flowEvent) {
      if (m.dns) {
        const qn = m.resp?.dns_qname ?? m.query?.dns_qname ?? '?';
        text = `${m.flowEvent.toUpperCase()} · ${qn}`;
        accent = m.flowEvent === 'dnstimeout' ? '#fbbf24' : '#f87171';
      } else {
        text = `${m.flowEvent === 'refused' ? 'REFUSED' : 'HALF-OPEN'} · :${m.syn?.dport ?? '?'}`;
        accent = m.flowEvent === 'refused' ? '#f87171' : '#fbbf24';
      }
    } else if (m.aggregate) {
      const failCount = (m.rstCount ?? 0) + (m.retransCount ?? 0) + (m.dnsErrCount ?? 0);
      const tag = failCount > 0 && failCount >= m.count * 0.35
        ? (m.rstCount >= m.retransCount && m.rstCount >= m.dnsErrCount ? ' RST' : m.dnsErrCount >= m.retransCount ? ' DNS!' : ' RTX')
        : (m.synCount ?? 0) >= m.count * 0.5 ? ' SYN' : '';
      text = `CONVOY ×${m.count}${tag} · ${m.lane}`;
      accent = tag.includes('SYN') ? '#fbbf24' : tag ? '#f87171' : '#66e5f6';
    } else {
      const name = m.dns_qname || m.sni || m._sni;
      text = name ? `${m.proto} · ${name}` : `${m.proto} · ${m.dst}${m.dport != null ? ':' + m.dport : ''}`;
      accent = '#' + (PROTO_COLORS[m.proto] ?? 0x38bdf8).toString(16).padStart(6, '0');
    }
    if (text.length > 34) text = text.slice(0, 33) + '…';

    if (text !== this.calloutText) {
      this.calloutText = text;
      const g = this.calloutCanvas.getContext('2d');
      g.clearRect(0, 0, 512, 96);
      g.font = 'bold 26px ui-monospace, Consolas, monospace';
      const tw = Math.min(g.measureText(text).width + 44, 496);
      const x = (512 - tw) / 2;
      g.fillStyle = 'rgba(6, 16, 30, 0.9)';
      g.beginPath();
      g.roundRect(x, 18, tw, 58, 12);
      g.fill();
      g.strokeStyle = accent;
      g.lineWidth = 3;
      g.stroke();
      g.fillStyle = '#ecf4ff';
      g.textAlign = 'center';
      g.textBaseline = 'middle';
      g.fillText(text, 256, 47, 460);
      this.calloutTex.needsUpdate = true;
    }

    const yBase = (r.yBase || 0) + (m.flowEvent ? 4.2 * (r.boost || 1) : 5.4);
    this.callout.position.set(r.x, yBase, r.z);
    const dist = camera.position.distanceTo(this.callout.position);
    const s = THREE.MathUtils.clamp(dist * 0.145, 7.5, 26);
    this.callout.scale.set(s, s * (96 / 512), 1);
    this.callout.visible = true;
  }

  _updateArcs(t, traffic, picker, arcsEnabled) {
    for (const slot of this.arcs) slot.line.visible = false;
    const hl = traffic.highlight;
    const showAmbient = !!arcsEnabled;
    if (!hl && !showAmbient) return;

    // Group active vehicles strictly by true causal identity:
    //   1. TCP/UDP 4-tuple conversation (`flowKeyOf`)
    //   2. DNS transaction ID (`dns:${dns_id}`)
    const byFlow = new Map();
    const byDns = new Map();
    const recordMatch = (rec, pkt) => {
      if (!pkt || pkt.aggregate) return;
      const fk = flowKeyOf(pkt);
      if (fk) {
        let arr = byFlow.get(fk);
        if (!arr) byFlow.set(fk, arr = []);
        arr.push(rec);
      }
      if (pkt.proto === 'DNS' && pkt.dns_id != null) {
        const dk = `dns:${pkt.dns_id}`;
        let arr = byDns.get(dk);
        if (!arr) byDns.set(dk, arr = []);
        arr.push(rec);
      }
    };
    const matchesHighlight = (pkt) => {
      if (!hl) return true;
      if (!pkt) return false;
      if (hl.type === 'flow') return flowKeyOf(pkt) === hl.key;
      if (hl.type === 'host') return pkt.src === hl.key || pkt.dst === hl.key;
      if (hl.type === 'proto') return pkt.proto === hl.key;
      if (hl.type === 'dir') return pkt.dir === hl.key;
      return false;
    };

    for (const pool of Object.values(traffic.pools)) {
      for (const rec of pool.active.values()) {
        if (rec.gone || !rec.meta) continue;
        const m = rec.meta;
        if (m.aggregate) {
          for (const s of m.samples) {
            if (matchesHighlight(s)) recordMatch(rec, s);
          }
        } else if (matchesHighlight(m)) {
          recordMatch(rec, m);
        }
      }
    }

    let used = 0;
    const drawGroups = (groups, defaultColor, opacity) => {
      // Prioritize cross-median request<->response pairs first
      const pairs = [];
      for (const recs of groups.values()) {
        if (recs.length < 2) continue;
        const uniq = [...new Set(recs)].sort((a, b) => a.z - b.z);
        if (uniq.length < 2) continue;
        const cross = uniq.some((r) => r.dirSign > 0) && uniq.some((r) => r.dirSign < 0);
        pairs.push({ uniq, cross });
      }
      pairs.sort((a, b) => (b.cross ? 1 : 0) - (a.cross ? 1 : 0));
      for (const { uniq, cross } of pairs) {
        for (let i = 0; i < uniq.length - 1 && used < ARC_POOL; i++) {
          const a = uniq[i], b = uniq[i + 1];
          const span = Math.hypot(b.x - a.x, b.z - a.z);
          if (span < 3 || span > 420) continue;
          const lift = Math.min((cross ? 14 : 7) + span * 0.12, 38);
          const col = a.baseColor || defaultColor;
          this._writeArc(this.arcs[used++], a.x, (a.yBase || 0) + 1.8, a.z, b.x, (b.yBase || 0) + 1.8, b.z, lift, col, opacity, t);
        }
      }
    };

    // 1. Causal DNS transaction arcs (outbound query <-> inbound reply)
    drawGroups(byDns, 0xfacc15, hl ? 0.92 : 0.8);
    // 2. Causal TCP/UDP conversation arcs (exact same 4-tuple only!)
    drawGroups(byFlow, 0x38bdf8, hl ? 0.88 : 0.65);

    // 3. Shoulder breakdowns link strictly back to their true origin lane X
    if (showAmbient || hl?.type === 'flow' || hl?.type === 'host') {
      for (const fl of traffic.flares.active.values()) {
        if (used >= ARC_POOL) break;
        const ref = fl.meta?.syn ?? fl.meta?.query ?? fl.meta?.resp;
        if (hl && ref && !matchesHighlight(ref)) continue;
        const laneName = fl.meta?.dns ? 'DNS' : 'WEB';
        const dirKey = fl.x >= 0 ? 'in' : 'out';
        const originX = traffic.laneX?.[laneName]?.[dirKey] ?? (fl.x >= 0 ? 18 : -18);
        const col = fl.meta?.flowEvent === 'refused' || fl.meta?.flowEvent === 'nxdomain' || fl.meta?.flowEvent === 'servfail'
          ? FAIL_RED : 0xfbbf24;
        this._writeArc(this.arcs[used++], fl.x, 1.8, fl.z, originX, 1.4, fl.z, 12, col, 0.72, t);
      }
    }
  }

  update(dt, t, { traffic, camera, picker, arcsEnabled = false, rainEnabled = false, frozen = false } = {}) {
    // 1. Shockwave rings
    for (const s of this.shocks) {
      if (!s.mesh.visible) continue;
      s.age += dt;
      if (s.age >= s.maxAge) { s.mesh.visible = false; continue; }
      const p = s.age / s.maxAge;
      const ease = 1 - Math.pow(1 - p, 3);
      s.mesh.scale.setScalar(1 + ease * s.maxScale);
      s.mat.opacity = (1 - p) * 0.85;
    }

    // 2. Shoulder breakdown embers
    const flareCount = traffic?.flares?.active?.size ?? 0;
    if (flareCount > 0 && !frozen) {
      this.sparkAccum += dt * Math.min(flareCount * 9, 45);
      const flares = [...traffic.flares.active.values()];
      while (this.sparkAccum >= 1) {
        this.sparkAccum -= 1;
        const fl = flares[Math.floor(Math.random() * flares.length)];
        const c = fl.meta?.flowEvent === 'refused' || fl.meta?.flowEvent === 'nxdomain' || fl.meta?.flowEvent === 'servfail'
          ? FAIL_RED : 0xfbbf24;
        this._emitSpark(fl.x, 1.0, fl.z, c);
      }
    }
    let anySpark = false;
    for (let i = 0; i < SPARK_COUNT; i++) {
      const d = this.sparkData[i];
      if (d.life >= d.maxLife) {
        this.sparkPos[i * 3 + 1] = -999;
        continue;
      }
      anySpark = true;
      d.life += dt;
      this.sparkPos[i * 3] += d.vx * dt;
      this.sparkPos[i * 3 + 1] += d.vy * dt;
      this.sparkPos[i * 3 + 2] += d.vz * dt;
      d.vy *= Math.exp(-0.55 * dt);
      const fade = 1 - d.life / d.maxLife;
      this.sparkCol[i * 3] *= 0.985 + 0.015 * fade;
      this.sparkCol[i * 3 + 1] *= 0.97 + 0.02 * fade;
      this.sparkCol[i * 3 + 2] *= 0.95;
    }
    if (anySpark || flareCount > 0) {
      this.sparks.geometry.attributes.position.needsUpdate = true;
      this.sparks.geometry.attributes.color.needsUpdate = true;
    }

    // 3. Rain weather
    const targetRain = rainEnabled ? 0.34 : 0;
    const curRain = this.rainMat.uniforms.uOpacity.value;
    const nextRain = curRain + (targetRain - curRain) * Math.min(1, dt * 4);
    this.rainMat.uniforms.uOpacity.value = nextRain;
    this.rain.visible = nextRain > 0.008;
    if (this.rain.visible) {
      if (!frozen) this.rainMat.uniforms.uTime.value = t;
      this.rainMat.uniforms.uCam.value.copy(camera.position);
    }

    // 4. Flow arcs
    this._updateArcs(t, traffic, picker, arcsEnabled);

    // 5. Selected callout badge
    this._updateCallout(picker, camera);
  }

  clear() {
    for (const s of this.shocks) { s.mesh.visible = false; s.age = 99; }
    for (const a of this.arcs) a.line.visible = false;
    for (let i = 0; i < SPARK_COUNT; i++) {
      this.sparkData[i].life = 99;
      this.sparkPos[i * 3 + 1] = -999;
    }
    this.sparks.geometry.attributes.position.needsUpdate = true;
    this.callout.visible = false;
    this.calloutText = '';
  }
}
