// Vehicle meshes & object pooling.
//
// Each type has two levels of detail and one shared contact-light layer.
// The instance slots ARE the object pool: spawn() pops a free slot
// index and writes its matrix; release() zero-scales it and returns the index
// to the free list. Nothing is allocated per packet.
//
// IMPORTANT (raycasting): three.js computes an InstancedMesh boundingSphere
// once and never refreshes it as instances move — with all slots parked at
// spawn time that sphere is degenerate and every click-ray misses. We assign
// a fixed sphere covering the whole highway instead.
import * as THREE from 'three';
import { buildVehicle } from './fleet.js';
import { vehicleMaterial } from './vehicleMaterial.js';
import { HALF_LEN, TYPE_SPECS } from './config.js';

const _dummy = new THREE.Object3D();
const _color = new THREE.Color();
const POLICE_RED = new THREE.Color(0xef4444);
const POLICE_BLUE = new THREE.Color(0x3b82f6);

// One ground quad follows each body. Derive the lamp positions from the
// stretched wheelbase, keeping the light throw constant across payloads.
function contactLights(body, type, spec) {
  const material = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, premultipliedAlpha: true,
    uniforms: {
      halfLength: { value: spec.len / 2 },
      halfWidth: { value: type === 'motorcycle' ? .44 : type === 'cart' ? .76 : 1.14 },
      light: { value: type === 'drone' ? 0 : 1 },
    },
    vertexShader: `
      uniform float halfLength;
      varying vec3 road;
      void main() {
        float size = length(instanceMatrix[0].xyz);
        // Plane +Y maps to road -Z so the top face stays visible.
        float endZ = halfLength * length(instanceMatrix[2].xyz);
        vec2 p = vec2(position.x*7.*size, -position.y*(endZ*2.+10.*size)+2.*size);
        road = vec3(p,endZ);
        vec3 world = instanceMatrix[3].xyz + sign(instanceMatrix[0].x)*vec3(p.x,0.,p.y);
        world.y = .065;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(world,1.);
      }`,
    fragmentShader: `
      uniform float halfWidth, light;
      varying vec3 road;
      void main() {
        float x = abs(road.x), front = road.y-road.z, back = -road.y-road.z;
        vec2 offset = max(vec2(x-halfWidth,abs(road.y)-road.z+.22),0.);
        float shadow = .87*(1.-smoothstep(0.,.77,length(offset)));
        float dx = abs(x-halfWidth*.61);
        float beam = smoothstep(-.2,.27,front)*(1.-smoothstep(.0,6.85,front));
        beam *= 1.-smoothstep(.0,.64+max(front,0.)*.35,dx);
        float tail = 1.-smoothstep(0.,1.,length(vec2(dx/.7,back*.45)));
        gl_FragColor = vec4(light*(vec3(.095,.18,.28)*beam + vec3(.18,.009,.007)*tail),shadow);
      }`,
  });
  const mesh = new THREE.InstancedMesh(new THREE.PlaneGeometry(), material, spec.cap);
  mesh.instanceMatrix = body.instanceMatrix;
  mesh.frustumCulled = false;
  mesh.renderOrder = 2;
  mesh.raycast = () => {};
  return mesh;
}

function parkMatrix() {
  _dummy.position.set(0, -1000, 0);
  _dummy.rotation.set(0, 0, 0);
  _dummy.scale.setScalar(0.0001);
  _dummy.updateMatrix();
  return _dummy.matrix;
}

function renderBatch(geometry, material, cap) {
  const batch = new THREE.InstancedMesh(geometry, material, cap);
  batch.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
  batch.setColorAt(0, _color);
  batch.instanceColor.setUsage(THREE.DynamicDrawUsage);
  batch.frustumCulled = false;
  batch.count = 0;
  return batch;
}

const bounds = new THREE.Sphere();

export class VehiclePool {
  constructor(scene, type) {
    const spec = TYPE_SPECS[type];
    this.type = type;
    this.cap = spec.cap;
    this.hasBeacon = type === 'police' || type === 'signal';

    this.mesh = new THREE.InstancedMesh(buildVehicle(type), vehicleMaterial(), this.cap);
    this.mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    this.mesh.frustumCulled = false;
    this.mesh.userData.pool = this;
    // Fixed bounding sphere covering the road — see header comment.
    this.mesh.boundingSphere = new THREE.Sphere(new THREE.Vector3(0, 2, 0), HALF_LEN + 120);
    for (let i = 0; i < this.cap; i++) {
      this.mesh.setMatrixAt(i, parkMatrix());
      this.mesh.setColorAt(i, _color.set(0xffffff));
    }
    // Keep stable slot IDs on the pick mesh. Compact only the two render
    // batches, so orbiting across a detail boundary never changes selection.
    this.near = renderBatch(this.mesh.geometry, this.mesh.material, this.cap);
    this.far = renderBatch(buildVehicle(type, true), this.mesh.material, this.cap);
    scene.add(this.near, this.far);

    this.contact = contactLights(this.mesh, type, spec);
    scene.add(this.contact);

    this.beacons = null;
    if (this.hasBeacon) {
      this.beaconMat = new THREE.MeshBasicMaterial({ transparent: true, opacity: 1 });
      this.beacons = new THREE.InstancedMesh(new THREE.BoxGeometry(1.21, .143, .283), this.beaconMat, this.cap);
      this.beacons.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
      this.beacons.frustumCulled = false;
      this.beacons.raycast = () => {};            // clicks go to the car body
      for (let i = 0; i < this.cap; i++) {
        this.beacons.setMatrixAt(i, parkMatrix());
        this.beacons.setColorAt(i, _color.set(0xffffff));
      }
      scene.add(this.beacons);
    }

    this.mesh.count = this.contact.count = 0;
    if (this.beacons) this.beacons.count = 0;
    this.free = [];
    for (let i = this.cap - 1; i >= 0; i--) this.free.push(i);
    this.active = new Map(); // idx -> record (insertion order = age)
    this.recycled = 0;
  }

  /** opts: {x, speed, dirSign, color, scaleL, len, yBase, meta, beaconColor}
   *  speed is EXACT (lane speed) — same-lane vehicles must never differ,
   *  which is what makes collisions geometrically impossible. */
  spawn(opts) {
    let idx = this.free.pop();
    if (idx === undefined) {
      const oldest = this.active.keys().next().value;
      this.release(oldest);
      idx = this.free.pop();
      this.recycled++;
    }
    const rec = {
      idx,
      x: opts.x,
      dirSign: opts.dirSign,
      z: -opts.dirSign * (HALF_LEN + 4),
      speed: opts.speed,
      scaleL: opts.scaleL ?? 1,
      len: (opts.len ?? 4) * (opts.scaleL ?? 1),
      yBase: opts.yBase ?? 0,
      bobPhase: Math.random() * Math.PI * 2,
      born: -1, // set on first update; drives the spawn scale-in
      gone: false,
      baseColor: opts.color,
      meta: opts.meta,
    };
    this.active.set(idx, rec);
    this.mesh.count = Math.max(this.mesh.count, idx + 1);
    this.mesh.setColorAt(idx, _color.set(opts.color));
    this.mesh.instanceColor.needsUpdate = true;
    if (this.beacons) {
      this.beacons.setColorAt(idx, _color.set(opts.beaconColor ?? 0xffffff));
      this.beacons.instanceColor.needsUpdate = true;
    }
    return rec;
  }

  release(idx) {
    const rec = this.active.get(idx);
    if (!rec) return;
    rec.gone = true; // sub-lane queues compact lazily
    this.active.delete(idx);
    while (this.mesh.count && !this.active.has(this.mesh.count - 1)) this.mesh.count--;
    this.mesh.setMatrixAt(idx, parkMatrix());
    if (this.beacons) this.beacons.setMatrixAt(idx, parkMatrix());
    this.free.push(idx);
  }

  prepareView(camera, frustum) {
    this.near.count = this.far.count = 0;
    for (const rec of this.active.values()) {
      bounds.center.set(rec.x, rec.yBase + 1, rec.z);
      bounds.radius = rec.len / 2 + 1.65;
      if (!frustum.intersectsSphere(bounds)) continue;
      const distance = camera.position.distanceTo(bounds.center) - bounds.radius;
      const batch = distance < 95 ? this.near : this.far;
      batch.instanceMatrix.copyAt(batch.count, this.mesh.instanceMatrix, rec.idx);
      batch.instanceColor.copyAt(batch.count, this.mesh.instanceColor, rec.idx);
      batch.count++;
    }
    for (const batch of [this.near, this.far]) {
      if (batch.count) batch.instanceMatrix.needsUpdate = batch.instanceColor.needsUpdate = true;
    }
  }

  /** Re-apply an instance's display color (flow highlighting). */
  tint(idx, colorInt) {
    this.mesh.setColorAt(idx, _color.set(colorInt));
    this.mesh.instanceColor.needsUpdate = true;
  }

  update(dt, t) {
    const done = [];
    const droneY = this.type === 'drone';
    for (const rec of this.active.values()) {
      if (rec.arrival != null) {
        rec.z = rec.dirSign * (rec.speed * (t - rec.arrival) - HALF_LEN - 4);
      } else rec.z += rec.dirSign * rec.speed * dt;
      // cull only past the EXIT gate (z grows toward travel direction)
      if (rec.z * rec.dirSign > HALF_LEN + 16) { done.push(rec.idx); continue; }
      if (rec.born < 0) rec.born = t;
      const ramp = rec.arrival != null ? 1 : Math.min((t - rec.born) / 0.25, 1);
      const grow = ramp * (2 - ramp); // ease-out scale-in at the gate
      const y = droneY ? rec.yBase + Math.sin(t * 3 + rec.bobPhase) * 0.45 : 0;
      _dummy.position.set(rec.x, y, rec.z);
      _dummy.rotation.set(0, rec.dirSign > 0 ? 0 : Math.PI, 0);
      _dummy.scale.set(grow, grow, rec.scaleL * grow);
      _dummy.updateMatrix();
      this.mesh.setMatrixAt(rec.idx, _dummy.matrix);
      if (this.beacons) {
        _dummy.position.y = y + 1.706 * grow;
        _dummy.position.z -= .14 * rec.dirSign * grow;
        _dummy.scale.set(grow, grow, grow);
        _dummy.updateMatrix();
        this.beacons.setMatrixAt(rec.idx, _dummy.matrix);
      }
    }
    for (const idx of done) this.release(idx);
    this.mesh.instanceMatrix.needsUpdate = true;
    this.contact.count = this.mesh.count;
    if (this.beacons) {
      this.beacons.count = this.mesh.count;
      this.beacons.instanceMatrix.needsUpdate = true;
      this.beaconMat.opacity = 0.69 + 0.31 * Math.abs(Math.sin(t * 9));
      // police: whole bar alternates red/blue; signal cars: per-instance flag color
      if (this.type === 'police') {
        this.beaconMat.color.copy(Math.floor(t * 4) % 2 ? POLICE_RED : POLICE_BLUE);
      }
    }
  }

  clear() {
    for (const idx of [...this.active.keys()]) this.release(idx);
    this.mesh.instanceMatrix.needsUpdate = true;
    this.contact.count = this.mesh.count;
    if (this.beacons) {
      this.beacons.count = 0;
      this.beacons.instanceMatrix.needsUpdate = true;
    }
    this.near.count = this.far.count = 0;
    this.recycled = 0;
  }
}

/** Floating "×N" count labels for convoys — a small pool of canvas sprites. */
export class LabelPool {
  constructor(scene, cap = 24) {
    this.entries = [];
    this.inView = [];
    this.free = [];
    for (let i = 0; i < cap; i++) {
      const canvas = document.createElement('canvas');
      canvas.width = 128; canvas.height = 64;
      const tex = new THREE.CanvasTexture(canvas);
      const spr = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, transparent: true, depthWrite: false }));
      spr.scale.set(5.9, 2.95, 1);
      spr.visible = false;
      scene.add(spr);
      this.entries.push({ spr, canvas, tex, screen: new THREE.Vector3() });
      this.free.push(i);
    }
  }

  acquire(text) {
    const idx = this.free.pop();
    if (idx === undefined) return -1;
    const { canvas, tex, spr } = this.entries[idx];
    const g = canvas.getContext('2d');
    g.clearRect(0, 0, 128, 64);
    g.font = 'bold 40px ui-monospace, monospace';
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    g.fillStyle = '#061425';
    g.fillRect(3, 4, 122, 55);
    g.strokeStyle = '#50dbef';
    g.lineWidth = 3;
    g.strokeRect(3, 4, 122, 55);
    g.fillStyle = '#e2e8f0';
    g.fillText(text, 64, 32, 112);
    tex.colorSpace = THREE.SRGBColorSpace;
    tex.needsUpdate = true;
    spr.visible = true;
    return idx;
  }

  // Re-evaluate even on a frozen road. A camera move changes which
  // counts fit without obscuring the nearest vehicle's label.
  layout(camera, labeled, height) {
    if (!labeled.size) return;
    const items = this.inView;
    items.length = 0;
    const focal = height * camera.projectionMatrix.elements[5] / 2;
    for (const idx of labeled.keys()) {
      const entry = this.entries[idx];
      const { spr, screen } = entry;
      spr.visible = false;
      screen.copy(spr.position).applyMatrix4(camera.matrixWorldInverse);
      const pixels = focal / -screen.z;
      if (pixels * 5.9 < 18) continue;
      screen.applyMatrix4(camera.projectionMatrix);
      if (Math.abs(screen.x) > 1 || Math.abs(screen.y) > 1 || Math.abs(screen.z) > 1) continue;
      screen.x *= height * camera.aspect / 2;
      screen.y *= height / 2;
      entry.width = THREE.MathUtils.clamp(5.9 * pixels, 32, 68);
      const scale = entry.width / pixels;
      spr.scale.set(scale, scale / 2, 1);
      items.push(entry);
    }
    items.sort((a, b) => a.screen.z - b.screen.z);
    for (let i = 0; i < items.length; i++) {
      const a = items[i];
      a.spr.visible = true;
      for (let j = 0; j < i; j++) {
        const b = items[j];
        if (!b.spr.visible) continue;
        const gap = (a.width + b.width) / 2 + 4;
        if (Math.abs(a.screen.x - b.screen.x) < gap && Math.abs(a.screen.y - b.screen.y) < gap / 2) {
          a.spr.visible = false;
          break;
        }
      }
    }
  }

  position(idx, x, y, z) {
    if (idx >= 0) this.entries[idx].spr.position.set(x, y, z);
  }

  release(idx) {
    if (idx < 0) return;
    this.entries[idx].spr.visible = false;
    this.free.push(idx);
  }
}

// A broken-down car pulled onto the shoulder, hazards blinking — the road
// metaphor for "this connection/lookup failed here". Tilted and angled so it
// reads as a wreck, not traffic; the whole body takes the failure tint.
function buildWreck() {
  const g = buildVehicle('sedan');
  g.rotateZ(0.15);   // sagging onto the shoulder
  g.rotateY(0.55);   // pulled over at an angle
  g.scale(1.4, 1.4, 1.4);
  g.translate(0, .18, 0);
  return g;
}

/**
 * Roadside breakdowns for failed TCP handshakes / DNS lookups: amber =
 * unanswered, red = refused/NXDOMAIN. Clickable like vehicles — exposes the
 * same {userData.pool, active} shape the Picker expects.
 */
export class FlarePool {
  constructor(scene, cap = 64) {
    this.type = 'flare';
    this.cap = cap;
    const geo = buildWreck();
    this.mat = vehicleMaterial();
    this.mat.transparent = true;
    this.mesh = new THREE.InstancedMesh(geo, this.mat, cap);
    this.mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    this.mesh.frustumCulled = false;
    this.mesh.userData.pool = this;
    this.mesh.boundingSphere = new THREE.Sphere(new THREE.Vector3(0, 2, 0), HALF_LEN + 120);
    for (let i = 0; i < cap; i++) {
      this.mesh.setMatrixAt(i, parkMatrix());
      this.mesh.setColorAt(i, _color.set(0xffffff));
    }
    scene.add(this.mesh);
    this.mesh.count = 0;
    this.free = [];
    for (let i = cap - 1; i >= 0; i--) this.free.push(i);
    this.active = new Map();
    this.byKey = new Map(); // target key -> rec (failures stack per target)
    this.ttl = 9; // seconds a flare stays on the shoulder
  }

  /** Repeated failures against the same target GROW one flare (a dead
   *  service = one tall stack; a port scan = a strip of stacks) instead of
   *  sprinkling indistinguishable blinks at random positions. */
  spawn({ x, z, color, meta, key, at }) {
    if (key) {
      const existing = this.byKey.get(key);
      if (existing && at != null && at - existing.born > this.ttl) this.release(existing.idx);
      if (existing && this.active.has(existing.idx)) {
        const m = existing.meta;
        m.attempts = (m.attempts ?? 1) + 1;
        Object.assign(m, meta);
        existing.refresh = at == null;
        if (at != null) existing.born = at;
        existing.boost = Math.min(1 + Math.log2(m.attempts) * 0.35, 2.4);
        this.mesh.setColorAt(existing.idx, _color.set(color));
        this.mesh.instanceColor.needsUpdate = true;
        return;
      }
    }
    let idx = this.free.pop();
    if (idx === undefined) {
      const oldest = this.active.keys().next().value;
      this.release(oldest);
      idx = this.free.pop();
    }
    meta.attempts = meta.attempts ?? 1;
    const rec = { idx, x, z, yBase: 0, born: at ?? -1, replay: at != null, boost: 1, refresh: false, key, meta };
    this.active.set(idx, rec);
    this.mesh.count = Math.max(this.mesh.count, idx + 1);
    if (key) this.byKey.set(key, rec);
    this.mesh.setColorAt(idx, _color.set(color));
    this.mesh.instanceColor.needsUpdate = true;
  }

  release(idx) {
    const rec = this.active.get(idx);
    if (!rec) return;
    this.active.delete(idx);
    while (this.mesh.count && !this.active.has(this.mesh.count - 1)) this.mesh.count--;
    if (rec.key && this.byKey.get(rec.key) === rec) this.byKey.delete(rec.key);
    this.mesh.setMatrixAt(idx, parkMatrix());
    this.free.push(idx);
  }

  update(dt, t) {
    const done = [];
    for (const rec of this.active.values()) {
      if ((!rec.replay && rec.born < 0) || rec.refresh) { rec.born = t; rec.refresh = false; }
      const age = t - rec.born;
      if (age > this.ttl) { done.push(rec.idx); continue; }
      const fade = age > this.ttl - 2 ? (this.ttl - age) / 2 : 1;
      const ramp = rec.replay ? 1 : Math.min(age / 0.3, 1);
      const s = ramp * (2 - ramp) * fade * rec.boost;
      _dummy.position.set(rec.x, 0, rec.z);
      _dummy.rotation.set(0, 0, 0);
      _dummy.scale.set(s, s, s);
      _dummy.updateMatrix();
      this.mesh.setMatrixAt(rec.idx, _dummy.matrix);
    }
    for (const idx of done) this.release(idx);
    this.mesh.instanceMatrix.needsUpdate = true;
    this.mat.opacity = 0.45 + 0.55 * Math.abs(Math.sin(t * 5)); // hazard blink
  }

  clear() {
    for (const idx of [...this.active.keys()]) this.release(idx);
    this.mesh.instanceMatrix.needsUpdate = true;
  }
}
