// Click-to-inspect + hover preview: raycast against the instanced vehicle meshes
// with a smart screen-space fallback so tiny DNS motorcycles and airborne drones
// are effortless to click. Floats a glowing ring under the selected vehicle.
import * as THREE from 'three';

const _proj = new THREE.Vector3();

export class Picker {
  constructor(canvas, camera, traffic, onSelect, onHover = null) {
    this.canvas = canvas;
    this.camera = camera;
    this.traffic = traffic;
    this.onSelect = onSelect;
    this.onHover = onHover;
    this.raycaster = new THREE.Raycaster();
    this.pointer = new THREE.Vector2();
    this.selected = null; // {pool, idx, rec}

    this.ring = new THREE.Mesh(
      new THREE.TorusGeometry(3.4, 0.16, 10, 36),
      new THREE.MeshBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.9 })
    );
    this.ring.rotation.x = Math.PI / 2;
    this.ring.visible = false;

    let downX = NaN, downY = NaN;
    let dragging = false;
    let lastHover = 0;

    canvas.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      downX = e.clientX; downY = e.clientY;
      dragging = true;
      this.onHover?.(null, 0, 0);
    });
    canvas.addEventListener('pointerup', (e) => {
      if (e.button !== 0 || Number.isNaN(downX)) return;
      const moved = Math.hypot(e.clientX - downX, e.clientY - downY);
      downX = downY = NaN;
      dragging = false;
      if (moved > 6) return; // it was an orbit drag
      this.pick(e.clientX, e.clientY);
    });
    canvas.addEventListener('pointerleave', () => {
      this.onHover?.(null, 0, 0);
      canvas.style.cursor = '';
    });
    canvas.addEventListener('pointermove', (e) => {
      if (!this.onHover || dragging) return;
      const now = performance.now();
      if (now - lastHover < 65) return;
      lastHover = now;
      const hit = this.hitAt(e.clientX, e.clientY);
      canvas.style.cursor = hit ? 'pointer' : '';
      this.onHover(hit?.rec?.meta ?? null, e.clientX, e.clientY);
    });
  }

  /** Raycast first, then screen-space nearest-vehicle fallback (20px tolerance). */
  hitAt(x, y) {
    const w = window.innerWidth;
    const h = window.innerHeight;
    this.pointer.set((x / w) * 2 - 1, -(y / h) * 2 + 1);
    this.raycaster.setFromCamera(this.pointer, this.camera);
    const hits = this.raycaster.intersectObjects(this.traffic.meshes, false);
    for (const hit of hits) {
      const pool = hit.object.userData.pool;
      if (!pool || hit.instanceId === undefined) continue;
      const rec = pool.active.get(hit.instanceId);
      if (rec) return { pool, idx: hit.instanceId, rec };
    }

    // Screen-space magnet fallback for small fast motorcycles & drones
    let best = null;
    let bestDist = 20;
    let bestDepth = Infinity;
    const pools = [...Object.values(this.traffic.pools), this.traffic.flares];
    for (const pool of pools) {
      for (const rec of pool.active.values()) {
        if (rec.gone) continue;
        _proj.set(rec.x, (rec.yBase || 0) + 1.0, rec.z).project(this.camera);
        if (_proj.z < 0 || _proj.z >= 1) continue;
        const sx = (_proj.x + 1) * 0.5 * w;
        const sy = (1 - _proj.y) * 0.5 * h;
        const d = Math.hypot(sx - x, sy - y);
        if (d < bestDist || (Math.abs(d - bestDist) < 3 && _proj.z < bestDepth)) {
          bestDist = d;
          bestDepth = _proj.z;
          best = { pool, idx: rec.idx, rec };
        }
      }
    }
    return best;
  }

  pick(x, y) {
    const hit = this.hitAt(x, y);
    if (hit) {
      this.selected = hit;
      this.ring.visible = true;
      this.onSelect(hit.rec.meta);
      return;
    }
    this.deselect();
  }

  deselect() {
    this.selected = null;
    this.ring.visible = false;
    this.onSelect(null);
  }

  /** Keep the ring glued to the selected vehicle; hide it once the vehicle despawns. */
  update(t) {
    if (!this.selected) return;
    const rec = this.selected.pool.active.get(this.selected.idx);
    // identity check: a pool steal can reuse this idx for a NEW vehicle —
    // don't glue the ring to a stranger
    if (!rec || rec !== this.selected.rec) {
      this.selected = null;
      this.ring.visible = false;
      return;
    }
    const y = this.selected.pool.type === 'drone' ? rec.yBase - .75 : .14;
    this.ring.position.set(rec.x, y, rec.z);
    // The torus lies in the road plane. Fit its long axis to the payload
    // so the outline stays visible even under a multi-section convoy.
    const pulse = 1 + .05 * Math.sin(t * 5);
    const width = rec.len ? 2 : 3.4 * rec.boost;
    const length = rec.len ? rec.len * .5 + .72 : 4.5 * rec.boost;
    this.ring.scale.set(width * pulse / 3.4, length * pulse / 3.4, .65);
  }
}
