import * as THREE from 'three';
import { HALF_LEN, HIGHWAY, LANES } from './config.js';

// One tile per carriageway, repeated along the span. Bake the aggregate,
// worn tire tracks, lamp pools and lane paint together to prevent z-fighting.
function asphalt(side, width) {
  const c = document.createElement('canvas');
  const n = (c.width = c.height = 1024);
  const g = c.getContext('2d');
  const unit = n / width,
    lane = unit * HIGHWAY.laneWidth;
  const outer = lane * LANES.length;
  const image = g.createImageData(n, n);
  let seed = 128;
  const rand = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296;
  const wear = new Float32Array(n);
  for (let x = 0; x < n; x++) {
    const dx = (x % (lane / 2)) / (lane / 2);
    wear[x] = Math.cos(dx * 4 * Math.PI) * 3.5 + rand() * 4;
  }
  for (let y = 0; y < n; y++) {
    const pool = Math.pow(Math.sin((2 * Math.PI * y) / n), 6);
    for (let x = 0; x < n; x++) {
      const i = 4 * (x + n * y);
      const light = pool * Math.max(0, 1 - Math.abs(x - outer + 40) / 330);
      const grain = 29 + wear[x] + (rand() - 0.5) * 21;
      image.data[i] = grain + light * 54;
      image.data[i + 1] = grain + 9 + light * 35;
      image.data[i + 2] = grain + 25 + light * 14;
      image.data[i + 3] = 255;
    }
  }
  g.putImageData(image, 0, 0);
  g.fillStyle = '#09132b80';
  g.fillRect(outer, 0, n - outer, n);
  g.fillStyle = side > 0 ? '#25cbef' : '#f253af';
  g.fillRect(outer, 0, 8, n);
  g.fillStyle = '#ffc56a';
  g.fillRect(5, 0, 4, n);
  for (let i = 1; i < LANES.length * 2; i++) {
    const x = (i * lane) / 2;
    for (let y = 0; y < n; y += n / 8) {
      g.fillStyle = i % 2 ? '#6b798c' : '#b0bfcd';
      g.fillRect(x - 1.5, y, i % 2 ? 2 : 3.5, i % 2 ? 25 : 54);
      if (i % 2 === 0) {
        g.fillStyle = '#fff2c3';
        g.fillRect(x - 2, y + 74, 4, 4);
      }
    }
  }
  g.strokeStyle = '#566480';
  g.lineWidth = 4;
  for (let y = -64; y < n; y += 64) {
    g.beginPath();
    g.moveTo(outer + 20, y);
    g.lineTo(n - 12, y + 62);
    g.stroke();
  }
  const map = new THREE.CanvasTexture(c);
  map.colorSpace = THREE.SRGBColorSpace;
  map.wrapT = THREE.RepeatWrapping;
  map.repeat.y = 12;
  map.anisotropy = 8;
  return map;
}

export function buildBridge(group, totalW) {
  const half = totalW / 2,
    mid = HIGHWAY.medianWidth / 2;
  const span = HIGHWAY.length;
  const steel = 0x425573,
    dark = 0x15213a;
  // The bridge furniture is static. Batch all beams, cables and light
  // strips in two draws regardless of the number of anchor points.
  const solid = [],
    luminous = [];
  function beam(a, b, w, d, hex, intensity = 0) {
    const from = new THREE.Vector3(...a),
      to = new THREE.Vector3(...b);
    const delta = to.clone().sub(from);
    const m = new THREE.Matrix4().compose(
      from.lerp(to, 0.5),
      new THREE.Quaternion().setFromUnitVectors(new THREE.Vector3(0, 1, 0), delta.clone().normalize()),
      new THREE.Vector3(w, delta.length(), d),
    );
    (intensity ? luminous : solid).push([m, new THREE.Color(hex).multiplyScalar(intensity || 1)]);
  }
  const along = (x, y, w, h, color, k) => beam([x, y, -HALF_LEN], [x, y, HALF_LEN], w, h, color, k);
  along(0, -1.25, totalW, 2.4, dark);
  along(0, 0.09, mid * 2, 0.4, 0x162238, 1);
  along(0, 0.32, 0.23, 0.03, steel);
  for (const s of [-1, 1]) {
    const deck = new THREE.Mesh(
      new THREE.PlaneGeometry(half - mid, span * 1.2),
      new THREE.MeshBasicMaterial({ map: asphalt(s, half - mid) }),
    );
    deck.rotation.x = -Math.PI / 2;
    if (s < 0) deck.rotation.z = Math.PI;
    deck.position.x = (s * (half + mid)) / 2;
    group.add(deck);

    const tint = s > 0 ? 0x42deff : 0xff509d;
    const x = s * (half - 0.45),
      inner = s * (mid - 0.39);
    along(x, 0.53, 0.9, 1.14, steel);
    along(x, 1.59, 0.38, 0.29, steel);
    along(x - s * 0.22, 1.62, 0.14, 0.11, tint, 2.3);
    along(inner, 0.48, 0.74, 1, dark);
    along(inner, 0.98, 0.38, 0.11, tint, 1.4);
    for (let z = -HALF_LEN + 2.5; z < HALF_LEN; z += 5) {
      beam([x, 1, z], [x, 1.6, z], 0.23, 0.25, steel);
      beam([inner + s * 0.39, 0.5, z], [inner + s * 0.39, 0.5, z + 1.45], 0.06, 0.21, tint, 2.6);
    }
    for (let i = 0; i < 20; i++) {
      const z = -HALF_LEN + ((i + 0.5) * span) / 20;
      const elbow = [x - s * 2, 13, z],
        end = [x - s * 7, 13.9, z];
      beam([x, 0, z], elbow, 0.32, 0.32, steel);
      beam(elbow, end, 0.32, 0.33, steel);
      beam(end, [x - s * 10, 13.9, z], 0.52, 0.38, dark);
      beam([x - s * 7, 13.68, z], [x - s * 10, 13.68, z], 0.24, 0.49, 0xffbc65, 6);
      beam([x - s * 7, 13.63, z], [x - s * 10, 13.63, z], 0.48, 0.15, 0xffbe6f, 5);
    }
    for (const z of [-184, 75, 240]) {
      const top = z === 240 ? 44 : 73,
        base = s * (half + 2);
      beam([base, -16, z], [base, 3, z], 8, 10, dark);
      for (const dz of [-1, 1]) {
        const start = [base, 0, z + dz * 7],
          tip = [base, top, z + dz * 1.3];
        beam(start, tip, 3.7, 3.5, steel);
        beam([base - s * 1.87, 0, start[2]], [base - s * 1.87, top, tip[2]], 0.19, 0.55, tint, 2.1);
        beam([base, top, tip[2]], [base, top + 0.48, tip[2]], 3.8, 3.6, 0xff6755, 3);
        for (let j = 0; j < 10; j++) {
          const foot = z + dz * (14 + j * (z === 240 ? 5.9 : 7.65));
          const t = 0.42 + 0.055 * j;
          beam(
            [base, top * t, THREE.MathUtils.lerp(start[2], tip[2], t)],
            [x, 1.5, foot],
            0.23,
            0.23,
            0x94a4c2,
          );
          beam([x, 1, foot], [x, 2, foot], 0.8, 0.88, tint, 1.8);
        }
      }
    }
  }
  for (const z of [-HALF_LEN - 6, HALF_LEN + 6]) {
    // Carry long vehicles over the water while they enter and leave the timeline.
    const dir = Math.sign(z);
    const end = dir * HALF_LEN;
    const mouth = end + dir * 18, back = end + dir * 48;
    beam([0, 11, mouth], [0, 11, back], totalW + 6, 3.5, dark, 1);
    beam([0, 5, back], [0, 5, back + dir], totalW, 11, 0x030818, 1);
    beam([0, 4.6, mouth], [0, 4.6, back], mid * 2, 9.4, steel);
    beam([0, 0.1, end], [0, 0.1, mouth], mid * 2, .4, dark, 1);
    beam([0, -6.55, end], [0, -6.55, end + Math.sign(z) * 55], totalW, 13, dark);
    // Quays connect the skyline to the water in the overhead and orbit views.
    beam([0, -9, dir * 353], [0, -9, dir * 606], 950, 9, dark, 1);
    beam([dir * 370, -10, -353], [dir * 370, -10, 353], 215, 8, 0x1f2b42, 1);
    beam([dir * 265, -6, -353], [dir * 265, -6, 353], 3, 1, steel);
    for (const s of [-1, 1]) {
      const x = s * (half + 1);
      beam([x, 4, mouth], [x, 4, back], 3, 11, steel);
      beam([s * mid, 10, mouth], [s * half, 10, mouth], .3, .5, s > 0 ? 0x49ddff : 0xff69c4, 1.65);
      for (let j = 0; j < LANES.length; j++) {
        const lane = s * (mid + (j + .5) * HIGHWAY.laneWidth);
        beam([lane, 9.1, mouth], [lane, 9.1, back], .24, .18, 0xffc381, 2);
      }
      beam([x, -7, z], [x, 27, z], 2.1, 2.6, steel);
      beam([x - s * 12, 26, z], [x, 15, z], 1.2, 1.4, steel);
      beam([0, 25.9, z], [x, 25.9, z], 2.7, 2.8, dark);
      beam([0, 27.28, z], [x, 27.28, z], 0.43, 2.9, s > 0 ? 0x49ddff : 0xff69c4, 2.2);
    }
    beam([0, 32, z], [0, 27, z], 16, 2, steel);
  }
  for (const batch of [solid, luminous]) {
    const mat =
      batch === solid
        ? new THREE.MeshStandardMaterial({ metalness: 0.42, roughness: 0.42 })
        : new THREE.MeshBasicMaterial();
    const mesh = new THREE.InstancedMesh(new THREE.BoxGeometry(), mat, batch.length);
    batch.forEach(([matrix, color], i) => {
      mesh.setMatrixAt(i, matrix);
      mesh.setColorAt(i, color);
    });
    group.add(mesh);
  }
}
