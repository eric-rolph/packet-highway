// Local coordinates are metres, +Z forward, Y up. A section is
// [z, half width, sill, crown, taper at the roof, optional lateral offset].
import * as THREE from 'three';
import { mergeGeometries } from 'three/addons/utils/BufferGeometryUtils.js';

// Linear tint weight, roughness and emitted light follow the sRGB base color.
export const PAINT = [0xffffff, 1, 0.265, 0.042];
export const SHADE = [0x8d9ba8, 1, 0.34, 0.045];
export const GLASS = [0x0c1a2b, 0, 0.095, 0.08];
export const RUBBER = [0x151721, 0, 0.83, 0];
export const TRIM = [0x242d3a, 0, 0.47, 0.02];
export const CHROME = [0xbacbd1, 0, 0.19, 0];
export const STEEL = [0x788595, 0, 0.39, 0];
export const LED = [0xcdecff, 0, 0.26, 1.72];
export const RED = [0xff2518, 0, 0.24, 1.91];
export const AMBER = [0xff961e, 0, 0.28, 2.1];
// The third surface component selects how the shader interprets the first two.
export const PANEL = {
  head: -10,
  tail: -11,
  grille: -12,
  radiator: -13,
  tank: -14,
  trailer: -15,
  doors: -16,
  tread: -17,
  plate: -18,
  vents: -19,
  rotor: -20,
  helmet: -21,
  leathers: -22,
  engine: -23,
  fairing: -24,
  cartGlass: -25,
  patrol: -26,
};
export const SIDES = [-1, 1];

// Length variation is confined to the space between two fixed anchor groups.
// Rigid details use a single number. Unanchored parts stretch uniformly.
export const join = (at, rear, front) => (z) => (z < at ? rear : front);

function power(x, exponent) {
  return Math.sign(x) * Math.abs(x) ** exponent;
}

// Superellipses range from a circular pressure vessel (1) to a softly
// radiused sill (.35). Adjacent sections share normals, end caps do not.
function loft(rows, exponent, steps) {
  const positions = [],
    indices = [];
  rows.forEach(([z, w, low, high, taper = 0, x = 0], i) => {
    for (let j = 0; j < steps; j++) {
      const angle = (j * 2 * Math.PI) / steps;
      const t = 0.5 + 0.5 * power(Math.sin(angle), exponent);
      positions.push(x + (w - taper * t) * power(Math.cos(angle), exponent), low + (high - low) * t, z);
      if (i === 0) continue;
      const a = (i - 1) * steps + j,
        b = (i - 1) * steps + ((j + 1) % steps);
      indices.push(a, b, b + steps, a, b + steps, a + steps);
    }
  });
  for (const end of [0, 1]) {
    const start = end * (rows.length - 1) * steps * 3;
    const n = positions.length / 3;
    positions.push(...positions.slice(start, start + steps * 3));
    for (let j = 1; j < steps - 1; j++) {
      if (end) indices.push(n, n + j, n + j + 1);
      else indices.push(n, n + j + 1, n + j);
    }
  }
  const geometry = new THREE.BufferGeometry();
  geometry.setIndex(indices);
  geometry.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
  geometry.computeVertexNormals();
  return geometry;
}

export function workshop(distant) {
  const parts = [];
  function add(g, [hex, tint, roughness, light], anchor, detail) {
    const pos = g.attributes.position;
    const color = new THREE.Color(hex);
    const colors = new Float32Array(pos.count * 3),
      finish = new Float32Array(pos.count * 4);
    const surface = new Float32Array(pos.count * 3);
    for (let i = 0; i < pos.count; i++) {
      const z = pos.getZ(i);
      const fixed = typeof anchor === 'function' ? anchor(z) : anchor;
      color.toArray(colors, i * 3);
      finish.set([tint, roughness, light, fixed == null ? 0 : z - fixed], i * 4);
      // Positive Z marks a wheel face. Negative Z selects the cab profile.
      if (detail?.r) {
        surface.set([(z - detail.z) / detail.r, (pos.getY(i) - detail.r) / detail.r, 1 / detail.r], i * 3);
      } else if (detail?.tag === PANEL.rotor) {
        surface.set([detail.x, detail.z, PANEL.rotor], i * 3);
      } else if (detail?.tag) {
        const uv = g.attributes.uv;
        const coords = uv ? [uv.getX(i), uv.getY(i)] : [z - detail.start, pos.getY(i)];
        surface.set([...coords, detail.tag], i * 3);
      } else if (detail?.canopy) {
        surface.set([pos.getX(i), z, (detail.hatch ? -6 : -3) - pos.getY(i)], i * 3);
      } else if (detail?.nose) {
        surface.set([pos.getY(i), detail.nose - z, detail.van ? -1 : -2], i * 3);
      }
    }
    g.setAttribute('color', new THREE.BufferAttribute(colors, 3));
    g.setAttribute('finish', new THREE.BufferAttribute(finish, 4));
    g.setAttribute('surface', new THREE.BufferAttribute(surface, 3));
    g.deleteAttribute('uv');
    parts.push(g);
  }
  function canopy(rows, hatch) {
    add(loft(rows, 0.495, distant ? 12 : 48), PAINT, null, { canopy: true, hatch });
  }
  function cab(rows, anchor, nose, van) {
    add(loft(rows, 0.39, distant ? 12 : 48), PAINT, anchor, { nose, van });
  }
  function body(f, rows, anchor, exponent = 0.46, steps = 20, tag, start = rows[0][0]) {
    if (distant && f === CHROME) return;
    add(loft(rows, exponent, distant ? 8 : steps), f, anchor, { tag, start });
  }
  // Vertical strips wrap around each curved nose or tail. Rows specify
  // x, centre height, depth and half-height, from the inner edge outward.
  function panel(tag, side, rows, anchor) {
    const rear = tag === PANEL.tail || tag === PANEL.plate;
    const positions = [],
      uv = [],
      indices = [];
    rows.forEach(([x, y, z, h], i) => {
      const u =
        tag === PANEL.grille || tag === PANEL.radiator
          ? (x - rows[0][0]) / (rows.at(-1)[0] - rows[0][0])
          : i / (rows.length - 1);
      positions.push(side * x, y + h, z, side * x, y - h, z);
      uv.push(u, 0, u, 1);
      const j = 2 * i;
      if (j === 0) return;
      if (side > 0 !== rear) indices.push(j - 2, j - 1, j, j, j - 1, j + 1);
      else indices.push(j - 2, j, j - 1, j, j + 1, j - 1);
    });
    const g = new THREE.BufferGeometry();
    g.setIndex(indices);
    g.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
    g.setAttribute('uv', new THREE.Float32BufferAttribute(uv, 2));
    g.computeVertexNormals();
    const base = tag === PANEL.head ? LED : tag === PANEL.tail ? RED : TRIM;
    add(g, base, anchor, { tag });
    if (distant || tag === PANEL.plate || tag === PANEL.vents) return;
    // Back the outer edge of each lens with a recessed rubber housing.
    const depth = rear ? 1 : -1;
    const backing = [];
    for (const [x, y, z, h] of rows) {
      const dx = Math.sign(x) * Math.min(0.034, Math.abs(x) * 0.13);
      backing.push(
        side * x,
        y + h + 0.004,
        z + depth * 0.002,
        side * x,
        y - h - 0.004,
        z + depth * 0.002,
        side * (x - dx),
        y + h * 0.68,
        z + depth * 0.121,
        side * (x - dx),
        y - h * 0.68,
        z + depth * 0.121,
      );
    }
    const faces = [];
    for (let i = 4; i < backing.length / 3; i += 4) {
      for (const [a, b] of [
        [0, 1],
        [2, 0],
        [1, 3],
      ]) {
        faces.push(i + a - 4, i + b - 4, i + a, i + a, i + b - 4, i + b);
      }
    }
    if (side < 0 !== rear) faces.reverse();
    const shell = new THREE.BufferGeometry();
    shell.setIndex(faces);
    shell.setAttribute('position', new THREE.Float32BufferAttribute(backing, 3));
    shell.computeVertexNormals();
    add(shell, TRIM, anchor);
  }
  function rotor(x, z) {
    if (distant) {
      disc(TRIM, x, 0.29, z, 0.439, 0.016);
      return;
    }
    const ring = new THREE.TorusGeometry(0.478, 0.016, 6, 40).rotateX(Math.PI / 2);
    add(ring.translate(x, 0.27, z), TRIM, z);
    for (let i = 0; i < 3; i++) {
      const blade = new THREE.SphereGeometry(1, 10, 6)
        .scale(0.214, 0.012, 0.043)
        .rotateX(0.23)
        .translate(0.236, 0, 0)
        .rotateY((i * 2 * Math.PI) / 3);
      add(blade.translate(x, 0.308, z), RUBBER, z, { tag: PANEL.rotor, x, z });
    }
  }
  function oval(f, x, y, z, rx, ry, rz, anchor = z, tag) {
    if (distant && Math.max(rx, ry, rz) < 0.145 && !f[3]) return;
    add(
      new THREE.SphereGeometry(1, distant ? 6 : 16, distant ? 4 : 10).scale(rx, ry, rz).translate(x, y, z),
      f,
      anchor,
      { tag },
    );
  }
  function block(f, x, y, z, w, h, d, anchor = z) {
    if (distant && !f[3] && Math.max(w, h, d) < 0.65) return;
    add(new THREE.BoxGeometry(w, h, d).translate(x, y, z), f, anchor);
  }
  function pipe(f, r, points, anchor, segments = points.length - 1, tag) {
    if (distant && r < 0.075 && f[3] < 1) return;
    const path = new THREE.CatmullRomCurve3(points.map((p) => new THREE.Vector3(...p)));
    add(
      new THREE.TubeGeometry(path, distant ? points.length - 1 : segments, r, distant ? 4 : 6, false),
      f,
      anchor,
      { tag },
    );
  }
  function rod(f, r, a, b, anchor) {
    if (distant && r < 0.056) return;
    const v = new THREE.Vector3(...a),
      w = new THREE.Vector3(...b);
    const axis = w.clone().sub(v);
    const g = new THREE.CylinderGeometry(r, r, axis.length(), 8, 1, true);
    g.applyQuaternion(new THREE.Quaternion().setFromUnitVectors(new THREE.Vector3(0, 1, 0), axis.normalize()));
    g.translate(...v.lerp(w, 0.5).toArray());
    add(g, f, anchor);
  }
  function disc(f, x, y, z, r, h, axis = 'y', anchor = z) {
    const g = new THREE.CylinderGeometry(r, r, h, distant ? 7 : 20);
    if (axis === 'z') g.rotateX(Math.PI / 2);
    if (axis === 'x') g.rotateZ(Math.PI / 2);
    add(g.translate(x, y, z), f, anchor);
  }

  // Curved tread shoulders and inset wheels. The shader draws the machined
  // spokes on the hub faces so wheel rotation needs no per-wheel draw call.
  function wheel(x, z, r, width, anchor = z) {
    if (distant) {
      disc(RUBBER, x, r, z, r, width, 'x', anchor);
      return;
    }
    const half = width / 2;
    if (x) disc(RUBBER, x - Math.sign(x) * 0.022, r, z, r * 1.056, width * 0.99, 'x', anchor);
    const profile = [
      [0.59, -1],
      [0.83, -0.97],
      [0.97, -0.84],
      [1, -0.55],
      [1, 0.55],
      [0.97, 0.84],
      [0.83, 0.97],
      [0.59, 1],
    ];
    const tire = new THREE.LatheGeometry(
      profile.map(([a, b]) => new THREE.Vector2(a * r, b * half)),
      36,
    );
    tire.rotateZ(Math.PI / 2).translate(x, r, z);
    // Store turns per metre in the otherwise unused emission channel.
    add(tire, [RUBBER[0], 0, RUBBER[2], 1 / (2 * Math.PI * r)], anchor, { tag: PANEL.tread });
    for (const s of SIDES) {
      if (s * x < 0) continue;
      const face = new THREE.CircleGeometry(r * 0.944, 36).rotateY((s * Math.PI) / 2);
      add(face.translate(x + s * (half + 0.001), r, z), CHROME, anchor, { r, z });
    }
  }
  function axle(z, r, track, anchor = z, arch = false) {
    for (const s of SIDES) {
      const width = r * 0.68;
      wheel(s * (track - width / 2), z, r, width, anchor);
      if (!arch || distant) continue;
      const path = [];
      for (let j = 0; j <= 22; j++) {
        const a = -0.19 + (j * (Math.PI + 0.38)) / 22;
        path.push([s * (track - 0.018), r + (r + 0.039) * Math.sin(a), z + (r + 0.039) * Math.cos(a)]);
      }
      pipe(RUBBER, 0.031, path, anchor);
    }
  }
  return {
    rotor,
    panel,
    canopy,
    cab,
    body,
    oval,
    block,
    pipe,
    rod,
    disc,
    wheel,
    axle,
    finish: () => mergeGeometries(parts),
  };
}
