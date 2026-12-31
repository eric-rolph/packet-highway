// Models face +Z. Each part carries its finish and a longitudinal anchor.
// Only the cargo panels extend with payload size. A wheel, for example,
// translates with its axle without becoming an ellipse.
import * as THREE from 'three';
import { mergeGeometries } from 'three/addons/utils/BufferGeometryUtils.js';
import { TYPE_SPECS } from './config.js';

// [albedo, amount of protocol paint, roughness, light output]
const PAINT = [0xffffff, 1, 0.28, 0.1];
const BAND = [0x758599, 1, 0.35, 0];
const GLASS = [0x122944, 0, 0.14, 0.13];
const RUBBER = [0x0e1120, 0, 0.88, 0];
const ALLOY = [0xb6cfdd, 0, 0.27, 0];
const GRAPHITE = [0x283347, 0, 0.52, 0];
const LED = [0xbeefff, 0, 0.2, 5];
const STOP = [0xff1b12, 0, 0.2, 4];
const AMBER = [0xff951f, 0, 0.2, 2.8];
const STRIP = [0xffffff, 1, 0.35, 1.45];
const SIDES = [-1, 1];

function part(g, [hex, tint, roughness, light], anchor) {
  const p = g.getAttribute('position'),
    n = p.count;
  const color = new THREE.Color(hex);
  const colors = new Float32Array(n * 3),
    finish = new Float32Array(n * 4);
  for (let i = 0; i < n; i++) {
    color.toArray(colors, i * 3);
    finish.set([tint, roughness, light, anchor == null ? 0 : p.getZ(i) - anchor], i * 4);
  }
  g.setAttribute('color', new THREE.BufferAttribute(colors, 3));
  g.setAttribute('finish', new THREE.BufferAttribute(finish, 4));
  g.deleteAttribute('uv');
  return g;
}

// Faceted coachwork swept through cross sections [z, half width, floor, roof, inset].
// Duplicate vertices across seams for crisp bevels and continuous reflections.
function shell(sections) {
  const vertices = [],
    indices = [];
  function face(points) {
    const i = vertices.length / 3;
    for (const v of points) vertices.push(...v);
    for (let j = 2; j < points.length; j++) indices.push(i, i + j - 1, i + j);
  }
  let prev;
  for (const [z, w, lo, hi, inset = 0.12] of sections) {
    const b = Math.min(0.11, (hi - lo) * 0.28, w * 0.2);
    const ring = [
      [-w + b, lo, z],
      [w - b, lo, z],
      [w, lo + b, z],
      [w - inset, hi - b, z],
      [w - inset - b, hi, z],
      [-w + inset + b, hi, z],
      [-w + inset, hi - b, z],
      [-w, lo + b, z],
    ];
    if (!prev) face([...ring].reverse());
    else
      for (let i = 0; i < 8; i++) {
        const j = (i + 1) % 8;
        face([prev[i], prev[j], ring[j], ring[i]]);
      }
    prev = ring;
  }
  face(prev);
  const g = new THREE.BufferGeometry();
  g.setIndex(indices);
  g.setAttribute('position', new THREE.Float32BufferAttribute(vertices, 3));
  g.computeVertexNormals();
  return g;
}

export function buildVehicle(type) {
  const parts = [];
  const half = TYPE_SPECS[type].len / 2;
  const body = (finish, rows, anchor) => parts.push(part(shell(rows), finish, anchor));
  const box = (f, x, y, z, w, h, d, anchor = z, tilt = 0) => {
    const g = new THREE.BoxGeometry(w, h, d).rotateX(tilt).translate(x, y, z);
    parts.push(part(g, f, anchor));
  };
  const disc = (f, x, y, z, radius, depth, vertical = false, anchor = z) => {
    const g = new THREE.CylinderGeometry(radius, radius, depth, 14);
    if (!vertical) g.rotateZ(Math.PI / 2);
    parts.push(part(g.translate(x, y, z), f, anchor));
  };
  function axle(z, r, offset, anchor = z) {
    for (const s of SIDES) {
      disc(RUBBER, s * offset, r, z, r, 0.32, false, anchor);
      disc(ALLOY, s * (offset + 0.165), r, z, r * 0.65, 0.035, false, anchor);
      disc(GRAPHITE, s * (offset + 0.19), r, z, r * 0.44, 0.025, false, anchor);
    }
  }
  function lamps(w, y) {
    for (const s of SIDES) {
      box(LED, s * w, y, half, 0.44, 0.135, 0.075);
      box(STOP, s * w, y, -half, 0.46, 0.16, 0.075);
      box(STOP, s * (w + 0.18), y - 0.11, -half, 0.09, 0.14, 0.07);
    }
    box(GRAPHITE, 0, y - 0.23, half, w * 1.7, 0.18, 0.045);
    box(ALLOY, 0, y - 0.21, -half, 0.46, 0.14, 0.04);
  }

  if (type === 'sedan' || type === 'police' || type === 'signal') {
    const compact = type === 'signal';
    const f = half,
      w = compact ? 0.98 : 1.06;
    body(PAINT, [
      [-f, w - 0.1, 0.36, 0.98],
      [-f + 0.42, w, 0.28, 1.13],
      [-0.5, w, 0.27, 1.12],
      [f - 0.72, w, 0.28, 0.96],
      [f, w - 0.12, 0.38, 0.83, 0.04],
    ]);
    body(GLASS, [
      [-f + 0.39, w - 0.19, 0.91, 1.08],
      [-0.7, w - 0.14, 1, 1.66, 0.18],
      [0.44, w - 0.16, 0.98, 1.61, 0.15],
      [f - 0.58, w - 0.18, 0.89, 1.01],
    ]);
    body(PAINT, [
      [-0.82, 0.7, 1.56, 1.67, 0.02],
      [-0.48, 0.74, 1.6, 1.74, 0.04],
      [0.51, 0.69, 1.56, 1.66, 0.04],
    ]);
    for (const s of SIDES) {
      box(GRAPHITE, s * (w - 0.22), 1.35, -0.14, 0.12, 0.6, 0.1);
      box(GRAPHITE, s * w, 1.15, 0.77, 0.28, 0.13, 0.23);
      box(BAND, s * w, 0.47, 0, 0.095, 0.23, f * 1.7);
      box(ALLOY, s * w, 0.9, 0.02, 0.045, 0.055, 0.26);
    }
    if (type === 'police') {
      box(GRAPHITE, 0, 0.975, f - 0.56, 1.59, 0.07, 0.93, f - 0.56, 0.18);
      for (const s of SIDES) box(GRAPHITE, s * 1.03, 0.72, 0, 0.09, 0.39, 1.74);
    }
    if (type !== 'sedan') box(GRAPHITE, 0, 1.74, -0.14, 1.34, 0.1, 0.35);
    if (type !== 'police') box(BAND, 0, 1.16, -f + 0.25, 1.9, 0.12, 0.28);
    axle(-f + 0.69, 0.436, w - 0.13);
    axle(f - 0.68, 0.436, w - 0.13);
    lamps(w - 0.41, 0.74);
  } else if (type === 'motorcycle') {
    for (const z of [-1.08, 1.08]) {
      disc(RUBBER, 0, 0.48, z, 0.48, 0.32);
      disc(ALLOY, 0, 0.48, z, 0.28, 0.335);
      disc(GRAPHITE, 0, 0.48, z, 0.17, 0.36);
    }
    body(PAINT, [
      [-1.52, 0.27, 0.96, 1.16, 0.04],
      [-0.3, 0.43, 0.44, 1.02],
      [0.6, 0.47, 0.45, 1.44],
      [1.54, 0.27, 1.06, 1.29, 0.06],
    ]);
    box(GRAPHITE, 0, 1.13, -0.57, 0.59, 0.18, 1.24);
    box(GLASS, 0, 1.49, 0.92, 0.55, 0.32, 0.08, 0.92, -0.57);
    for (const s of SIDES) {
      box(ALLOY, s * 0.22, 0.91, 0.95, 0.08, 1.06, 0.09, 0.95, -0.3);
      box(GRAPHITE, s * 0.36, 1.24, 0.08, 0.18, 0.76, 0.19, 0.08, -1.1);
      box(BAND, s * 0.34, 0.88, -0.29, 0.17, 0.61, 0.35);
    }
    // Leaning rider with a helmet and wraparound visor.
    box(GRAPHITE, 0, 1.5, -0.19, 0.56, 0.91, 0.49, -0.19, 0.53);
    parts.push(part(new THREE.SphereGeometry(0.34, 12, 8).translate(0.0, 2.03, 0.13), PAINT, 0.13));
    box(GLASS, 0, 2.04, 0.37, 0.55, 0.2, 0.21);
    box(LED, 0, 1.17, 1.55, 0.35, 0.13, 0.07);
    box(STOP, 0, 1.05, -1.52, 0.36, 0.11, 0.07);
  } else if (type === 'drone') {
    body(PAINT, [
      [-0.85, 0.39, -0.08, 0.22],
      [0, 0.54, -0.25, 0.4],
      [0.85, 0.32, -0.11, 0.22],
    ]);
    for (const s of SIDES) {
      const arm = new THREE.BoxGeometry(0.16, 0.15, 2.48).rotateY((s * Math.PI) / 4);
      parts.push(part(arm, GRAPHITE));
      for (const dir of SIDES) {
        const x = s * 0.81,
          z = dir * 0.81;
        disc(GRAPHITE, x, 0.15, z, 0.49, 0.12, true);
        disc(STRIP, x, 0.23, z, 0.415, 0.045, true);
        disc(RUBBER, x, 0.27, z, 0.34, 0.05, true);
        disc(ALLOY, x, 0.31, z, 0.135, 0.09, true);
        box(dir > 0 ? LED : STOP, x, 0.11, z + dir * 0.46, 0.18, 0.085, 0.08);
      }
    }
    box(GLASS, 0, 0.02, 0.83, 0.42, 0.23, 0.12);
  } else if (type === 'cart') {
    box(GRAPHITE, 0, 0.48, 0, 1.38, 0.26, 2.9);
    box(PAINT, 0, 0.84, -0.68, 1.47, 0.61, 1.59);
    box(GRAPHITE, 0, 1.16, -0.66, 1.23, 0.12, 1.37);
    body(PAINT, [
      [0.14, 0.78, 0.48, 1.07],
      [1.5, 0.75, 0.62, 1.04],
    ]);
    body(GLASS, [
      [0.18, 0.69, 1.04, 1.93],
      [1, 0.68, 1.04, 1.93],
      [1.41, 0.62, 1.04, 1.15],
    ]);
    box(PAINT, 0, 1.97, 0.59, 1.42, 0.12, 1.03);
    disc(AMBER, 0, 2.12, 0.51, 0.16, 0.18, true);
    axle(-0.89, 0.385, 0.62);
    disc(RUBBER, 0, 0.38, 1.05, 0.38, 0.3);
    lamps(0.47, 0.82);
  } else {
    const van = type === 'van',
      train = type === 'convoy';
    const front = half,
      rear = -half,
      cab = front - (van ? 1.92 : 2.26);
    const width = van ? 1.06 : 1.24,
      roof = van ? 2.36 : 3.02;
    const count = train ? 3 : 1;
    const axleHeight = van ? 0.44 : 0.51;
    // The cargo floor and spine stretch, but cab details keep their proportions.
    box(GRAPHITE, 0, 0.65, 0, width * 1.58, 0.42, half * 1.93, null);
    body(
      PAINT,
      [
        [cab, width, 0.45, roof - 0.12, 0.09],
        [front - 0.71, width, 0.46, roof - 0.16],
        [front, width - 0.07, 0.46, 1.28, 0.08],
      ],
      front,
    );
    body(
      GLASS,
      [
        [cab + 0.18, width + 0.01, 1.32, roof - 0.29, 0.07],
        [front - 0.68, width + 0.01, 1.27, roof - 0.29, 0.08],
        [front - 0.03, width - 0.03, 1.2, 1.42, 0.04],
      ],
      front,
    );
    box(PAINT, 0, roof - 0.17, front - 1.39, width * 1.85, 0.18, 1.34, front);
    // Glazing follows the nose rake, proud of the sheet metal.
    const drop = roof - 0.16 - 1.28;
    box(
      GLASS,
      0,
      1.31 + drop / 2,
      front - 0.33,
      width * 1.62,
      Math.hypot(drop, 0.71) * 0.85,
      0.08,
      front,
      -Math.atan2(0.71, drop),
    );
    box(GRAPHITE, 0, 0.94, front, 1.02, 0.36, 0.08);
    for (const y of [0.82, 0.94, 1.06]) box(ALLOY, 0, y, front + 0.047, 0.91, 0.033, 0.04, front);
    for (const s of SIDES) {
      box(GRAPHITE, s * (width + 0.065), 1.64, front - 0.47, 0.18, 0.38, 0.22, front);
      box(AMBER, s * (width - 0.3), roof - 0.22, front - 0.7, 0.17, 0.1, 0.11, front);
      box(BAND, s * width, 0.95, front - 1.39, 0.075, 0.48, 0.91, front);
    }
    axle(front - 0.74, axleHeight, width - 0.14, front);
    const pitch = (cab - rear) / count;
    for (let i = 0; i < count; i++) {
      const a = rear + i * pitch,
        b = a + pitch;
      const start = a + 0.095,
        end = b - 0.15;
      // Fixed end caps slide along a common spine. Stretch between the caps,
      // with the forward cap attached to the rear face of the cab.
      const head = i === count - 1 ? front : b;
      const panel = (finish, x, y, w, h) => {
        const g = new THREE.BoxGeometry(w, h, end - start).translate(x, y, (start + end) / 2);
        const obj = part(g, finish);
        const attrs = obj.getAttribute('finish');
        for (let j = 0; j < attrs.count; j++) {
          attrs.setW(j, g.attributes.position.getZ(j) < (start + end) / 2 ? start - a : end - head);
        }
        parts.push(obj);
      };
      panel(PAINT, 0, (roof + 0.98) / 2, width * 1.94, roof - 0.98);
      panel(GRAPHITE, 0, 0.92, width * 2, 0.16);
      panel(BAND, 0, roof + 0.02, width * 1.85, 0.07);
      for (const x of [-0.57, 0, 0.57]) panel(GRAPHITE, x, roof + 0.056, 0.084, 0.016);
      if (train) {
        // The short bands at each container end help count connected sections.
        for (const z of [start + 0.2, start + 0.43]) {
          box(ALLOY, 0, roof + 0.076, z, width * 1.55, 0.025, 0.095, a);
        }
      }
      for (const s of SIDES) {
        panel(BAND, s * width * 0.97, 1.51, 0.035, 0.47);
        panel(ALLOY, s * width * 0.98, 1.26, 0.045, 0.062);
        panel(STRIP, s * width * 0.85, roof + 0.075, 0.065, 0.04);
        for (const [z, anchor] of [
          [start, a],
          [end, head],
        ]) {
          box(ALLOY, s * width * 0.965, (roof + 1) / 2, z, 0.069, roof - 1, 0.105, anchor);
          box(AMBER, s * width, 0.99, z, 0.08, 0.09, 0.16, anchor);
        }
      }
      axle(start + 0.54, axleHeight, width - 0.14, a);
      if (!van && !train) axle(start + 1.78, axleHeight, width - 0.14, a);
    }
    box(GRAPHITE, 0, roof - 0.26, rear + 0.062, width * 1.75, 0.16, 0.09, rear);
    for (const s of SIDES) {
      box(ALLOY, s * 0.37, (1 + roof) / 2, rear + 0.04, 0.058, roof - 0.99, 0.06, rear);
      box(STOP, s * (width - 0.12), roof - 0.17, rear + 0.037, 0.13, 0.14, 0.065, rear);
      box(GRAPHITE, s * 0.51, 1.42, rear + 0.032, 0.35, 0.08, 0.06, rear);
      box(ALLOY, s * width * 0.81, 1.16, rear + 0.04, 0.28, 0.085, 0.065, rear);
    }
    lamps(width - 0.37, 0.88);
  }
  return mergeGeometries(parts);
}

// Retain Three's physically based lighting, fog and reflection pipeline.
// Paint, rubber, alloy, glazing and luminous parts share one instanced draw.
export function vehicleMaterial() {
  const mat = new THREE.MeshStandardMaterial({ vertexColors: true, metalness: 0.32 });
  mat.onBeforeCompile = (shader) => {
    shader.vertexShader =
      'attribute vec4 finish;\nvarying vec3 vFinish;\n' +
      shader.vertexShader
        .replace(
          '#include <color_vertex>',
          `
        vColor = color * mix(vec3(1.), instanceColor, finish.x);
        vFinish = vec3(finish.yz, smoothstep(.095, .15, max(instanceColor.r,max(instanceColor.g,instanceColor.b))));
      `,
        )
        .replace(
          '#include <begin_vertex>',
          `
        vec3 transformed = position;
        float stretch = length(instanceMatrix[2].xyz) / max(.0001,length(instanceMatrix[0].xyz));
        transformed.z += finish.w * (1. / max(stretch,.0001) - 1.);
      `,
        );
    shader.fragmentShader =
      'varying vec3 vFinish;\n' +
      shader.fragmentShader
        .replace('#include <roughnessmap_fragment>', 'float roughnessFactor = vFinish.x;')
        .replace(
          '#include <opaque_fragment>',
          `
        outgoingLight = (outgoingLight + diffuseColor.rgb * vFinish.y) * mix(.27, 1., vFinish.z);
        #include <opaque_fragment>
      `,
        );
  };
  return mat;
}
