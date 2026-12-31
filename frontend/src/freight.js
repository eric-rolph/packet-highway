import { PANEL, PAINT, SHADE, TRIM, STEEL, CHROME, AMBER, SIDES, join } from './coachwork.js';

// The tractors and vans share the front lighting and mirror assemblies.
function nose(m, f, w, van) {
  const { block, oval, rod, body } = m;
  const h = van ? 0.88 : 1.04;
  const y = van ? 1.5 : 1.88;
  const grille = van ? 0.47 : 0.66;
  body(
    TRIM,
    [
      [f - 0.16, grille + 0.05, 0.39, h + 0.03],
      [f + 0.02, grille, 0.44, h],
      [f + 0.04, grille - 0.05, 0.46, h - 0.02],
    ],
    f,
  );
  const mid = (h + 0.423) / 2,
    height = (h - 0.42) / 2;
  m.panel(
    PANEL.radiator,
    1,
    [
      [-grille, mid, f + 0.025, height * 0.78],
      [-grille * 0.83, mid, f + 0.048, height],
      [0, mid, f + 0.059, height],
      [grille * 0.83, mid, f + 0.048, height],
      [grille, mid, f + 0.025, height * 0.78],
    ],
    f,
  );
  for (const s of SIDES) {
    const x = s * w;
    m.panel(
      PANEL.head,
      s,
      [
        [grille - 0.017, h - 0.075, f + 0.043, 0.078],
        [grille + 0.099, h - 0.074, f + 0.042, 0.12],
        [w - 0.24, h - 0.061, f + 0.017, 0.127],
        [w - 0.103, h - 0.036, f - 0.026, 0.112],
        [w - 0.032, h + 0.009, f - 0.126, 0.068],
        [w - 0.013, h + 0.042, f - 0.306, 0.012],
      ],
      f,
    );
    rod(TRIM, 0.033, [x - s * 0.1, y - 0.19, f - 0.96], [x + s * 0.15, y - 0.04, f - 0.85], f);
    const mx = x + s * 0.123,
      mh = van ? 0.128 : 0.226;
    body(
      TRIM,
      [
        [f - 0.947, 0.096, y - mh, y + mh, 0, mx],
        [f - 0.857, 0.115, y - mh, y + mh, 0, mx],
        [f - 0.776, 0.096, y - mh * 0.87, y + mh * 0.84, 0, mx],
        [f - 0.743, 0.058, y - mh * 0.64, y + mh * 0.66, 0, mx],
      ],
      f,
      0.47,
    );
    rod(CHROME, 0.009, [mx - 0.07, y - 0.035, f - 0.736], [mx + 0.07, y - 0.035, f - 0.736], f);
    oval(STEEL, x + s * 0.135, y, f - 0.945, 0.088, van ? 0.1 : 0.202, 0.03, f);
    block(TRIM, x * 0.983, 1.035, f - 1.87, 0.056, 0.055, 0.21, f);
  }
}

// Long wheelbase panel van. The roof flows straight into a raked windscreen,
// and the load bay extends between the front door and the rear wheel.
export function deliveryVan(m, f) {
  const { body, rod, axle } = m;
  const b = -f,
    stretch = join(0, b, f);
  m.cab(
    [
      [b, 0.815, 0.42, 1.95, 0.052],
      [b + 0.06, 0.963, 0.36, 2.12, 0.08],
      [b + 0.25, 1.038, 0.31, 2.245, 0.1],
      [b + 0.54, 1.049, 0.3, 2.28, 0.104],
      [f - 2.12, 1.05, 0.3, 2.28, 0.1],
      [f - 1.91, 1.046, 0.3, 2.273, 0.11],
      [f - 1.64, 1.04, 0.31, 2.207, 0.105],
      [f - 1.46, 1.027, 0.31, 2.09, 0.11],
      [f - 0.69, 1.02, 0.32, 1.201, 0.08],
      [f - 0.28, 1.018, 0.34, 1.085, 0.045],
      [f - 0.088, 0.948, 0.365, 0.957, 0.032],
      [f, 0.765, 0.397, 0.843, 0.015],
    ],
    stretch,
    f,
    true,
  );
  body(
    TRIM,
    [
      [b - 0.056, 0.86, 0.295, 0.525],
      [b + 0.02, 1.015, 0.295, 0.56],
      [b + 0.31, 1, 0.3, 0.55],
    ],
    b,
  );
  for (const s of SIDES) {
    const x = s * 1.009;
    rod(TRIM, 0.027, [x, 0.55, b + 0.45], [x, 0.55, f - 0.54], stretch);
    for (const a of [0.21, 0.53])
      rod(SHADE, 0.022, [s * a, 2.272, b + 0.49], [s * a, 2.272, f - 1.95], stretch);
  }
  axle(b + 0.853, 0.422, 1.094, b, true);
  axle(f - 0.859, 0.422, 1.094, f, true);
  nose(m, f, 1.027, true);
}

function tractor(m, f) {
  const { body, oval, axle, block } = m;
  m.cab(
    [
      [f - 2.61, 0.93, 0.5, 2.26, 0.077],
      [f - 2.49, 1.164, 0.421, 2.59, 0.087],
      [f - 2.2, 1.19, 0.331, 2.639, 0.08],
      [f - 1.28, 1.18, 0.325, 2.52, 0.068],
      [f - 0.88, 1.165, 0.328, 2.35, 0.066],
      [f - 0.395, 1.144, 0.332, 1.456, 0.051],
      [f - 0.171, 1.1, 0.353, 1.287, 0.043],
      [f, 0.925, 0.38, 1.127, 0.034],
    ],
    f,
    f,
    false,
  );
  body(
    PAINT,
    [
      [f - 2.56, 1.019, 2.239, 2.946, 0.126],
      [f - 2.239, 1.096, 2.343, 2.98, 0.123],
      [f - 1.65, 1.1, 2.393, 2.873, 0.1],
      [f - 1.13, 1.075, 2.393, 2.625, 0.065],
      [f - 0.8, 1.006, 2.32, 2.407, 0.012],
    ],
    f,
    0.575,
  );
  for (const s of SIDES) {
    block(TRIM, s * 1.173, 0.976, f - 1.975, 0.049, 0.094, 0.916, f);
    block(CHROME, s * 1.178, 0.541, f - 1.908, 0.078, 0.084, 0.924, f);
    oval(AMBER, s * 0.9, 2.444, f - 0.893, 0.098, 0.049, 0.09, f);
  }
  axle(f - 0.805, 0.504, 1.211, f, true);
  nose(m, f, 1.156, false);
}

function tanker(m, start, end, a, b) {
  const { body, rod, disc, block } = m;
  const stretch = join((start + end) / 2, a, b);
  // Dished heads and a circular barrel with retaining hoops and roof hatch.
  const ring = (z, r) => [z, r, 1.991 - r, 1.991 + r];
  body(
    PAINT,
    [
      ring(start, 0.336),
      ring(start + 0.044, 0.658),
      ring(start + 0.139, 0.931),
      ring(start + 0.32, 1.066),
      ring(start + 0.541, 1.106),
      ring(end - 0.541, 1.106),
      ring(end - 0.32, 1.066),
      ring(end - 0.139, 0.931),
      ring(end - 0.044, 0.658),
      ring(end, 0.336),
    ],
    stretch,
    1,
    48,
    PANEL.tank,
  );
  for (const [z, anchor] of [
    [start + 0.55, a],
    [end - 0.55, b],
  ]) {
    body(
      CHROME,
      [ring(z - 0.065, 1.103), ring(z - 0.044, 1.13), ring(z + 0.044, 1.13), ring(z + 0.065, 1.103)],
      anchor,
      1,
      24,
    );
  }
  for (const s of SIDES) {
    rod(STEEL, 0.05, [s * 0.492, 2.982, start + 0.41], [s * 0.492, 2.982, end - 0.41], stretch);
    rod(CHROME, 0.033, [s * 1.092, 1.824, start + 0.34], [s * 1.092, 1.824, end - 0.34], stretch);
    block(STEEL, s * 1.17, 0.805, (start + end) / 2, 0.073, 0.119, end - start, stretch);
    for (const [z, anchor] of [
      [start + 0.18, a],
      [end - 0.18, b],
    ])
      block(AMBER, s * 1.209, 0.81, z, 0.039, 0.067, 0.212, anchor);
  }
  disc(TRIM, 0, 3.065, start + 0.936, 0.299, 0.124, 'y', a);
  disc(CHROME, 0, 3.143, start + 0.936, 0.249, 0.043, 'y', a);
}

function freightBox(m, start, end, rear, front) {
  const { body, block, rod } = m;
  const stretch = join(0, rear, front);
  body(
    PAINT,
    [
      [start, 1.065, 0.963, 2.981, 0.09],
      [start + 0.065, 1.167, 0.923, 3.12, 0.073],
      [start + 0.234, 1.2, 0.904, 3.175, 0.068],
      [end - 0.31, 1.2, 0.904, 3.175, 0.068],
      [end - 0.11, 1.155, 0.926, 3.127, 0.09],
      [end, 1.054, 0.947, 2.954, 0.11],
    ],
    stretch,
    0.356,
    32,
    PANEL.trailer,
  );
  for (const s of SIDES) {
    for (const y of [1.09, 1.28, 2.69, 2.78])
      rod(y > 2.6 ? SHADE : STEEL, 0.026, [s * 1.154, y, start + 0.14], [s * 1.154, y, end - 0.16], stretch);
    block(AMBER, s * 1.199, 1.001, end - 0.316, 0.035, 0.081, 0.163, front);
  }
}

export function hauler(m, f, train) {
  const { block, rod, axle } = m;
  const rear = -f,
    cab = f - 2.72;
  tractor(m, f);
  block(TRIM, 0, 0.634, 0, 1.928, 0.412, f * 1.924, null);
  const count = train ? 3 : 1;
  const pitch = (cab - rear) / count;
  for (let i = 0; i < count; i++) {
    const a = rear + i * pitch,
      b = i === count - 1 ? f : a + pitch;
    const start = a + 0.123,
      end = a + pitch - 0.087;
    if (train) tanker(m, start, end, a, b);
    else freightBox(m, start, end, a, b);
    axle(start + 0.691, 0.469, 1.19, a);
    for (const s of SIDES) {
      // Mudguards and spring hangers follow the rigid axle group.
      block(TRIM, s * 1.039, 0.963, start + 0.69, 0.362, 0.073, 1.164, a);
      block(TRIM, s * 1.039, 0.626, start + 0.116, 0.346, 0.684, 0.052, a);
      block(STEEL, s * 1.045, 0.781, start + 1.263, 0.244, 0.421, 0.044, a);
    }
    if (!train) axle(start + 1.722, 0.469, 1.19, a);
  }
  if (train) {
    for (const x of [0.522, 0.884]) rod(CHROME, 0.032, [x, 0.798, rear + 0.05], [x, 2.932, rear + 0.05], rear);
    for (const y of [1.35, 2.48]) {
      rod(STEEL, 0.031, [0.884, y, rear + 0.05], [0.884, y, rear + 0.54], rear);
    }
    for (let j = 0; j < 8; j++)
      rod(CHROME, 0.021, [0.522, 1.01 + j * 0.268, rear + 0.05], [0.884, 1.01 + j * 0.268, rear + 0.05], rear);
  }
  block(TRIM, 0, 0.72, rear + 0.041, 2.39, 0.31, 0.16, rear);
  block(STEEL, 0, 0.328, rear + 0.035, 2.25, 0.11, 0.14, rear);
  m.panel(
    PANEL.plate,
    1,
    [
      [-0.23, 0.675, rear - 0.049, 0.066],
      [0.23, 0.675, rear - 0.049, 0.066],
    ],
    rear,
  );
  for (const s of SIDES) {
    block(TRIM, s * 0.658, 0.489, rear + 0.075, 0.088, 0.445, 0.144, rear);
    m.panel(
      PANEL.tail,
      s,
      [
        [0.494, 0.718, rear - 0.054, 0.089],
        [0.811, 0.718, rear - 0.062, 0.106],
        [1.146, 0.718, rear - 0.052, 0.095],
      ],
      rear,
    );
    block(AMBER, s * 0.419, 0.724, rear - 0.061, 0.083, 0.118, 0.039, rear);
  }
}
