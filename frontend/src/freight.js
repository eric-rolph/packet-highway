import { PAINT, SHADE, GLASS, RUBBER, TRIM, STEEL, CHROME, LED, AMBER, RED, SIDES, join } from './coachwork.js';

// The tractors and vans share the front lighting and mirror assemblies.
function nose(m, f, w, van) {
  const { block, oval, pipe, rod, body } = m;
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
  for (let i = 0; i < (van ? 3 : 5); i++) {
    const level = h - 0.085 - i * 0.106;
    rod(
      i === 0 ? CHROME : STEEL,
      0.017,
      [-grille + 0.045, level, f + 0.046],
      [grille - 0.045, level, f + 0.046],
      f,
    );
  }
  oval(CHROME, 0, h - 0.14, f + 0.065, 0.095, 0.082, 0.023, f);
  block(TRIM, 0, 0.395, f + 0.01, 0.6, 0.16, 0.08, f);
  block(CHROME, 0, 0.4, f + 0.058, 0.49, 0.113, 0.012, f);
  for (const s of SIDES) {
    const x = s * w,
      lamp = s * (w - 0.3);
    oval(TRIM, lamp, h - 0.05, f - 0.048, 0.259, 0.145, 0.108, f);
    pipe(
      LED,
      0.041,
      [
        [lamp - s * 0.177, h, f + 0.03],
        [lamp + s * 0.11, h + 0.018, f + 0.042],
        [x - s * 0.095, h + 0.065, f - 0.09],
        [x - s * 0.04, h + 0.12, f - 0.26],
      ],
      f,
      7,
    );
    oval(LED, lamp, h - 0.058, f + 0.048, 0.096, 0.049, 0.021, f);
    rod(AMBER, 0.025, [x - s * 0.048, h + 0.08, f - 0.26], [x - s * 0.022, h + 0.09, f - 0.4], f);
    rod(TRIM, 0.045, [x - s * 0.1, y - 0.19, f - 0.96], [x + s * 0.15, y - 0.04, f - 0.85], f);
    oval(TRIM, x + s * 0.135, y, f - 0.85, 0.114, van ? 0.139 : 0.254, 0.121, f);
    oval(STEEL, x + s * 0.135, y, f - 0.945, 0.088, van ? 0.1 : 0.202, 0.03, f);
    block(TRIM, x, 1.035, f - 1.87, 0.042, 0.059, 0.27, f);
  }
}

// Long wheelbase panel van. The roof flows straight into a raked windscreen,
// and the load bay extends between the front door and the rear wheel.
export function deliveryVan(m, f) {
  const { body, pipe, block, rod, axle } = m;
  const b = -f,
    stretch = join(0, b, f);
  body(
    PAINT,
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
    0.39,
    24,
  );
  body(
    GLASS,
    [
      [f - 2.01, 0.932, 1.24, 1.93, 0.04],
      [f - 1.92, 1.001, 1.194, 2.031, 0.07],
      [f - 1.62, 1.016, 1.171, 2.118, 0.084],
      [f - 1.43, 1.012, 1.15, 2.097, 0.074],
      [f - 1.29, 1.01, 1.142, 1.966, 0.06],
      [f - 0.79, 0.975, 1.128, 1.377, 0.032],
      [f - 0.66, 0.866, 1.12, 1.211, 0.02],
    ],
    f,
    0.33,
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
    const x = s * 1.034;
    // Recessed rear door glass, rubber gasket and vertical combination lamps.
    body(
      GLASS,
      [
        [b - 0.023, 0.323, 1.31, 1.932, 0, s * 0.39],
        [b + 0.021, 0.369, 1.25, 1.99, 0.01, s * 0.39],
        [b + 0.1, 0.36, 1.24, 1.92, 0, s * 0.39],
      ],
      b,
      0.36,
      16,
    );
    pipe(
      RED,
      0.053,
      [
        [s * 0.84, 0.665, b - 0.018],
        [s * 0.89, 1.08, b + 0.018],
        [s * 0.857, 1.69, b + 0.017],
        [s * 0.76, 1.957, b - 0.006],
      ],
      b,
      8,
    );
    rod(LED, 0.024, [s * 0.854, 1.04, b - 0.042], [s * 0.883, 1.17, b - 0.025], b);
    rod(TRIM, 0.028, [s * 0.81, 0.395, b - 0.06], [s * 0.6, 0.395, b - 0.06], b);
    rod(TRIM, 0.027, [x, 0.55, b + 0.45], [x, 0.55, f - 0.54], stretch);
    rod(SHADE, 0.046, [x, 1.2, b + 0.32], [x, 1.2, f - 2.074], stretch);
    rod(TRIM, 0.018, [x, 1.087, b + 0.38], [x, 1.087, f - 2.26], stretch);
    rod(TRIM, 0.017, [x, 0.6, f - 2.048], [s * 0.973, 1.977, f - 2.048], f);
    rod(PAINT, 0.041, [s * 0.935, 2.066, f - 1.48], [s * 0.955, 1.19, f - 0.704], f);
    rod(STEEL, 0.015, [s * 0.89, 1.19, f - 0.69], [s * 0.09, 1.218, f - 0.7], f);
    for (const a of [0.21, 0.53])
      rod(SHADE, 0.022, [s * a, 2.272, b + 0.49], [s * a, 2.272, f - 1.95], stretch);
  }
  block(TRIM, 0, 1.204, b - 0.018, 0.023, 1.67, 0.032, b);
  block(RED, 0, 2.029, b + 0.008, 0.48, 0.049, 0.07, b);
  block(TRIM, 0, 0.825, b - 0.026, 0.623, 0.205, 0.052, b);
  block(CHROME, 0, 0.831, b - 0.056, 0.49, 0.134, 0.014, b);
  block(TRIM, 0.18, 1.097, b - 0.042, 0.223, 0.06, 0.07, b);
  axle(b + 0.853, 0.422, 1.094, b, true);
  axle(f - 0.859, 0.422, 1.094, f, true);
  nose(m, f, 1.027, true);
}

function tractor(m, f) {
  const { body, rod, oval, axle, block } = m;
  body(
    PAINT,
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
    0.39,
  );
  body(
    GLASS,
    [
      [f - 2.137, 1.105, 1.46, 2.19, 0.044],
      [f - 2.001, 1.167, 1.324, 2.345, 0.058],
      [f - 1.14, 1.155, 1.316, 2.394, 0.049],
      [f - 0.854, 1.144, 1.325, 2.348, 0.067],
      [f - 0.672, 1.135, 1.337, 2.05, 0.052],
      [f - 0.355, 1.011, 1.393, 1.513, 0.014],
    ],
    f,
    0.318,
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
    rod(PAINT, 0.046, [s * 1.037, 2.355, f - 0.918], [s * 1.091, 1.391, f - 0.386], f);
    rod(TRIM, 0.025, [s * 0.836, 1.413, f - 0.32], [s * 0.17, 1.49, f - 0.36], f);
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
    24,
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
    24,
  );
  for (const s of SIDES) {
    for (const y of [1.09, 1.28, 2.69, 2.78])
      rod(y > 2.6 ? SHADE : STEEL, 0.026, [s * 1.154, y, start + 0.14], [s * 1.154, y, end - 0.16], stretch);
    block(STEEL, s * 0.493, 2.027, start - 0.017, 0.959, 1.91, 0.048, rear);
    rod(CHROME, 0.029, [s * 0.379, 1.076, start - 0.075], [s * 0.379, 2.977, start - 0.075], rear);
    block(TRIM, s * 0.515, 1.41, start - 0.096, 0.339, 0.069, 0.053, rear);
    for (const y of [1.265, 2.55]) block(CHROME, s * 0.943, y, start - 0.055, 0.26, 0.092, 0.054, rear);
    block(RED, s * 0.951, 2.964, start - 0.021, 0.168, 0.096, 0.059, rear);
    block(AMBER, s * 1.199, 1.001, end - 0.316, 0.035, 0.081, 0.163, front);
  }
}

export function hauler(m, f, train) {
  const { block, rod, axle, disc } = m;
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
    if (!train) axle(start + 1.722, 0.469, 1.19, a);
  }
  if (train) {
    disc(STEEL, 0, 1.952, rear + 0.116, 0.401, 0.069, 'z', rear);
    disc(SHADE, 0, 1.953, rear + 0.07, 0.343, 0.052, 'z', rear);
    for (const x of [0.522, 0.884]) rod(CHROME, 0.032, [x, 0.798, rear + 0.05], [x, 2.932, rear + 0.05], rear);
    for (let j = 0; j < 8; j++)
      rod(CHROME, 0.021, [0.522, 1.01 + j * 0.268, rear + 0.05], [0.884, 1.01 + j * 0.268, rear + 0.05], rear);
  }
  block(TRIM, 0, 0.72, rear + 0.041, 2.39, 0.31, 0.16, rear);
  block(STEEL, 0, 0.328, rear + 0.035, 2.25, 0.11, 0.14, rear);
  block(CHROME, 0, 0.675, rear - 0.049, 0.493, 0.137, 0.025, rear);
  for (const s of SIDES) {
    block(TRIM, s * 0.658, 0.489, rear + 0.075, 0.088, 0.445, 0.144, rear);
    for (const x of [0.652, 0.858, 1.064])
      disc(x === 0.652 ? AMBER : RED, s * x, 0.725, rear - 0.058, 0.081, 0.049, 'z', rear);
  }
}
