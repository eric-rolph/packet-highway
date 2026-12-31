import { TYPE_SPECS } from './config.js';
import {
  workshop,
  PAINT,
  SHADE,
  GLASS,
  RUBBER,
  TRIM,
  STEEL,
  CHROME,
  LED,
  AMBER,
  RED,
  SIDES,
} from './coachwork.js';
import { deliveryVan, hauler } from './freight.js';

function passenger(m, f, type) {
  const { body, oval, pipe, rod, block, axle } = m;
  const hatch = type === 'signal',
    patrol = type === 'police';
  const w = hatch ? 0.937 : 1.007,
    b = -f;
  const rearWheel = b + (hatch ? 0.681 : 0.921),
    frontWheel = f - (hatch ? 0.708 : 0.917);
  // A short, upright rear for control packets and a long fastback for sedans.
  body(
    PAINT,
    [
      [b, 0.687, 0.399, 0.891],
      [b + 0.063, w - 0.119, 0.315, 1.019, 0.049],
      [b + 0.201, w - 0.034, 0.241, 1.089, 0.039],
      [rearWheel, w, 0.207, 1.065, 0.032],
      [-0.554, w - 0.012, 0.192, 1.044, 0.054],
      [0.397, w - 0.021, 0.201, 0.977, 0.055],
      [frontWheel, w, 0.214, 0.949, 0.066],
      [f - 0.521, w - 0.026, 0.246, 0.886, 0.042],
      [f - 0.176, w - 0.081, 0.277, 0.788],
      [f - 0.064, w - 0.17, 0.32, 0.716],
      [f, 0.644, 0.389, 0.646],
    ],
    null,
    0.478,
    24,
  );
  body(
    GLASS,
    [
      [b + 0.175, 0.697, 0.948, 1.043],
      [b + 0.47, 0.84, 0.992, hatch ? 1.427 : 1.138, 0.098],
      [-0.89, w - 0.088, 1.001, hatch ? 1.602 : 1.476, 0.132],
      [-0.589, w - 0.081, 0.991, 1.593, 0.163],
      [-0.104, w - 0.08, 0.974, 1.609, 0.166],
      [0.325, w - 0.086, 0.941, 1.554, 0.155],
      [0.593, w - 0.102, 0.928, 1.421, 0.123],
      [f * 0.555, w - 0.131, 0.918, 1.042, 0.094],
      [f * 0.608, 0.692, 0.888, 0.963, 0.051],
    ],
    null,
    0.553,
    24,
  );
  const rearPillar = hatch ? -1.162 : -0.928;
  body(
    PAINT,
    [
      [rearPillar - 0.061, 0.599, 1.451, 1.516],
      [rearPillar + 0.125, 0.706, 1.506, 1.599],
      [-0.476, 0.741, 1.568, 1.647],
      [-0.098, 0.728, 1.568, 1.649],
      [0.288, 0.709, 1.52, 1.594],
      [0.416, 0.637, 1.478, 1.535],
    ],
    null,
    0.622,
  );
  body(TRIM, [
    [f - 0.092, 0.716, 0.251, 0.551],
    [f + 0.026, 0.623, 0.268, 0.54],
    [f + 0.041, 0.517, 0.32, 0.497],
  ]);
  body(TRIM, [
    [b - 0.025, 0.741, 0.262, 0.463],
    [b + 0.051, 0.836, 0.244, 0.475],
    [b + 0.209, 0.861, 0.206, 0.391],
  ]);
  block(CHROME, 0, 0.529, b - 0.027, 0.42, 0.116, 0.038);
  for (const s of SIDES) {
    const x = s * w;
    pipe(
      PAINT,
      0.046,
      [
        [s * 0.647, 1.544, 0.362],
        [s * (w - 0.22), 1.405, 0.615],
        [s * (w - 0.141), 1.048, f * 0.529],
        [s * (w - 0.129), 0.933, f * 0.605],
      ],
      undefined,
      7,
    );
    pipe(
      PAINT,
      0.075,
      [
        [s * 0.618, 1.524, rearPillar],
        [s * 0.715, 1.385, rearPillar - 0.211],
        [s * (w - 0.181), 1.034, b + 0.409],
      ],
      undefined,
      6,
    );
    rod(TRIM, 0.043, [s * (w - 0.093), 0.981, -0.248], [s * (w - 0.241), 1.554, -0.295]);
    pipe(CHROME, 0.015, [
      [s * (w - 0.135), 1.058, b + 0.451],
      [s * (w - 0.084), 1.024, -0.31],
      [s * (w - 0.104), 0.978, 0.535],
      [s * (w - 0.144), 0.962, f * 0.549],
    ]);
    rod(TRIM, 0.037, [s * (w - 0.14), 1.036, 0.746], [x, 1.12, 0.76]);
    oval(patrol ? TRIM : PAINT, x, 1.132, 0.752, 0.149, 0.064, 0.117);
    oval(STEEL, x, 1.139, 0.672, 0.111, 0.047, 0.044);
    rod(SHADE, 0.048, [x * 0.956, 0.306, rearWheel + 0.41], [x * 0.956, 0.306, frontWheel - 0.41]);
    for (const z of [-0.72, 0.13]) block(CHROME, x * 0.956, 0.828, z, 0.041, 0.032, 0.194);
    if (patrol) {
      block(TRIM, x * 0.969, 0.717, 0, 0.036, 0.264, 1.94);
      oval(CHROME, x * 0.997, 0.711, 0.361, 0.017, 0.163, 0.151);
    }
    // Slim running light follows the rounded fender into an outer projector.
    const cluster = [
      [s * 0.491, 0.674, f + 0.004],
      [s * 0.727, 0.705, f - 0.045],
      [s * (w - 0.15), 0.749, f - 0.238],
      [s * (w - 0.072), 0.78, f - 0.479],
    ];
    pipe(TRIM, 0.091, cluster, undefined, 8);
    pipe(
      LED,
      0.023,
      cluster.map(([x, y, z]) => [x + s * 0.052, y + 0.052, z + 0.052]),
      undefined,
      8,
    );
    oval(LED, s * 0.703, 0.691, f + 0.035, 0.082, 0.043, 0.035);
    pipe(
      RED,
      0.039,
      [
        [s * 0.097, 0.823, b - 0.014],
        [s * 0.576, 0.837, b - 0.019],
        [s * 0.812, 0.873, b + 0.044],
        [s * (w - 0.057), 0.931, b + 0.412],
      ],
      undefined,
      9,
    );
    pipe(RED, 0.028, [
      [s * 0.533, 0.735, b - 0.016],
      [s * 0.724, 0.745, b - 0.013],
      [s * 0.799, 0.789, b + 0.021],
    ]);
    oval(STEEL, s * 0.596, 0.32, b - 0.031, 0.114, 0.064, 0.061);
    oval(RUBBER, s * 0.596, 0.321, b - 0.058, 0.088, 0.045, 0.044);
  }
  if (type !== 'sedan') block(TRIM, 0, 1.654, -0.14, 1.275, 0.073, 0.323);
  axle(rearWheel, 0.387, w + 0.032, rearWheel, true);
  axle(frontWheel, 0.387, w + 0.032, frontWheel, true);
}

function motorcycle(m) {
  const { body, oval, pipe, rod, wheel } = m;
  for (const z of [-1.081, 1.081]) wheel(0, z, 0.454, z < 0 ? 0.319 : 0.227);
  body(
    PAINT,
    [
      [-1.459, 0.144, 0.971, 1.075],
      [-1.028, 0.297, 0.857, 1.066],
      [-0.464, 0.258, 0.588, 0.949],
      [0.052, 0.342, 0.353, 1.118],
      [0.426, 0.397, 0.371, 1.303],
      [0.769, 0.319, 0.839, 1.387],
      [1.283, 0.223, 1.012, 1.262],
      [1.456, 0.123, 1.106, 1.21],
    ],
    null,
    0.72,
    16,
  );
  body(GLASS, [
    [0.677, 0.219, 1.263, 1.538],
    [0.77, 0.269, 1.252, 1.556],
    [1.205, 0.181, 1.166, 1.281],
  ]);
  oval(PAINT, 0, 1.175, 0.254, 0.364, 0.213, 0.431);
  oval(TRIM, 0, 1.028, -0.564, 0.282, 0.111, 0.527);
  oval(TRIM, 0, 0.632, -0.122, 0.416, 0.318, 0.396);
  oval(LED, 0, 1.161, 1.431, 0.14, 0.061, 0.034);
  oval(RED, 0, 1.023, -1.449, 0.151, 0.046, 0.028);
  for (const s of SIDES) {
    rod(STEEL, 0.061, [s * 0.184, 0.46, 1.074], [s * 0.184, 1.337, 0.671]);
    rod(TRIM, 0.066, [s * 0.201, 0.453, -1.078], [s * 0.257, 0.641, -0.151]);
    rod(CHROME, 0.079, [s * 0.297, 0.717, -1.265], [s * 0.361, 0.472, -0.357]);
    rod(TRIM, 0.046, [s * 0.431, 1.291, 0.566], [0, 1.318, 0.676]);
    pipe(TRIM, 0.111, [
      [s * 0.19, 1.157, -0.526],
      [s * 0.332, 0.953, 0.013],
      [s * 0.343, 0.577, -0.446],
    ]);
    oval(RUBBER, s * 0.344, 0.534, -0.351, 0.124, 0.096, 0.216);
    pipe(TRIM, 0.083, [
      [s * 0.22, 1.589, -0.042],
      [s * 0.389, 1.394, 0.076],
      [s * 0.398, 1.323, 0.533],
    ]);
    oval(RUBBER, s * 0.394, 1.314, 0.528, 0.092, 0.083, 0.116);
  }
  // Rider leans into the bars with knees tucked around the tank.
  oval(TRIM, 0, 1.17, -0.519, 0.296, 0.197, 0.28);
  pipe(
    TRIM,
    0.27,
    [
      [0, 1.139, -0.496],
      [0, 1.437, -0.321],
      [0, 1.596, -0.035],
    ],
    undefined,
    6,
  );
  oval(SHADE, 0, 1.574, -0.127, 0.331, 0.251, 0.295);
  oval(PAINT, 0, 1.918, 0.139, 0.305, 0.317, 0.34);
  oval(GLASS, 0, 1.931, 0.25, 0.311, 0.174, 0.267);
  oval(TRIM, 0, 1.785, 0.326, 0.247, 0.091, 0.176);
}

function drone(m) {
  const { oval, rod, disc } = m;
  oval(PAINT, 0, 0.074, 0, 0.525, 0.32, 0.909);
  oval(GLASS, 0, -0.158, 0.542, 0.294, 0.239, 0.301);
  disc(STEEL, 0, -0.194, 0.831, 0.144, 0.053, 'z');
  disc(GLASS, 0, -0.194, 0.867, 0.113, 0.034, 'z');
  for (const s of SIDES)
    for (const d of SIDES) {
      const x = s * 0.806,
        z = d * 0.78;
      rod(TRIM, 0.093, [0, 0, 0], [x, 0.156, z]);
      disc(TRIM, x, 0.184, z, 0.496, 0.079);
      disc(PAINT, x, 0.228, z, 0.455, 0.044);
      disc(RUBBER, x, 0.251, z, 0.383, 0.035);
      oval(STEEL, x, 0.298, z, 0.132, 0.086, 0.132);
      oval(d > 0 ? LED : RED, x, 0.174, z + d * 0.479, 0.094, 0.052, 0.058);
    }
}

function utilityCart(m) {
  const { body, axle, wheel, rod, oval, disc } = m;
  body(TRIM, [
    [-1.57, 0.661, 0.399, 0.676],
    [-1.413, 0.751, 0.305, 0.677],
    [1.25, 0.721, 0.34, 0.688],
    [1.56, 0.465, 0.505, 0.721],
  ]);
  body(PAINT, [
    [-1.525, 0.658, 0.621, 1.029],
    [-1.437, 0.779, 0.574, 1.119],
    [-0.201, 0.791, 0.561, 1.097],
    [0.094, 0.801, 0.543, 1.213],
    [1.125, 0.779, 0.527, 1.172],
    [1.533, 0.628, 0.601, 0.978],
  ]);
  body(GLASS, [
    [-0.082, 0.675, 1.038, 1.878],
    [0.06, 0.73, 1.061, 1.977],
    [0.714, 0.72, 1.062, 1.943, 0.081],
    [1.31, 0.659, 1.042, 1.221, 0.039],
  ]);
  body(PAINT, [
    [-0.119, 0.692, 1.841, 1.971],
    [0.329, 0.752, 1.929, 2.042],
    [0.914, 0.682, 1.781, 1.927],
  ]);
  for (const s of SIDES) {
    rod(PAINT, 0.048, [s * 0.596, 1.89, 0.784], [s * 0.641, 1.136, 1.293]);
    rod(TRIM, 0.056, [s * 0.678, 1.849, 0.019], [s * 0.727, 1.068, 0.019]);
    oval(LED, s * 0.463, 0.821, 1.529, 0.124, 0.09, 0.047);
    oval(RED, s * 0.564, 0.85, -1.522, 0.092, 0.08, 0.036);
  }
  disc(AMBER, 0, 2.104, 0.402, 0.139, 0.163);
  axle(-0.923, 0.36, 0.816, -0.923, true);
  wheel(0, 1.074, 0.367, 0.272);
}

export function buildVehicle(type, distant = false) {
  const m = workshop(distant);
  const half = TYPE_SPECS[type].len / 2;
  switch (type) {
    case 'sedan':
    case 'police':
    case 'signal':
      passenger(m, half, type);
      break;
    case 'van':
      deliveryVan(m, half);
      break;
    case 'truck':
    case 'convoy':
      hauler(m, half, type === 'convoy');
      break;
    case 'motorcycle':
      motorcycle(m);
      break;
    case 'drone':
      drone(m);
      break;
    case 'cart':
      utilityCart(m);
      break;
    default:
      throw new Error(`Unknown vehicle type ${type}`);
  }
  return m.finish();
}
