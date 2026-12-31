// Builds the divided highway: asphalt, dashed lane lines, glowing edges,
// painted lane names and two-sided overhead signs.
//
// Geography: the road runs along Z. z = +HALF_LEN is "LOCALHOST" (your
// machine / LAN), z = -HALF_LEN is "INTERNET" (the WAN). Inbound vehicles
// drive toward +Z on the +X side; outbound drive toward -Z on the -X side.
import * as THREE from 'three';
import { HALF_LEN, HIGHWAY, LANES, laneOffset } from './config.js';
import { buildBridge } from './bridge.js';

export function buildHighway(scene) {
  const group = new THREE.Group();
  const nLanes = LANES.length;
  const sideW = nLanes * HIGHWAY.laneWidth;
  const totalW = HIGHWAY.medianWidth + 2 * (sideW + HIGHWAY.shoulder);

  buildBridge(group, totalW);

  // A double stripe of directional arrows in the median follows the two
  // carriageways. The repeated texture costs one draw call per direction.
  for (const side of [-1, 1]) {
    const canvas = document.createElement('canvas');
    canvas.width = 64;
    canvas.height = 512;
    const ctx = canvas.getContext('2d');
    ctx.strokeStyle = side > 0 ? '#69e6ff' : '#f495de';
    ctx.lineWidth = 9;
    for (const y of [175, 219, 263]) {
      ctx.beginPath();
      ctx.moveTo(8, y);
      ctx.lineTo(32, y + 25);
      ctx.lineTo(56, y);
      ctx.stroke();
    }
    const map = new THREE.CanvasTexture(canvas);
    map.wrapT = THREE.RepeatWrapping;
    map.repeat.y = 18;
    const arrows = new THREE.Mesh(
      new THREE.PlaneGeometry(4, HIGHWAY.length),
      new THREE.MeshBasicMaterial({ map, transparent: true, opacity: 0.85, depthWrite: false }),
    );
    arrows.rotation.x = -Math.PI / 2;
    if (side < 0) arrows.rotation.z = Math.PI;
    arrows.position.set(side * 2.65, 0.33, 0);
    group.add(arrows);
  }

  // Lane labels live ON the gantries (like real overhead signage) instead of
  // floating mid-air, where they stacked into word soup at low camera angles.
  const signPlate = (text, tint, large = false) => {
    const c = document.createElement('canvas');
    c.width = 256;
    c.height = 56;
    const g = c.getContext('2d');
    g.fillStyle = 'rgba(8, 14, 28, 0.94)';
    g.fillRect(0, 0, 256, 56);
    g.strokeStyle = tint;
    g.lineWidth = 3;
    g.strokeRect(2, 2, 252, 52);
    g.font = large ? 'bold 39px Arial, sans-serif' : 'bold 29px Arial, sans-serif';
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    g.fillStyle = tint;
    g.fillText(text, 128, 30, 241);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    return new THREE.MeshBasicMaterial({ map: tex, transparent: true, toneMapped: false });
  };
  const plateGeo = new THREE.PlaneGeometry(8.1, 2.3);
  for (const gateZ of [HALF_LEN + 6, -HALF_LEN - 6]) {
    LANES.forEach((lane, i) => {
      for (const side of [1, -1]) {
        const mat = signPlate(lane.label, side > 0 ? '#67e8f9' : '#f0abfc');
        for (const face of [1, -1]) {
          // readable from both directions
          const m = new THREE.Mesh(plateGeo, mat);
          m.position.set(side * laneOffset(i), 23.3, gateZ + face * 1.6);
          if (face < 0) m.rotation.y = Math.PI;
          group.add(m);
        }
      }
    });
  }

  // Faint lane names painted on the asphalt for mid-road orientation —
  // foreshortened at low angles exactly like real road paint.
  const paintGeo = new THREE.PlaneGeometry(6.5, 4.7);
  const paintCache = {};
  const roadPaint = (key) => {
    if (!paintCache[key]) {
      const c = document.createElement('canvas');
      c.width = 192;
      c.height = 80;
      const g = c.getContext('2d');
      g.font = 'bold 44px ui-monospace, monospace';
      g.textAlign = 'center';
      g.textBaseline = 'middle';
      g.fillStyle = '#cbd5e1';
      g.fillText(key, 96, 42);
      const tex = new THREE.CanvasTexture(c);
      tex.colorSpace = THREE.SRGBColorSpace;
      paintCache[key] = new THREE.MeshBasicMaterial({
        map: tex,
        transparent: true,
        opacity: 0.26,
        depthWrite: false,
      });
    }
    return paintCache[key];
  };
  LANES.forEach((lane, i) => {
    for (const side of [1, -1]) {
      for (const z of [-130, 90]) {
        const m = new THREE.Mesh(paintGeo, roadPaint(lane.key));
        m.rotation.x = -Math.PI / 2;
        m.rotation.z = side > 0 ? Math.PI : 0; // baseline faces oncoming drivers
        m.position.set(side * laneOffset(i), 0.03, z + side * 25);
        m.raycast = () => {};
        group.add(m);
      }
    }
  });

  const destination = new THREE.PlaneGeometry(49, 10.7);
  for (const [z, label, color] of [
    [HALF_LEN + 6, 'LOCALHOST', '#78edff'],
    [-HALF_LEN - 6, 'INTERNET', '#ff95d1'],
  ]) {
    const sign = signPlate(label, color, true);
    for (const face of [-1, 1]) {
      const panel = new THREE.Mesh(destination, sign);
      panel.position.set(0, 33, z + face * 1.1);
      if (face < 0) panel.rotation.y = Math.PI;
      group.add(panel);
    }
  }

  scene.add(group);

  // Lane X positions, keyed by lane and direction.
  // Inbound (dir 'in') drives on +X toward +Z; outbound on -X toward -Z.
  const laneX = {};
  LANES.forEach((lane, i) => {
    laneX[lane.key] = { in: laneOffset(i), out: -laneOffset(i) };
  });
  return laneX;
}
