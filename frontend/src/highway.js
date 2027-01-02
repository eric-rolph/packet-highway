// Builds the divided highway: asphalt, dashed lane lines, glowing edges,
// painted lane names, two-sided overhead signs, kinetic median chevrons,
// and subtle animated portal scan curtains at LOCALHOST and INTERNET.
//
// Geography: the road runs along Z. z = +HALF_LEN is "LOCALHOST" (your
// machine / LAN), z = -HALF_LEN is "INTERNET" (the WAN). Inbound vehicles
// drive toward +Z on the +X side; outbound drive toward -Z on the -X side.
import * as THREE from 'three';
import { HALF_LEN, HIGHWAY, LANES, laneOffset } from './config.js';
import { buildBridge } from './bridge.js';

function createPortalCurtain(width, height, colorHex) {
  const mat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending,
    uniforms: {
      uTime: { value: 0 },
      uIntensity: { value: 0.25 },
      uColor: { value: new THREE.Color(colorHex) },
    },
    vertexShader: `
      varying vec2 vUv;
      void main() {
        vUv = uv;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.);
      }`,
    fragmentShader: `
      varying vec2 vUv;
      uniform float uTime, uIntensity;
      uniform vec3 uColor;
      void main() {
        float edge = pow(1. - abs(vUv.x - 0.5) * 2., 0.35);
        float topFade = smoothstep(1.0, 0.08, vUv.y);
        float scan = 0.55 + 0.45 * sin(vUv.y * 46. - uTime * 3.8);
        float sweep = exp(-pow(fract(vUv.y - uTime * 0.28) - 0.5, 2.) * 55.);
        float alpha = (0.045 * scan + 0.095 * sweep) * edge * topFade * uIntensity;
        float rim = smoothstep(0.06, 0.0, vUv.x) + smoothstep(0.94, 1.0, vUv.x);
        alpha += rim * 0.08 * topFade * uIntensity;
        gl_FragColor = vec4(uColor * (1.2 + 0.8 * sweep), clamp(alpha, 0., 0.32));
      }`,
  });
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, height), mat);
  mesh.raycast = () => {};
  return { mesh, mat };
}

export function buildHighway(scene) {
  const group = new THREE.Group();
  const nLanes = LANES.length;
  const sideW = nLanes * HIGHWAY.laneWidth;
  const totalW = HIGHWAY.medianWidth + 2 * (sideW + HIGHWAY.shoulder);

  buildBridge(group, totalW);

  // Kinetic double stripe of directional arrows in the median follows the two
  // carriageways. Scrolling UV offset gives immediate sense of motion & flow.
  const arrowMaps = [];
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
    arrowMaps.push({ side, map });
    const arrows = new THREE.Mesh(
      new THREE.PlaneGeometry(4, HIGHWAY.length),
      new THREE.MeshBasicMaterial({ map, transparent: true, opacity: 0.85, depthWrite: false }),
    );
    arrows.rotation.x = -Math.PI / 2;
    if (side < 0) arrows.rotation.z = Math.PI;
    arrows.position.set(side * 2.65, 0.33, 0);
    arrows.raycast = () => {};
    group.add(arrows);
  }

  // Subtle energy scan curtains inside the LOCALHOST and INTERNET gantry arches
  const portalIn = createPortalCurtain(sideW + HIGHWAY.shoulder * 0.6, 20.5, 0x49ddff);
  portalIn.mesh.position.set((HIGHWAY.medianWidth + sideW) / 2, 10.6, HALF_LEN + 6);
  const portalOut = createPortalCurtain(sideW + HIGHWAY.shoulder * 0.6, 20.5, 0xff69c4);
  portalOut.mesh.position.set(-(HIGHWAY.medianWidth + sideW) / 2, 10.6, -HALF_LEN - 6);
  const portalInFar = createPortalCurtain(sideW + HIGHWAY.shoulder * 0.6, 20.5, 0x49ddff);
  portalInFar.mesh.position.set((HIGHWAY.medianWidth + sideW) / 2, 10.6, -HALF_LEN - 6);
  const portalOutNear = createPortalCurtain(sideW + HIGHWAY.shoulder * 0.6, 20.5, 0xff69c4);
  portalOutNear.mesh.position.set(-(HIGHWAY.medianWidth + sideW) / 2, 10.6, HALF_LEN + 6);
  group.add(portalIn.mesh, portalOut.mesh, portalInFar.mesh, portalOutNear.mesh);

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

  // Kinetic updater called each frame from main.js
  scene.userData.updateHighway = (dt, t, { inLoad = 0, outLoad = 0, frozen = false } = {}) => {
    if (!frozen) {
      const inSpeed = 0.6 + Math.min(inLoad, 1.5) * 0.75;
      const outSpeed = 0.6 + Math.min(outLoad, 1.5) * 0.75;
      for (const a of arrowMaps) {
        a.map.offset.y = (a.map.offset.y + dt * (a.side > 0 ? inSpeed : outSpeed)) % 1;
      }
    }
    const inInt = 0.45 + Math.min(inLoad, 1.5) * 0.85;
    const outInt = 0.45 + Math.min(outLoad, 1.5) * 0.85;
    portalIn.mat.uniforms.uTime.value = portalInFar.mat.uniforms.uTime.value = t;
    portalOut.mat.uniforms.uTime.value = portalOutNear.mat.uniforms.uTime.value = t;
    portalIn.mat.uniforms.uIntensity.value = portalInFar.mat.uniforms.uIntensity.value = inInt;
    portalOut.mat.uniforms.uIntensity.value = portalOutNear.mat.uniforms.uIntensity.value = outInt;
  };

  // Lane X positions, keyed by lane and direction.
  // Inbound (dir 'in') drives on +X toward +Z; outbound on -X toward -Z.
  const laneX = {};
  LANES.forEach((lane, i) => {
    laneX[lane.key] = { in: laneOffset(i), out: -laneOffset(i) };
  });
  return laneX;
}
