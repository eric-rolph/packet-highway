// Renderer, camera, lights, post-processing, orbit controls, camera presets,
// and dynamic atmosphere transitions (Twilight, Cyber Rain, Midnight, Sunset).
//
// The look: twilight highway. ACES tone mapping + bloom make every emissive
// element (headlights, strobes, gates, lane glow, hazard wrecks) actually
// glow; a PMREM room environment gives bodies and glass real reflections.
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { ShaderPass } from 'three/addons/postprocessing/ShaderPass.js';
import { FXAAShader } from 'three/addons/shaders/FXAAShader.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';
import { addHarbor } from './harbor.js';
import { ATMOSPHERES, HALF_LEN } from './config.js';

// 1 = overview · 2 = top-down "barcode timeline" · 3 = gate-level view · 6 = road-level chase deck
const PRESETS = {
  get 1() {
    // Portrait screens need a sight line along the median to see both lanes.
    return window.innerWidth / window.innerHeight < 1
      ? { pos: [-2, 27, -125], target: [0, 0, -10] }
      : { pos: [-12, 15, -84], target: [10, 0, -17] };
  },
  2: { pos: [0, 540, 31], target: [0, 0, 30] },
  3: { pos: [31, 12, 210], target: [2, 1, HALF_LEN + 6] },
  6: { pos: [-3.2, 4.1, -68], target: [8.5, 2.2, 55] },
};

export function createScene(canvas, { onCameraMode } = {}) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(window.innerWidth, window.innerHeight);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = ATMOSPHERES.twilight.exposure;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(ATMOSPHERES.twilight.bg);
  scene.fog = new THREE.Fog(
    ATMOSPHERES.twilight.fog,
    ATMOSPHERES.twilight.fogNear,
    ATMOSPHERES.twilight.fogFar,
  );
  const harbor = addHarbor(scene);

  // image-based lighting: cheap reflections on car bodies and glass
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = ATMOSPHERES.twilight.envInt;
  pmrem.dispose();

  const camera = new THREE.PerspectiveCamera(55, window.innerWidth / window.innerHeight, 0.5, 2000);
  camera.position.set(...PRESETS[1].pos);

  const controls = new OrbitControls(camera, canvas);
  controls.target.set(...PRESETS[1].target);
  controls.enableDamping = true;
  controls.dampingFactor = 0.06;
  controls.maxPolarAngle = 1.52;
  controls.minDistance = 8;
  controls.maxDistance = 760;

  const hemi = new THREE.HemisphereLight(
    ATMOSPHERES.twilight.hemiSky,
    ATMOSPHERES.twilight.hemiGround,
    ATMOSPHERES.twilight.hemiInt,
  );
  scene.add(hemi);
  const sun = new THREE.DirectionalLight(ATMOSPHERES.twilight.sunColor, ATMOSPHERES.twilight.sunInt);
  sun.position.set(140, 220, 90);
  scene.add(sun);
  const rim = new THREE.DirectionalLight(ATMOSPHERES.twilight.rimColor, ATMOSPHERES.twilight.rimInt);
  rim.position.set(-120, 60, -160);
  scene.add(rim);

  // starfield shell with gentle twinkle
  let starMat;
  {
    const n = 1400;
    const pos = new Float32Array(n * 3);
    for (let i = 0; i < n; i++) {
      const r = 650 + Math.random() * 350;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(Math.random() * 0.78); // bias above the horizon
      pos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      pos[i * 3 + 1] = Math.abs(r * Math.cos(phi)) + 140;
      pos[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    starMat = new THREE.PointsMaterial({
      color: 0x9db4d8, size: 1.45, sizeAttenuation: false, transparent: true, opacity: 0.46, fog: false,
    });
    const stars = new THREE.Points(g, starMat);
    stars.raycast = () => {};
    scene.add(stars);
  }

  // post-processing: render -> bloom -> output (tone map + color space)
  const composer = new EffectComposer(renderer);
  composer.setPixelRatio(renderer.getPixelRatio());
  composer.addPass(new RenderPass(scene, camera));
  const bloom = new UnrealBloomPass(
    new THREE.Vector2(window.innerWidth, window.innerHeight), ATMOSPHERES.twilight.bloom, 0.45, 0.85);
  composer.addPass(bloom);
  composer.addPass(new OutputPass());
  // Resolve subpixel trim and bridge cables after tone mapping.
  const fxaa = new ShaderPass(FXAAShader);
  composer.addPass(fxaa);
  function updateResolution() {
    const ratio = renderer.getPixelRatio();
    fxaa.uniforms.resolution.value.set(1 / (window.innerWidth * ratio), 1 / (window.innerHeight * ratio));
  }
  updateResolution();

  // smooth camera-preset tweens + chase cam + auto-orbit; drag cancels all
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  let preset = 1;
  let tween = null;
  let chase = null; // () => vehicle rec | null
  let orbit = null; // {a, r, h} slow cinematic orbit
  controls.addEventListener('start', () => {
    tween = null; chase = null; orbit = null;
    preset = null;
    onCameraMode?.(null);
  });

  function setPreset(n) {
    const p = PRESETS[n];
    if (!p) return;
    chase = null;
    orbit = null;
    preset = n;
    onCameraMode?.(n);
    if (reducedMotion.matches) {
      tween = null;
      camera.position.set(...p.pos);
      controls.target.set(...p.target);
      return;
    }
    tween = {
      t0: performance.now(),
      fromPos: camera.position.clone(), toPos: new THREE.Vector3(...p.pos),
      fromTarget: controls.target.clone(), toTarget: new THREE.Vector3(...p.target),
    };
  }

  /** Smoothly fly the camera to inspect a world coordinate (e.g. breakdown). */
  function focusTarget(x, y, z) {
    chase = null;
    orbit = null;
    preset = null;
    onCameraMode?.(null);
    const side = x >= 0 ? -1 : 1;
    const toTarget = new THREE.Vector3(x, y + 1.2, z);
    const toPos = new THREE.Vector3(x + side * 22, Math.max(y + 11, 10), z - 28);
    if (reducedMotion.matches) {
      tween = null;
      camera.position.copy(toPos);
      controls.target.copy(toTarget);
      return;
    }
    tween = {
      t0: performance.now(),
      fromPos: camera.position.clone(), toPos,
      fromTarget: controls.target.clone(), toTarget,
    };
  }

  /** Follow a vehicle: getter returns its rec each frame, null when gone. */
  function setChase(getter) {
    tween = null;
    orbit = null;
    chase = getter;
    preset = 4;
    onCameraMode?.(4);
  }

  /** Slow cinematic orbit (b-roll). Enters from the current camera pose. */
  function setOrbit() {
    tween = null;
    chase = null;
    const dx = camera.position.x - controls.target.x;
    const dz = camera.position.z - controls.target.z;
    orbit = {
      a: Math.atan2(dx, dz),
      r: Math.min(Math.max(Math.hypot(dx, dz), 200), 430),
      h: Math.min(Math.max(camera.position.y, 70), 240),
    };
    preset = 5;
    onCameraMode?.(5);
  }

  let activeAtmosphere = 'twilight';
  function setAtmosphere(name) {
    const a = ATMOSPHERES[name];
    if (!a) return activeAtmosphere;
    activeAtmosphere = name;
    scene.background.setHex(a.bg);
    scene.fog.color.setHex(a.fog);
    scene.fog.near = a.fogNear;
    scene.fog.far = a.fogFar;
    hemi.color.setHex(a.hemiSky);
    hemi.groundColor.setHex(a.hemiGround);
    hemi.intensity = a.hemiInt;
    sun.color.setHex(a.sunColor);
    sun.intensity = a.sunInt;
    rim.color.setHex(a.rimColor);
    rim.intensity = a.rimInt;
    bloom.strength = a.bloom;
    renderer.toneMappingExposure = a.exposure;
    scene.environmentIntensity = a.envInt;
    starMat.opacity = name === 'rain' ? 0.08 : name === 'midnight' ? 0.72 : name === 'sunset' ? 0.25 : 0.46;
    harbor.setAtmosphere(name);
    return activeAtmosphere;
  }

  const _chasePos = new THREE.Vector3();
  const _chaseTarget = new THREE.Vector3();
  let lastNow = performance.now();

  function update(now) {
    const dt = Math.min((now - lastNow) / 1000, 0.1);
    const t = now / 1000;
    lastNow = now;
    harbor.update(dt, t);
    if (chase) {
      const r = chase();
      if (!r) {
        chase = null;
        setPreset(1); // the vehicle reached its gate — drift back to overview
      } else {
        const d = r.dirSign;
        const side = r.x >= 0 ? -1 : 1;
        const height = r.yBase || 0;
        const distance = 8 + .53 * r.len;
        _chasePos.set(r.x + side * 4.2, height + 4.5, r.z - d * distance);
        _chaseTarget.set(r.x, height + 1.25, r.z + d * 6);
        const k = reducedMotion.matches ? 1 : 1 - Math.exp(-11 * dt);
        camera.position.lerp(_chasePos, k);
        controls.target.lerp(_chaseTarget, k);
      }
    } else if (orbit) {
      orbit.a += dt * 0.05;
      camera.position.set(
        controls.target.x + Math.sin(orbit.a) * orbit.r,
        orbit.h,
        controls.target.z + Math.cos(orbit.a) * orbit.r,
      );
    } else if (tween) {
      const a = Math.min((now - tween.t0) / 1100, 1);
      const e = a < 0.5 ? 2 * a * a : 1 - ((-2 * a + 2) ** 2) / 2;
      camera.position.lerpVectors(tween.fromPos, tween.toPos, e);
      controls.target.lerpVectors(tween.fromTarget, tween.toTarget, e);
      if (a >= 1) tween = null;
    }
    controls.update();
  }

  window.addEventListener('resize', () => {
    const portrait = camera.aspect < 1;
    camera.aspect = window.innerWidth / window.innerHeight;
    if (preset === 1 && portrait !== (camera.aspect < 1)) setPreset(1);
    camera.updateProjectionMatrix();
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(window.innerWidth, window.innerHeight);
    composer.setPixelRatio(renderer.getPixelRatio());
    composer.setSize(window.innerWidth, window.innerHeight);
    updateResolution();
  });

  return {
    renderer, scene, camera, controls, composer,
    setPreset, setChase, setOrbit, focusTarget, setAtmosphere, update,
  };
}
