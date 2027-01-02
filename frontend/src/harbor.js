import * as THREE from 'three';
import { ATMOSPHERES } from './config.js';

// Render in linear space. The composer handles bloom and the output transform.
const noise = `
  float hash(vec2 p) {
    vec3 p3 = fract(vec3(p.xyx)*vec3(.1031,.103,.0973));
    p3 += dot(p3,p3.yzx+33.33);
    return fract((p3.x+p3.y)*p3.z);
  }
  float valueNoise(vec2 p) {
    vec2 i = floor(p), f = fract(p);
    f = f*f*(3.-2.*f);
    return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),
               mix(hash(i+vec2(0,1)),hash(i+1.),f.x),f.y);
  }
`;

function sky(initial) {
  const mat = new THREE.ShaderMaterial({
    side: THREE.BackSide,
    depthWrite: false,
    uniforms: {
      uTime: { value: 0 },
      uHorizonA: { value: new THREE.Vector3(...initial.horizonA) },
      uHorizonB: { value: new THREE.Vector3(...initial.horizonB) },
      uMid: { value: new THREE.Vector3(...initial.mid) },
      uZenith: { value: new THREE.Vector3(...initial.zenith) },
      uCloud: { value: new THREE.Vector3(...initial.cloud) },
      uSunColor: { value: new THREE.Vector3(...initial.sun) },
      uSunGlow: { value: new THREE.Vector3(...initial.sunGlow) },
      uSunInt: { value: initial.sunInt },
    },
    vertexShader: `varying vec3 ray;
      void main() {
        ray = position;
        gl_Position = projectionMatrix * vec4(mat3(viewMatrix)*position,1.);
      }`,
    fragmentShader: `varying vec3 ray;
      uniform float uTime, uSunInt;
      uniform vec3 uHorizonA, uHorizonB, uMid, uZenith, uCloud, uSunColor, uSunGlow;
      ${noise}
      void main() {
        vec3 d = normalize(ray);
        float h = max(d.y,0.);
        float glow = pow(max(d.z,0.),5.);
        vec3 horizon = mix(uHorizonA,uHorizonB,glow);
        vec3 sky = mix(horizon,uMid,smoothstep(.0,.17,h));
        sky = mix(sky,uZenith,smoothstep(.12,.39,h));
        vec2 drift = vec2(uTime * 0.012, uTime * 0.004);
        vec2 uv = d.xz/(h+.05)*vec2(.65,1.6) + drift;
        float clouds = valueNoise(uv)+.4*valueNoise(uv*3. - drift*.6)+.19*valueNoise(uv*7.);
        sky += uCloud*smoothstep(.84,1.25,clouds)*exp(-h*7.);
        float r = distance(d,normalize(vec3(.048,.157,1.)));
        sky += uSunGlow*exp(-r*16.)*uSunInt;
        sky += uSunColor*(1.-smoothstep(.029,.031,r))*uSunInt;
        gl_FragColor = vec4(sky,1.);
      }`,
  });
  const mesh = new THREE.Mesh(new THREE.SphereGeometry(1100, 48, 32), mat);
  mesh.renderOrder = -10;
  mesh.frustumCulled = false;
  return { mesh, mat };
}

// A different window grid, banding, light temperature and crown on each
// building. Derivatives fade windows to their average at orbital distances.
function skyline(initialFog) {
  let seed = 73;
  const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const blocks = [];
  const beacons = [];
  function tower(x, z, distant) {
    const w = 10 + rand() * 21,
      d = 13 + rand() * 16;
    const h = 17 + rand() ** 2 * (distant ? 129 : 75) * (Math.abs(x) < 85 ? 0.53 : 1);
    blocks.push([x, h / 2 - 12, z, w, h, d]);
    if (h > 60) {
      blocks.push([x, h - 9, z, w * 0.73, 6, d * 0.75]);
      if (rand() > 0.5) {
        blocks.push([x, h + 4, z, 1.2, 21, 1.2]);
        beacons.push([x, h + 14.8, z, rand() * Math.PI * 2]);
      }
    }
  }
  for (const side of [-1, 1]) {
    for (let row = 0; row < 4; row++) {
      for (let j = -11; j <= 11; j++)
        tower(j * 39 + rand() * 14, side * (375 + row * 61 + rand() * 23), row > 0);
    }
    for (let j = -9; j <= 9; j++) tower(side * (293 + rand() * 116), j * 39, false);
  }
  const fogColor = new THREE.Color(initialFog);
  const mat = new THREE.ShaderMaterial({
    uniforms: {
      uFogTint: { value: new THREE.Vector3(fogColor.r, fogColor.g, fogColor.b) },
    },
    vertexShader: `
      varying vec2 wall;
      varying vec3 info;
      varying float depth;
      void main() {
        vec3 p = (instanceMatrix*vec4(position,1.)).xyz;
        vec4 mv = modelViewMatrix*vec4(p,1.);
        depth = -mv.z;
        wall = vec2(abs(normal.x)>.5?p.z:p.x,p.y);
        info = vec3(instanceMatrix[3].x+instanceMatrix[3].z,normal.y,
                    (position.y-.5)*instanceMatrix[1].y);
        gl_Position = projectionMatrix*mv;
      }`,
    fragmentShader: `
      varying vec2 wall;
      varying vec3 info;
      varying float depth;
      uniform vec3 uFogTint;
      ${noise}
      void main() {
        float id = floor(info.x);
        float style = hash(vec2(id,4.));
        vec2 grid = wall/vec2(mix(1.4,3.,style),3.25);
        vec2 cell = floor(grid);
        vec2 f = fract(grid);
        float band = hash(vec2(id,cell.y));
        float open = step(.14,f.x)*step(.34,f.y)*step(f.y,.87);
        float power = hash(cell+id);
        float lit = smoothstep(.74,.89,power+.16*band);
        float aa = smoothstep(.28,.91,max(fwidth(grid.x),fwidth(grid.y)));
        vec3 light = mix(vec3(.25,.65,1.),vec3(1.,.55,.23),step(.55,style+.2*band));
        vec3 c = mix(vec3(.008,.015,.04),vec3(.03,.054,.103),style);
        if (info.y==0.) {
          c += light*mix(lit*open,.1,aa)*(.22+band*.78);
          if (info.z > -1. && style>.61) c += light*.72;
          if (info.z > -1. && style<.07) c += vec3(1.,.019,.06);
        }
        c = mix(c,uFogTint*.9,.79*smoothstep(288.,835.,depth));
        gl_FragColor = vec4(c,1.);
      }`,
  });
  const mesh = new THREE.InstancedMesh(new THREE.BoxGeometry(), mat, blocks.length);
  blocks.forEach(([x, y, z, w, h, d], i) =>
    mesh.setMatrixAt(i, new THREE.Matrix4().makeScale(w, h, d).setPosition(x, y, z)),
  );

  // Subtle aviation warning beacons atop skyline spires
  const beaconPos = new Float32Array(beacons.length * 3);
  const beaconPhase = new Float32Array(beacons.length);
  beacons.forEach(([x, y, z, ph], i) => {
    beaconPos[i * 3] = x;
    beaconPos[i * 3 + 1] = y;
    beaconPos[i * 3 + 2] = z;
    beaconPhase[i] = ph;
  });
  const bGeo = new THREE.BufferGeometry();
  bGeo.setAttribute('position', new THREE.BufferAttribute(beaconPos, 3));
  bGeo.setAttribute('aPhase', new THREE.BufferAttribute(beaconPhase, 1));
  const beaconMat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
    uniforms: { uTime: { value: 0 } },
    vertexShader: `
      attribute float aPhase;
      uniform float uTime;
      varying float vPulse;
      void main() {
        float w = 0.5 + 0.5 * sin(uTime * 1.9 + aPhase);
        vPulse = smoothstep(0.55, 0.98, w);
        vec4 mv = modelViewMatrix * vec4(position, 1.);
        gl_PointSize = clamp(240. / max(-mv.z, 20.), 2.5, 6.5) * (0.7 + 0.6 * vPulse);
        gl_Position = projectionMatrix * mv;
      }`,
    fragmentShader: `
      varying float vPulse;
      void main() {
        float d = length(gl_PointCoord - 0.5);
        float core = smoothstep(0.5, 0.08, d);
        gl_FragColor = vec4(vec3(1.4, 0.24, 0.22) * core * (0.22 + 0.85 * vPulse), core * vPulse);
      }`,
  });
  const beaconPoints = new THREE.Points(bGeo, beaconMat);
  beaconPoints.raycast = () => {};

  return { mesh, mat, beaconPoints, beaconMat };
}

function water(initial) {
  const mat = new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uDeep: { value: new THREE.Vector3(...initial.deep) },
      uReflA: { value: new THREE.Vector3(...initial.reflA) },
      uReflB: { value: new THREE.Vector3(...initial.reflB) },
      uSun: { value: new THREE.Vector3(...initial.sun) },
    },
    vertexShader: `varying vec3 world;
      void main(){
        world = (modelMatrix * vec4(position,1.)).xyz;
        gl_Position = projectionMatrix * viewMatrix * vec4(world,1.);
      }`,
    fragmentShader: `varying vec3 world;
      uniform float uTime;
      uniform vec3 uDeep, uReflA, uReflB, uSun;
      ${noise}
      void main() {
        vec3 d = normalize(world-cameraPosition);
        vec2 t1 = vec2(uTime * 0.22, -uTime * 0.14);
        vec2 t2 = vec2(-uTime * 0.05, uTime * 0.08);
        float wave = valueNoise(world.xz*vec2(.28,1.3) + t1);
        float wave2 = valueNoise(world.xz*vec2(.14,.62) - t1*.6);
        float w = mix(wave, wave2, 0.35);
        float stripe = valueNoise(world.zx*vec2(.016,.058)+w*.19+t2);
        vec3 reflection = mix(uReflA,uReflB,stripe);
        vec3 bay = uDeep+reflection*w*pow(stripe,4.);
        bay += uSun*pow(max(d.z,0.),8.)*w;
        // Subtle cyan (+X) and pink (-X) bridge rail reflections on the water
        float cyanPool = exp(-pow((world.x - 76.) / 58., 2.)) * smoothstep(390., 120., abs(world.z));
        float pinkPool = exp(-pow((world.x + 76.) / 58., 2.)) * smoothstep(390., 120., abs(world.z));
        bay += vec3(0.06, 0.32, 0.45) * cyanPool * (0.28 + 0.72 * w) * 0.45;
        bay += vec3(0.45, 0.09, 0.32) * pinkPool * (0.28 + 0.72 * w) * 0.45;
        gl_FragColor = vec4(mix(bay,uDeep*.85,smoothstep(.35,1.,-d.y)),1.);
      }`,
  });
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(3000, 3000), mat);
  mesh.rotation.x = -Math.PI / 2;
  mesh.position.y = -12;
  return { mesh, mat };
}

export function addHarbor(scene) {
  const init = ATMOSPHERES.twilight;
  const s = sky(init.sky);
  const c = skyline(init.fog);
  const w = water(init.water);
  scene.add(s.mesh, c.mesh, c.beaconPoints, w.mesh);

  return {
    update(_dt, t) {
      s.mat.uniforms.uTime.value = t;
      w.mat.uniforms.uTime.value = t;
      c.beaconMat.uniforms.uTime.value = t;
    },
    setAtmosphere(name) {
      const a = ATMOSPHERES[name] ?? ATMOSPHERES.twilight;
      s.mat.uniforms.uHorizonA.value.set(...a.sky.horizonA);
      s.mat.uniforms.uHorizonB.value.set(...a.sky.horizonB);
      s.mat.uniforms.uMid.value.set(...a.sky.mid);
      s.mat.uniforms.uZenith.value.set(...a.sky.zenith);
      s.mat.uniforms.uCloud.value.set(...a.sky.cloud);
      s.mat.uniforms.uSunColor.value.set(...a.sky.sun);
      s.mat.uniforms.uSunGlow.value.set(...a.sky.sunGlow);
      s.mat.uniforms.uSunInt.value = a.sky.sunInt;
      const fc = new THREE.Color(a.fog);
      c.mat.uniforms.uFogTint.value.set(fc.r, fc.g, fc.b);
      w.mat.uniforms.uDeep.value.set(...a.water.deep);
      w.mat.uniforms.uReflA.value.set(...a.water.reflA);
      w.mat.uniforms.uReflB.value.set(...a.water.reflB);
      w.mat.uniforms.uSun.value.set(...a.water.sun);
    },
  };
}
