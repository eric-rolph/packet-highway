import * as THREE from 'three';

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

function sky() {
  const mesh = new THREE.Mesh(
    new THREE.SphereGeometry(1100, 48, 32),
    new THREE.ShaderMaterial({
      side: THREE.BackSide,
      depthWrite: false,
      vertexShader: `varying vec3 ray;
        void main() {
          ray = position;
          gl_Position = projectionMatrix * vec4(mat3(viewMatrix)*position,1.);
        }`,
      fragmentShader: `varying vec3 ray;
        ${noise}
        void main() {
          vec3 d = normalize(ray);
          float h = max(d.y,0.);
          float glow = pow(max(d.z,0.),5.);
          vec3 horizon = mix(vec3(.18,.135,.29),vec3(1.25,.34,.18),glow);
          vec3 sky = mix(horizon,vec3(.054,.05,.165),smoothstep(.0,.17,h));
          sky = mix(sky,vec3(.005,.012,.05),smoothstep(.12,.39,h));
          vec2 uv = d.xz/(h+.05)*vec2(.65,1.6);
          float clouds = valueNoise(uv)+.4*valueNoise(uv*3.)+.19*valueNoise(uv*7.);
          sky += vec3(.23,.075,.055)*smoothstep(.84,1.25,clouds)*exp(-h*7.);
          float r = distance(d,normalize(vec3(.048,.157,1.)));
          sky += vec3(.45,.23,.16)*exp(-r*16.);
          sky += vec3(1.8,1.28,.8)*(1.-smoothstep(.029,.031,r));
          gl_FragColor = vec4(sky,1.);
        }`,
    }),
  );
  mesh.renderOrder = -10;
  mesh.frustumCulled = false;
  return mesh;
}

// A different window grid, banding, light temperature and crown on each
// building. Derivatives fade windows to their average at orbital distances.
function skyline() {
  let seed = 73;
  const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const blocks = [];
  function tower(x, z, distant) {
    const w = 10 + rand() * 21,
      d = 13 + rand() * 16;
    const h = 17 + rand() ** 2 * (distant ? 129 : 75) * (Math.abs(x) < 85 ? 0.53 : 1);
    blocks.push([x, h / 2 - 12, z, w, h, d]);
    if (h > 60) {
      blocks.push([x, h - 9, z, w * 0.73, 6, d * 0.75]);
      if (rand() > 0.5) blocks.push([x, h + 4, z, 1.2, 21, 1.2]);
    }
  }
  for (const side of [-1, 1]) {
    for (let row = 0; row < 4; row++) {
      for (let j = -11; j <= 11; j++)
        tower(j * 39 + rand() * 14, side * (375 + row * 61 + rand() * 23), row > 0);
    }
    for (let j = -9; j <= 9; j++) tower(side * (293 + rand() * 116), j * 39, false);
  }
  const mat = new THREE.ShaderMaterial({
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
        c = mix(c,vec3(.25,.13,.22),.79*smoothstep(288.,835.,depth));
        gl_FragColor = vec4(c,1.);
      }`,
  });
  const mesh = new THREE.InstancedMesh(new THREE.BoxGeometry(), mat, blocks.length);
  blocks.forEach(([x, y, z, w, h, d], i) =>
    mesh.setMatrixAt(i, new THREE.Matrix4().makeScale(w, h, d).setPosition(x, y, z)),
  );
  return mesh;
}

function water() {
  const mesh = new THREE.Mesh(
    new THREE.PlaneGeometry(3000, 3000),
    new THREE.ShaderMaterial({
      vertexShader: `varying vec3 world;
      void main(){
        world = (modelMatrix * vec4(position,1.)).xyz;
        gl_Position = projectionMatrix * viewMatrix * vec4(world,1.);
      }`,
      fragmentShader: `varying vec3 world;
      ${noise}
      void main() {
        vec3 d = normalize(world-cameraPosition);
        float wave = valueNoise(world.xz*vec2(.28,1.3));
        float stripe = valueNoise(world.zx*vec2(.016,.058)+wave*.19);
        vec3 reflection = mix(vec3(.065,.19,.38),vec3(.54,.15,.11),stripe);
        vec3 bay = vec3(.006,.021,.057)+reflection*wave*pow(stripe,4.);
        bay += vec3(.24,.1,.064)*pow(max(d.z,0.),8.)*wave;
        gl_FragColor = vec4(mix(bay,vec3(.01,.017,.05),smoothstep(.35,1.,-d.y)),1.);
      }`,
    }),
  );
  mesh.rotation.x = -Math.PI / 2;
  mesh.position.y = -12;
  return mesh;
}

export function addHarbor(scene) {
  scene.add(sky(), skyline(), water());
}
