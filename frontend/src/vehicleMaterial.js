import * as THREE from 'three';
import { PANEL } from './coachwork.js';
import { vehicleTextures } from './vehicleTextures.js';

const declarations = `
  varying vec3 vFinish;
  varying vec3 vSurface;
  varying vec3 vLocal;
`;

const maps = `
  uniform sampler2D componentsMap, surfacesMap, spanMap, freightMap, riderMap;
  uniform bool componentsReady, surfacesReady, spanReady, freightReady, riderReady;
  uniform float wheelStyle;
  ${Object.entries(PANEL)
    .map(([name, id]) => `const int ${name.toUpperCase()} = ${id};`)
    .join('\n')}

  vec3 interior(vec2 wind, vec2 side, bool profile) {
    vec3 cabin = vec3(.009,.015,.021);
    if (profile && surfacesReady)
      cabin = texture2D(surfacesMap, vec2(.015,.26)+clamp(side,0.,1.)*vec2(.97,.23)).rgb;
    else if (!profile && componentsReady)
      cabin = texture2D(componentsMap, vec2(.01,.771)+clamp(wind,0.,1.)*vec2(.48,.217)).rgb;
    return cabin*vec3(.55,.67,.72);
  }

  vec3 enamel(vec3 base, vec3 panel) {
    // Tint the stamped metal, keeping the black seals and silver fittings.
    float metal = smoothstep(.58,.94,panel.g);
    return mix(panel * (base*1.92+.014), panel, max(metal,1.-smoothstep(.025,.09,panel.g)));
  }
`;

const panelShader = `
  float roughnessFactor = vFinish.x;
  float emission = vFinish.y;
  float mirror = 0.;
  float x = abs(vLocal.x), y = vLocal.y;
  float z = vLocal.z;
  int part = int(round(vSurface.z));
  vec2 uv = vSurface.xy;
  if (vSurface.z > 0.) {
    // The wheel angle is applied before interpolation, so it has no UV seam.
    diffuseColor.rgb = componentsReady
      ? texture2D(componentsMap,vec2(.125+.25*wheelStyle,.126)-uv*.124).rgb : vec3(.071);
    roughnessFactor = .49;
    emission = .34;
  } else if (part == CARTGLASS) {
    float v = (1.916-y)/.801;
    diffuseColor.rgb = interior(vec2(.5+vLocal.x/1.32,v),vec2(.517+z*.39,v),x>.61);
  } else if (part == HELMET && riderReady) {
    float azimuth = atan(vLocal.x,z-.158);
    vec2 helmet = vec2(.5+azimuth*.321,(2.107-y)/.422);
    diffuseColor.rgb = texture2D(riderMap,vec2(.513,.003)+clamp(helmet,0.,1.)*vec2(.474,.476)).rgb;
    float visor = smoothstep(.13,.22,helmet.y)*(1.-smoothstep(.56,.66,helmet.y))*smoothstep(.095,.205,z);
    roughnessFactor = mix(.31,.098,visor);
    emission = .25;
  } else if (part == LEATHERS && riderReady) {
    vec2 jacket = vec2(.5+vLocal.x*1.39,(1.795-y)/.694);
    if (x>.29 || y<1.12) jacket = vec2(.19+.12*sin(z*12.),fract(y*1.62));
    diffuseColor.rgb = texture2D(riderMap,.012+clamp(jacket,0.,1.)*.476).rgb;
    roughnessFactor = .54;
    emission = .27;
  } else if (part == ENGINE && riderReady) {
    vec2 motor = vec2(.5+(z+.072)/.822,(.95-y)/.62);
    diffuseColor.rgb = texture2D(riderMap,.506+clamp(motor,0.,1.)*.488).rgb;
    roughnessFactor = .395;
    emission = .28;
  } else if (part == FAIRING && riderReady) {
    vec2 cowl = vec2((z-.039)/.774,(1.28-y)/.928);
    float weight = smoothstep(-.012,.05,min(cowl.x,1.-cowl.x))*smoothstep(.16,.322,x);
    vec3 panel = texture2D(riderMap,vec2(.007,.507)+clamp(cowl,0.,1.)*.486).rgb;
    diffuseColor.rgb = mix(diffuseColor.rgb,enamel(diffuseColor.rgb,panel),weight);
    if (y<.55) diffuseColor.rgb *= .25+.75*smoothstep(.48,.5,y+.08*z);
  } else if (part == VENTS && surfacesReady) {
    diffuseColor.rgb = texture2D(surfacesMap,vec2(.07,.764)+uv*vec2(.55,.21)).rgb;
  } else if (part == TREAD && surfacesReady) {
    diffuseColor.rgb = texture2D(surfacesMap,vec2(.01+.98*fract(uv.x*2.),.503+uv.y*.242)).rgb*.64;
  } else if ((part == HEAD || part == TAIL) && componentsReady) {
    bool front = part == HEAD;
    vec2 addr = vec2(front ? .486 : .992,front ? .285 : .271) + vec2(-.477,.191)*uv;
    vec3 lens = texture2D(componentsMap,addr).rgb;
    float projector = front ? 1.-smoothstep(.038,.072,length((uv-vec2(.682,.486))*vec2(1.,.56))) : 0.;
    diffuseColor.rgb = lens + projector*vec3(.68,.81,1.);
    roughnessFactor = .213;
    emission = front ? .44 + 2.9*smoothstep(.47,.92,lens.b)+projector*2. : .72+2.7*lens.r;
  } else if ((part == GRILLE || part == RADIATOR) && componentsReady) {
    vec2 addr = part == GRILLE ? vec2(.005,.516)+uv*vec2(.49,.221) : vec2(.505,.503)+uv*vec2(.49,.238);
    diffuseColor.rgb = texture2D(componentsMap,addr).rgb;
    roughnessFactor = .31;
    emission = .19;
  } else if (part == PLATE && freightReady) {
    diffuseColor.rgb = texture2D(freightMap,vec2(.076,.322)+vec2(.137,.036)*uv).rgb;
    emission = .23;
  } else if ((part == DOORS || part == PATROL) && surfacesReady) {
    float halfDoor = -z+uv.x-.32;
    vec2 door = vec2(.5+(z+.13)/(2.*halfDoor),(.96-.039*z-y)/.727);
    float bound = min(min(door.x,1.-door.x),min(door.y,1.-door.y));
    float weight = smoothstep(-.014,.012,bound)*smoothstep(.78,.871,x);
    vec3 panel = texture2D(surfacesMap,vec2(.003)+clamp(door,0.,1.)*vec2(.994,.245)).rgb;
    diffuseColor.rgb = mix(diffuseColor.rgb,enamel(diffuseColor.rgb,panel),weight);
    // Fine shut lines at the hood and trunk lid, measured in rest space.
    float bonnet = z - halfDoor;
    float cut = abs(x-.709+bonnet*.176);
    float gap = 1.-smoothstep(.002,.011+min(.019,fwidth(cut)),cut);
    diffuseColor.rgb *= 1.-.75*gap*smoothstep(.023,.178,bonnet)*smoothstep(.606,.73,y);
    float trunk = abs(x-.617-.07*(y-.68));
    diffuseColor.rgb *= 1.-.71*(1.-smoothstep(.003,.012,trunk))*step(z,-halfDoor-.58)*smoothstep(.42,.51,y);
    if (part == PATROL && x>.81) {
      float band = abs(y-.637+.033*z);
      float stripe = max(1.-smoothstep(.096,.104,band),1.-smoothstep(.006,.01,abs(band-.124)));
      stripe *= 1.-smoothstep(.95,1.22,abs(z+.12));
      diffuseColor.rgb = mix(diffuseColor.rgb,vec3(.009,.019,.043),stripe);
      vec2 badge = vec2(z-.346,y-.626);
      float radius = length(badge);
      float star = .092+.03*cos(5.*atan(badge.x,badge.y));
      float foil = max(1.-smoothstep(star-.013,star,radius),1.-smoothstep(.004,.009,abs(radius-.136)));
      diffuseColor.rgb = mix(diffuseColor.rgb,vec3(.89,.611,.22),foil);
    }
  } else if (part == TANK) {
    float band = abs(y-2.055);
    float stripe = max(1.-smoothstep(.326,.338,band),1.-smoothstep(.013,.022,abs(band-.401)));
    diffuseColor.rgb = mix(vec3(.32,.344,.37),diffuseColor.rgb,stripe);
    mirror = .72-.55*stripe;
    if (uv.x < .34 && freightReady) {
      vec2 cap = vec2(-vLocal.x,1.991-y)/2.205;
      vec3 valve = texture2D(freightMap, .75+cap*.489).rgb;
      float weight = 1.-smoothstep(.20,.34,uv.x);
      diffuseColor.rgb = mix(diffuseColor.rgb,valve,weight);
      mirror *= 1.-.87*weight;
    }
  } else if (part == TRAILER) {
    if (uv.x < .098 && freightReady) {
      vec2 doors = clamp(vec2(.5-vLocal.x/2.205,(3.09-y)/2.13),0.,1.);
      vec3 panel = texture2D(freightMap,vec2(.502,.002)+doors*.496).rgb;
      diffuseColor.rgb = mix(panel,enamel(diffuseColor.rgb,panel),.47);
      emission += smoothstep(.08,.24,panel.r-panel.g)*1.4;
    } else if (x > 1.06 && componentsReady) {
      vec2 ribs = vec2(fract(uv.x*.37),clamp((3.18-y)/2.28,0.,1.));
      vec3 metal = texture2D(componentsMap,vec2(.505,.753)+ribs*vec2(.491,.243)).rgb;
      diffuseColor.rgb = enamel(diffuseColor.rgb,metal);
    }
  } else if (part <= -3 && part >= -8) {
    bool hatch = vSurface.z < -5.;
    float front = z-.32;
    float back = (hatch ? -1.04 : -.84)-z;
    float rise = 1.6-y;
    float corner = (hatch ? .575 : .613)+rise*.21-x;
    float windscreen = min(max(front,back),corner);
    float side = min(-corner-.058, min(z+(hatch ? 1.085 : .95)+rise*.97,
                         .325+rise*(hatch?1.08:1.46)-z));
    float edge = min(max(side,windscreen),y-.969+.034*z);
    float aa = min(.023,fwidth(edge)+.002);
    float pane = smoothstep(-aa,aa,edge);
    float gasket = 1.-smoothstep(.012,.024,min(edge,abs(z+.265)-.019));
    vec3 cabin = interior(vec2(.5+vLocal.x/1.46,rise/.67),vec2(.5+(z+.26)/2.48,rise/.635),side>0.);
    if (back > 0. && side < 0.) cabin = vec3(.008,.012,.017);
    diffuseColor.rgb = mix(diffuseColor.rgb,cabin*(1.-.84*gasket),pane);
    roughnessFactor = mix(roughnessFactor,.093+gasket*.36,pane);
  } else if (part == -1 || part == -2) {
    bool van = part == -1;
    float depth = uv.y;
    float rake = van ? .69 + (y-1.201)*.866 : .395 + (y-1.456)*.543;
    float sill = van ? 1.22 : 1.44;
    float lintel = van ? 2.067 : 2.336;
    float rear = van ? 1.967 : 2.07;
    vec2 trim = vec2(min(y-sill,lintel-y), rear-depth);
    float frame = min(trim.x,trim.y);
    float pillar = abs(depth-rake-.17)-.032;
    float edge = min(frame,pillar);
    float aa = min(.035,fwidth(edge)+.003);
    float pane = smoothstep(-aa,aa,edge);
    float rubber = 1.-smoothstep(.017,.028,edge);
    float v = (lintel-y)/(lintel-sill);
    vec3 cabin = interior(vec2(.5+vLocal.x/(van?1.91:2.16),v),vec2(.53+(rear-depth)*.33,v),depth>rake+.17);
    diffuseColor.rgb = mix(diffuseColor.rgb,cabin*(1.-rubber*.78),pane);
    roughnessFactor = mix(roughnessFactor,.097+rubber*.42,pane);
    float seam = 1.-smoothstep(.006,.015,abs(depth-rear-.094));
    diffuseColor.rgb *= 1.-.82*seam*smoothstep(.37,.48,y)*(1.-smoothstep(lintel,lintel+.08,y));
    if (van && freightReady) {
      if (depth>5.42) {
        vec2 doors = vec2(.5-vLocal.x/1.816,(2.149-y)/1.836);
        vec3 panel = texture2D(freightMap,.002+clamp(doors,0.,1.)*.496).rgb;
        float weight = smoothstep(5.44,5.534,depth)*(1.-smoothstep(.905,.934,x))*smoothstep(-.014,.01,doors.y);
        float lamp = smoothstep(.05,.16,panel.r-panel.g);
        float plate = step(.149,doors.x)*step(doors.x,.427)*step(.642,doors.y)*step(doors.y,.718);
        vec3 coat = mix(enamel(diffuseColor.rgb,panel),panel,max(lamp,plate));
        diffuseColor.rgb = mix(diffuseColor.rgb,coat,weight);
        emission += lamp*weight*3.3;
        roughnessFactor = mix(roughnessFactor,.11,weight*(1.-smoothstep(.02,.06,panel.g))*step(y-1.21,1.));
      } else {
        vec2 door = vec2((z+2.487)/3.199,(2.177-y)/1.735);
        float edgeDist = min(min(door.x,1.-door.x),min(door.y,1.-door.y));
        float weight = smoothstep(-.004,.014,edgeDist)*smoothstep(.794,.897,x);
        vec3 panel = texture2D(freightMap,vec2(.002,.502)+clamp(door,0.,1.)*.496).rgb;
        diffuseColor.rgb = mix(diffuseColor.rgb,enamel(diffuseColor.rgb,panel),weight);
      }
    }
  }
`;

// Glossy surfaces pick up the suspension cables, sky and roadway. The
// latitude-longitude lookup stays world aligned as the camera orbits.
const reflectionShader = `
  float gloss = 1.-smoothstep(.205,.485,roughnessFactor);
  float glass = 1.-smoothstep(.11,.16,roughnessFactor);
  if (gloss > .0 && spanReady) {
    vec3 eye = normalize(vViewPosition);
    vec3 ray = inverseTransformDirection(reflect(-eye,normal),viewMatrix);
    vec2 skyUV = vec2(atan(ray.z,ray.x)*RECIPROCAL_PI2+.5,.5-asin(clamp(ray.y,-1.,1.))*RECIPROCAL_PI);
    vec3 sky = texture2D(spanMap,skyUV,roughnessFactor*3.).rgb;
    sky *= 1.26+pow(max(sky.r,sky.b),4.)*2.1;
    float fresnel = pow(1.-clamp(dot(eye,normal),0.,1.),4.);
    float chrome = smoothstep(.28,.57,diffuseColor.g)*(1.-smoothstep(.19,.21,roughnessFactor));
    float strength = max(mirror,chrome*.56)+.066+glass*.167;
    outgoingLight *= 1.-.48*max(mirror,chrome);
    outgoingLight += sky * gloss * mix(strength,.72,fresnel);
  }
  // Apply a soft shoulder to reflections before adding the actual lamps.
  float peak = max(outgoingLight.r,max(outgoingLight.g,outgoingLight.b));
  outgoingLight *= .87/(1.+max(peak-.43,0.)*.91);
  outgoingLight += diffuseColor.rgb*emission;
  outgoingLight *= .47+.53*smoothstep(.025,.79,y);
  outgoingLight *= mix(.32,1.,vFinish.z);
  #include <opaque_fragment>
`;

export function vehicleMaterial(type = 'sedan', distant = false) {
  const textures = vehicleTextures();
  const options = { vertexColors: true, metalness: 0.22, envMapIntensity: 0.145 };
  const mat = distant
    ? new THREE.MeshStandardMaterial(options)
    : new THREE.MeshPhysicalMaterial({ ...options, clearcoat: 0.36, clearcoatRoughness: 0.262 });
  const wheelStyle = ['van', 'truck', 'convoy', 'cart'].includes(type)
    ? 1
    : type === 'motorcycle'
      ? 2
      : type === 'sedan'
        ? 3
        : 0;
  mat.onBeforeCompile = (shader) => {
    Object.assign(shader.uniforms, textures, { wheelStyle: { value: wheelStyle } });
    shader.vertexShader =
      declarations +
      'attribute vec4 finish;\nattribute vec3 surface;\n' +
      shader.vertexShader
        .replace(
          '#include <color_vertex>',
          `
        vColor = color * mix(vec3(1.), instanceColor, finish.x);
        float brightness = max(instanceColor.r,max(instanceColor.g,instanceColor.b));
        vFinish = vec3(finish.yz,smoothstep(.095,.15,brightness));
        vLocal = position;
        vSurface = surface;
        float distanceAlongRoad = instanceMatrix[3].z * sign(instanceMatrix[0].x);
        if (surface.z == ${PANEL.tread}.0) {
          vSurface.x += distanceAlongRoad * finish.z;
          vFinish.y = 0.;
        }
        if (surface.z>0.) {
          float a = distanceAlongRoad * surface.z;
          vSurface.xy = mat2(cos(a),sin(a),-sin(a),cos(a))*surface.xy;
        }
      `,
        )
        .replace(
          '#include <beginnormal_vertex>',
          `
        #include <beginnormal_vertex>
        float stretch = length(instanceMatrix[2].xyz) / max(.0001,length(instanceMatrix[0].xyz));
        objectNormal.z *= stretch;
        mat2 rotation;
        if (surface.z == ${PANEL.rotor}.0) {
          float spin = instanceMatrix[3].z*sign(surface.x*surface.y)*1.86;
          rotation = mat2(cos(spin),sin(spin),-sin(spin),cos(spin));
          objectNormal.xz = rotation * objectNormal.xz;
        }
      `,
        )
        .replace(
          '#include <begin_vertex>',
          `
        vec3 transformed = position;
        if (surface.z == ${PANEL.rotor}.0) transformed.xz = rotation*(position.xz-surface.xy)+surface.xy;
        transformed.z += finish.w * (1. / max(stretch,.0001) - 1.);
      `,
        );
    shader.fragmentShader =
      declarations +
      maps +
      shader.fragmentShader
        .replace('#include <roughnessmap_fragment>', panelShader)
        .replace('#include <opaque_fragment>', reflectionShader);
  };
  return mat;
}

// The segmented diffuser is opaque. Pulse its LED output so the dark
// housing and individual reflectors remain visible between flashes.
export function lightBarMaterial() {
  const mat = new THREE.MeshBasicMaterial();
  mat.onBeforeCompile = (shader) => {
    shader.vertexShader =
      'varying vec3 vBar;\n' +
      shader.vertexShader.replace('#include <begin_vertex>', '#include <begin_vertex>\n vBar = position;');
    shader.fragmentShader =
      'varying vec3 vBar;\n' +
      shader.fragmentShader.replace(
        '#include <opaque_fragment>',
        `
        float line = abs(vBar.y);
        float mask = 1.-smoothstep(.029,.042,line);
        float cell = abs(fract(vBar.x*12.)-.5);
        float led = (1.-smoothstep(.235,.449,cell))*(1.-smoothstep(.012,.028,line));
        vec3 lens = outgoingLight*(.32+led*2.52)*opacity;
        outgoingLight = mix(vec3(.018,.024,.037),lens,mask);
        #include <opaque_fragment>
      `,
      );
  };
  return mat;
}
