import * as THREE from 'three';

// Extra local coordinates on wheel faces let every axle roll at the
// vehicle's actual road speed (including reverse travel, replay and seeks).
const finishShader = `
  if (vSurface.z > 0.) {
    vec2 uv = vSurface.xy;
    float radius = length(uv);
    float angle = atan(uv.y,uv.x) - vSurface.z;
    // Split spokes, annular brake rotor, lug holes and recessed hub.
    float phase = abs(fract(angle * .795775 + .045*radius) - .5);
    float aa = clamp(fwidth(radius),.003,.12);
    float edge = abs(phase - .145 * smoothstep(.13,.41,radius))*radius;
    float spoke = 1.-smoothstep(.012,.017+aa,edge);
    float lip = smoothstep(.553-aa,.567+aa,radius);
    float rotor = smoothstep(.22,.24,radius)*(1.-smoothstep(.47,.488,radius));
    float bolt = 1.-smoothstep(.013,.019+aa,length(vec2(radius-.119,phase*.15)));
    float hub = 1.-smoothstep(.14,.15+aa,radius);
    float glint = pow(abs(sin(atan(uv.y,uv.x)*2.5+.8)),10.);
    vec3 brake = mix(vec3(.009,.014,.02),vec3(.087,.098,.119),rotor);
    vec3 alloy = vec3(.34,.394,.443)*(.8+uv.y*.75+.83*glint);
    alloy *= .56+.44*smoothstep(.005,.014,edge);
    vec3 rim = mix(brake,alloy,max(spoke,max(hub,lip)));
    rim *= 1.-.86*smoothstep(.587,.634,radius);
    rim *= 1.-.97*bolt;
    rim *= .28+.72*smoothstep(.066,.081,radius);
    outgoingLight = mix(rim,vec3(.12,.14,.162),smoothstep(.065,.21,fwidth(radius)));
  } else {
    // Soften the studio highlights and add the harbor sky's horizontal
    // reflection across curved clear coat, glass and brushed metal.
    float gloss = 1.-smoothstep(.18,.49,roughnessFactor);
    vec3 ray = inverseTransformDirection(reflect(-normalize(vViewPosition), normal),viewMatrix);
    float horizon = exp(-abs(ray.y-.09)*10.);
    float warm = pow(max(ray.z,0.),4.);
    vec3 sky = mix(vec3(.22,.38,.65),vec3(1.,.53,.32),warm);
    float fresnel = pow(1.-clamp(dot(normalize(vViewPosition),normal),0.,1.),3.);
    float darkGlass = 1.-smoothstep(.1,.16,roughnessFactor);
    vec3 reflected = sky*(horizon + .18*smoothstep(.0,.14,ray.y));
    outgoingLight = min(outgoingLight, .72*diffuseColor.rgb+.15);
    outgoingLight *= 1.-.45*darkGlass;
    outgoingLight += gloss*reflected*(.16+.44*fresnel+.18*darkGlass);
    outgoingLight += diffuseColor.rgb*vFinish.y;
  }
  outgoingLight *= mix(.32,1.,vFinish.z);
  #include <opaque_fragment>
`;

// Distances from the nose and deck stay fixed when the cargo bay grows.
// Use the cab surface itself for the glass, seals, pillars and door seams.
const cabShader = `
  float roughnessFactor = vFinish.x;
  if (vSurface.z < -2.5) {
    // Paint continuous A/C pillars on the curved canopy. Keep a dark
    // B pillar between side panes and a thin rubber seal around each pane.
    bool hatch = vSurface.z < -5.;
    float x = abs(vSurface.x), z = vSurface.y;
    float y = -vSurface.z - (hatch ? 6. : 3.);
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
    diffuseColor.rgb = mix(diffuseColor.rgb,vec3(.007,.015,.026)*(1.-.74*gasket),pane);
    roughnessFactor = mix(roughnessFactor,.109+gasket*.36,pane);
  } else if (vSurface.z < 0.) {
    bool van = vSurface.z > -1.5;
    float y = vSurface.x, z = vSurface.y;
    float rake = van ? .69 + (y-1.201)*.866 : .395 + (y-1.456)*.543;
    float sill = van ? 1.22 : 1.44;
    float lintel = van ? 2.067 : 2.336;
    float rear = van ? 1.967 : 2.07;
    vec2 trim = vec2(min(y-sill,lintel-y), rear-z);
    float frame = min(trim.x,trim.y);
    float pillar = abs(z-rake-.17)-.032;
    float edge = min(frame,pillar);
    float aa = min(.035,fwidth(edge)+.003);
    float pane = smoothstep(-aa,aa,edge);
    float rubber = 1.-smoothstep(.017,.028,edge);
    diffuseColor.rgb = mix(diffuseColor.rgb, vec3(.006,.014,.027)*(1.-rubber*.69),pane);
    roughnessFactor = mix(roughnessFactor,.097+rubber*.42,pane);
    float seam = 1.-smoothstep(.006,.015,abs(z-rear-.094));
    diffuseColor.rgb *= 1.-.82*seam*smoothstep(.37,.48,y)*(1.-smoothstep(lintel,lintel+.08,y));
  }
`;

export function vehicleMaterial() {
  const mat = new THREE.MeshStandardMaterial({ vertexColors: true, metalness: 0.29, envMapIntensity: 0.38 });
  mat.onBeforeCompile = (shader) => {
    const varyings = 'varying vec3 vFinish;\nvarying vec3 vSurface;\n';
    shader.vertexShader =
      varyings +
      'attribute vec4 finish;\nattribute vec3 surface;\n' +
      shader.vertexShader
        .replace(
          '#include <color_vertex>',
          `
        vColor = color * mix(vec3(1.), instanceColor, finish.x);
        float brightness = max(instanceColor.r,max(instanceColor.g,instanceColor.b));
        vFinish = vec3(finish.yz,smoothstep(.095,.15,brightness));
        float distanceAlongRoad = instanceMatrix[3].z * sign(instanceMatrix[0].x);
        vSurface = vec3(surface.xy, surface.z > 0. ? 1. + mod(-distanceAlongRoad*surface.z,6.2831853) : surface.z);
      `,
        )
        .replace(
          '#include <beginnormal_vertex>',
          `
        #include <beginnormal_vertex>
        float stretch = length(instanceMatrix[2].xyz) / max(.0001,length(instanceMatrix[0].xyz));
        objectNormal.z *= stretch;
      `,
        )
        .replace(
          '#include <begin_vertex>',
          `
        vec3 transformed = position;
        transformed.z += finish.w * (1. / max(stretch,.0001) - 1.);
      `,
        );
    shader.fragmentShader =
      varyings +
      shader.fragmentShader
        .replace('#include <roughnessmap_fragment>', cabShader)
        .replace('#include <opaque_fragment>', finishShader);
  };
  return mat;
}
