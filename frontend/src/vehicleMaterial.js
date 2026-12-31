import * as THREE from 'three';

// Extra local coordinates on wheel faces let every axle roll at the
// vehicle's actual road speed (including reverse travel, replay and seeks).
const finishShader = `
  if (vRim.z > 0.) {
    vec2 uv = vRim.xy;
    float radius = length(uv);
    float angle = atan(uv.y,uv.x) - vRim.z;
    float phase = abs(fract(angle * 1.114085 + .06 * radius) - .5);
    float aa = clamp(fwidth(radius),.003,.12);
    float spoke = 1. - smoothstep(.035,.06+aa,phase*radius);
    float lip = smoothstep(.54-aa,.56+aa,radius);
    float hub = 1.-smoothstep(.125,.14+aa,radius);
    float rotor = smoothstep(.25,.29,radius)*(1.-smoothstep(.46,.49,radius));
    vec3 steel = vec3(.05,.065,.084) + rotor*.1;
    vec3 rim = mix(steel,vec3(.65,.71,.78),max(spoke,max(hub,lip)));
    rim *= 1.-.65*smoothstep(.605,.65,radius);
    rim *= .64 + .36*uv.y + .44*abs(uv.x);
    outgoingLight = mix(rim,vec3(.19,.22,.26),smoothstep(.07,.24,fwidth(radius)));
  } else {
    // Soften the studio highlights and add the harbor sky's horizontal
    // reflection across curved clear coat, glass and brushed metal.
    float gloss = 1.-smoothstep(.18,.49,vFinish.x);
    vec3 ray = inverseTransformDirection(reflect(-normalize(vViewPosition), normal),viewMatrix);
    float horizon = exp(-abs(ray.y-.09)*10.);
    float warm = pow(max(ray.z,0.),4.);
    vec3 sky = mix(vec3(.22,.38,.65),vec3(1.,.53,.32),warm);
    float fresnel = pow(1.-clamp(dot(normalize(vViewPosition),normal),0.,1.),3.);
    float darkGlass = 1.-smoothstep(.1,.16,vFinish.x);
    vec3 reflected = sky*(horizon + .18*smoothstep(.0,.14,ray.y));
    outgoingLight = min(outgoingLight, .72*diffuseColor.rgb+.22);
    outgoingLight += gloss*reflected*(.17+.52*fresnel+.38*darkGlass);
    outgoingLight += diffuseColor.rgb*vFinish.y;
  }
  outgoingLight *= mix(.32,1.,vFinish.z);
  #include <opaque_fragment>
`;

export function vehicleMaterial() {
  const mat = new THREE.MeshStandardMaterial({ vertexColors: true, metalness: 0.29, envMapIntensity: 0.38 });
  mat.onBeforeCompile = (shader) => {
    const varyings = 'varying vec3 vFinish;\nvarying vec3 vRim;\n';
    shader.vertexShader =
      varyings +
      'attribute vec4 finish;\nattribute vec3 wheel;\n' +
      shader.vertexShader
        .replace(
          '#include <color_vertex>',
          `
        vColor = color * mix(vec3(1.), instanceColor, finish.x);
        float brightness = max(instanceColor.r,max(instanceColor.g,instanceColor.b));
        vFinish = vec3(finish.yz,smoothstep(.095,.15,brightness));
        float distanceAlongRoad = instanceMatrix[3].z * sign(instanceMatrix[0].x);
        vRim = vec3(wheel.xy, wheel.z > 0. ? 1. + mod(-distanceAlongRoad*wheel.z,6.2831853) : 0.);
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
        .replace('#include <roughnessmap_fragment>', 'float roughnessFactor = vFinish.x;')
        .replace('#include <opaque_fragment>', finishShader);
  };
  return mat;
}
