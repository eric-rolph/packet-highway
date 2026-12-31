import * as THREE from 'three';

// All instanced pools share one upload per atlas. These paths are also
// inlined as data URLs by the portable viewer build.
const sources = {
  components: './textures/components.webp',
  freight: './textures/freight.webp',
  surfaces: './textures/surfaces.webp',
  rider: './textures/rider.webp',
  span: './textures/span.webp',
};

let shared;
export function vehicleTextures() {
  if (shared) return shared;
  shared = {};
  const loader = new THREE.TextureLoader();
  for (const [id, url] of Object.entries(sources)) {
    const ready = { value: false };
    const texture =
      typeof document === 'undefined'
        ? new THREE.Texture()
        : loader.load(
            url,
            () => {
              ready.value = true;
            },
            undefined,
            () => console.error(`Vehicle texture failed to load: ${id}`),
          );
    texture.flipY = false;
    texture.colorSpace = THREE.SRGBColorSpace;
    texture.anisotropy = 4;
    if (id === 'span') texture.wrapS = THREE.RepeatWrapping;
    shared[id + 'Map'] = { value: texture };
    shared[id + 'Ready'] = ready;
  }
  return shared;
}
