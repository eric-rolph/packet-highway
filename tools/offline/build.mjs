// Generate a portable file from the same modules served by FastAPI / Pages.
import { build } from 'esbuild';
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';

const here = import.meta.dirname;
const root = resolve(here, '../..');
const read = path => readFileSync(resolve(root, path), 'utf8');
const css = execFileSync(process.execPath, ['node_modules/@tailwindcss/cli/dist/index.mjs',
  '-i', 'input.css', '--minify'], { cwd: here, encoding: 'utf8' });
const result = await build({
  absWorkingDir: root, entryPoints: ['frontend/src/main.js'],
  nodePaths: [resolve(here, 'node_modules')], bundle: true, format: 'iife',
  minify: true, write: false,
});
const licenses = ['LICENSE', 'tools/offline/node_modules/three/LICENSE',
  'tools/offline/node_modules/tailwindcss/LICENSE'].map(read).join('\n');
const js = result.outputFiles[0].text
  .replace(/\.\/textures\/[\w-]+\.webp/g, file =>
    'data:image/webp;base64,' + readFileSync(resolve(root, 'frontend', file)).toString('base64'))
  .replace(/<\/script/gi, '<\\/script');
if (!js.includes('data:image/webp;base64,') || js.includes('./textures/')) {
  throw new Error('Failed to inline vehicle texture maps');
}
const html = read('frontend/index.html')
  .replace('<html ', '<html data-standalone ')
  .replace(/<script src="https:\/\/cdn\.jsdelivr[\s\S]*?<\/script>\s*<script type="importmap">[\s\S]*?<\/script>/,
    () => `<style>${css}</style>`)
  .replace('<link rel="stylesheet" href="./hud.css" />', () => `<style>${read('frontend/hud.css')}</style>`)
  .replace(/<script type="module" src="\.\/src\/main\.js">[\s\S]*?<\/body>/,
    () => `<!--\n${licenses}\n-->\n<script>${js}</script>\n</body>`);
if (/<script[^>]+src=|<link rel="stylesheet"|type="importmap"/.test(html)) {
  throw new Error('External assets remain in offline page');
}
writeFileSync(process.argv[2] || resolve(root, 'packet-highway.html'), html);
