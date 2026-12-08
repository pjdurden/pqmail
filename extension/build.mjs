// Builds the unpacked extension into dist/.
import { build } from 'esbuild';
import { cp, rm, mkdir } from 'node:fs/promises';

await rm('dist', { recursive: true, force: true });
await mkdir('dist', { recursive: true });
await cp('static', 'dist', { recursive: true });

const common = { bundle: true, minify: false, target: 'chrome111', legalComments: 'none', logLevel: 'warning' };
await build({ ...common, entryPoints: ['src/background.js'], outfile: 'dist/background.js', format: 'esm' });
await build({
  ...common, format: 'iife', outdir: 'dist', entryNames: '[name]',
  entryPoints: ['src/content.js', 'src/ui/editor.js', 'src/ui/viewer.js', 'src/ui/popup.js', 'src/ui/options.js'],
});
console.log('Built dist/');
