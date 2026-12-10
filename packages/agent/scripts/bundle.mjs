// Bundles the MCP server into one dependency-free file for the Claude Code plugin.
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '..', '..', '..', 'plugin', 'server', 'pqmail-agent.mjs');
await build({
  entryPoints: [join(here, '..', 'src', 'cli.js')],
  outfile: out,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  legalComments: 'none',
  logLevel: 'warning',
  // Some bundled CommonJS dependencies call require(); give ESM output a working one.
  banner: { js: "import { createRequire as __pqCreateRequire } from 'node:module'; const require = __pqCreateRequire(import.meta.url);" },
});
console.log(`Built ${out}`);
