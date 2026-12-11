// Builds docs/llms-full.txt: llms.txt plus the agent README, the agent skill and
// the design section of the main README, so a model can read it all in one fetch.
//
//   node docs/build-llms.mjs
import { readFile, writeFile } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFile(join(root, p), 'utf8');

const index = await read('docs/llms.txt');
const agent = await read('packages/agent/README.md');
const skill = (await read('plugin/skills/pqmail/SKILL.md')).replace(/^---\n[\s\S]*?\n---\n/, '');
const main = await read('README.md');
const start = main.indexOf('## Design');
const end = main.indexOf('\n## ', start + 1);
const design = main.slice(start, end === -1 ? undefined : end);

const out = [
  index.trim(),
  '---',
  '# Agent server (packages/agent/README.md)',
  agent.replace(/^# .*\n/, '').trim(),
  '---',
  '# Agent skill (plugin/skills/pqmail/SKILL.md)',
  skill.replace(/^# .*\n/, '').trim(),
  '---',
  `# ${design.trim().replace(/^## /, '')}`,
].join('\n\n') + '\n';

await writeFile(join(root, 'docs', 'llms-full.txt'), out);
console.log(`docs/llms-full.txt: ${out.length} chars`);
