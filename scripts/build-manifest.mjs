// Writes the Outlook manifest for the site the panel is published on.
// Usage: ADDIN_BASE_URL=https://<owner>.github.io/<repo> node scripts/build-manifest.mjs [output]
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const base = (process.env.ADDIN_BASE_URL ?? '').trim().replace(/\/+$/, '');
if (!/^https:\/\/[^/\s"<>]+/.test(base)) {
  console.error('ADDIN_BASE_URL must be set to the https:// address the panel is published at.');
  process.exit(1);
}

const output = process.argv[2] ?? 'dist/manifest.xml';
const template = readFileSync(new URL('../manifest.template.xml', import.meta.url), 'utf8');
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, template.replaceAll('{{BASE_URL}}', base));
console.log(`Wrote ${output} for ${base}`);
