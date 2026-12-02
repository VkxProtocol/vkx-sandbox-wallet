import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FORBIDDEN_PATTERNS = [
  new RegExp('-----BEGIN [A-Z ]*PRI' + 'VATE KEY-----'),
  new RegExp('SOLANA_TREASURY_' + 'SECRET'),
  new RegExp('EVM_TREASURY_PRIVATE_' + 'KEY'),
  new RegExp('api\\.vkinha\\.com', 'i'),
  new RegExp('vkxtech\\.com\\.br/admin', 'i'),
];

let errors = 0;
function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'dist' || entry.name === 'artifacts') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
      continue;
    }
    if (entry.name === '.env') {
      console.error('FORBIDDEN FILE: .env found in candidate repo');
      errors++;
      continue;
    }
    if (/\.(ts|js|mjs|cjs|json|md|html|yml|yaml|py)$/i.test(entry.name)) {
      const text = fs.readFileSync(full, 'utf8');
      for (const rx of FORBIDDEN_PATTERNS) {
        if (rx.test(text)) {
          console.error(`SECRET/INTERNAL PATTERN MATCH in ${path.relative(ROOT, full)}: ${rx}`);
          errors++;
        }
      }
    }
  }
}

walk(ROOT);
if (errors > 0) process.exit(1);
console.log('verify:public passed — zero secrets or hardcoded testnet keys detected.');
