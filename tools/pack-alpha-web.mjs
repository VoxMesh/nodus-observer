import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { transformSync } from 'esbuild';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const work = join(repo, 'out');
const source = resolve(join(repo, 'web', 'alpha'));
const moduleOrder = ['settings-model.mjs', 'device-api.mjs', 'strings.mjs', 'view.mjs', 'radio-catalog.mjs', 'region-proposal.mjs', 'app.mjs'];
const names = ['index.html', 'device.css', ...moduleOrder];
const files = new Map(await Promise.all(names.map(async name => [name, await readFile(join(source, name))])));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const metadata = (file, bytes) => ({ file, bytes: bytes.length, sha256: hash(bytes) });

// Group each language for Deflate. Keep byte-for-byte source hashes in the manifest.
// Only the static strings module is transformed, and its complete result is checked.
async function packedStrings() {
  const raw = files.get('strings.mjs').toString('utf8');
  assert(/^\/\/[^\n]*\nexport const strings = \{[\s\S]*\};\s*$/.test(raw));
  const moduleUrl = code => 'data:text/javascript;base64,' + Buffer.from(code).toString('base64');
  const {strings} = await import(moduleUrl(raw));
  const keys = Object.keys(strings);
  const columns = Array.from({length:5}, (_,i) => keys.map(k => strings[k][i]));
  const packed = 'const columns = ' + JSON.stringify(columns) + ';\nexport const strings = Object.fromEntries('
    + JSON.stringify(keys) + '.map((k,i)=>[k,columns.map(c=>c[i])]));';
  assert.deepEqual((await import(moduleUrl(packed))).strings, strings);
  return packed;
}
const dictionary = await packedStrings();
function singlePage() {
  const imports = /^import\s+(\{[^}]+\})\s+from\s+['"]\.\/([\w.-]+\.mjs)['"];?$/gm;
  const exports = /^export\s+(?=(?:const|let|function|class)\s+([A-Za-z_$][\w$]*))/gm;
  const assembled = new Map();
  const lines = ['const modules = Object.create(null);'];
  for (const name of moduleOrder) {
    const published = [];
    let code = name === 'strings.mjs' ? dictionary : files.get(name).toString('utf8');
    for (const [, binding, dependency] of code.matchAll(imports)) {
      assert(assembled.has(dependency), `Missing earlier dependency ${dependency} for ${name}`);
      for (const item of binding.slice(1, -1).split(',').map(value => value.trim()).filter(Boolean)) {
        assert(assembled.get(dependency).includes(item.split(/\s+as\s+/)[0]), `Missing export ${item} from ${dependency}`);
      }
    }
    code = code.replace(imports, (_, binding, dependency) => `const ${binding.replace(/\bas\b/g, ':')} = modules[${JSON.stringify(dependency)}];`);
    code = code.replace(exports, (_, item) => { published.push(item); return ''; });
    assert(!/^(?:import|export)\s/m.test(code), `Unsupported module declaration in ${name}`);
    assembled.set(name, published);
    lines.push(`modules[${JSON.stringify(name)}] = (() => {\n${code}\nreturn {${published.join(', ')}};\n})();`);
  }
  const html = files.get('index.html').toString('utf8');
  const stylesheet = '<link rel="stylesheet" href="./device.css">';
  const script = '<script type="module" src="./app.mjs"></script>';
  assert(html.includes(stylesheet) && html.includes(script), 'Expected one device stylesheet and module entry');
  const options = { minify: true, charset: 'utf8', target: 'es2022', legalComments: 'inline' };
  const js = transformSync(lines.join('\n'), { ...options, loader: 'js' }).code;
  const css = transformSync(files.get('device.css').toString('utf8'), { ...options, loader: 'css' }).code;
  // Drop tag indentation only in the static template, before injecting JS and CSS.
  const compact = html.replace(/<(pre|textarea)\b[^>]*>[\s\S]*?<\/\1>|\n +(?=<)/gi,
    token => token.startsWith('<') ? token : '\n');
  const body = compact.replace(stylesheet, () => `<style>${css}</style>`)
    .replace(script, () => `<script type="module">${js.replace(/<\/script/gi, '<\\/script')}</script>`);
  return Buffer.from(body);
}

const body = singlePage();
const zipped = gzipSync(body, { level: 9 });
// This limits the compressed device UI in flash. The firmware build checks the entire app slot independently.
const budgetBytes = 96 * 1024;
const warningBytes = Math.ceil(budgetBytes * 0.8);
assert(zipped.length <= budgetBytes, `Packed WebUI uses ${zipped.length} bytes, budget ${budgetBytes}`);
if (zipped.length >= warningBytes) {
  console.warn(`WebUI gzip: ${zipped.length} of ${budgetBytes} bytes used, ${budgetBytes - zipped.length} remaining`);
}
const asset = { ...metadata('index.html', body), path: '/', mime: 'text/html; charset=utf-8',
  gzip_bytes: zipped.length, gzip_sha256: hash(zipped) };

const folder = resolve(join(work, 'packed'));
await mkdir(folder, { recursive: true });
await writeFile(join(folder, 'index.html'), body);
await writeFile(join(folder, 'index.html.gz'), zipped);
console.log(JSON.stringify(asset, null, 2));
