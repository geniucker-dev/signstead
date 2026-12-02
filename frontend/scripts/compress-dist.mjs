import { readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { extname, join, resolve } from 'node:path';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';

const root = resolve(process.env.SIGNSTEAD_FRONTEND_OUT_DIR ?? 'dist');
const areas = ['console', 'auth'];
const compressible = new Set(['.js', '.css', '.svg']);

async function compressAssets(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      await compressAssets(path);
    } else if (entry.isFile() && compressible.has(extname(entry.name))) {
      const content = await readFile(path);
      await writeFile(path + '.br', brotliCompressSync(content, {
        params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
      }));
      await writeFile(path + '.gz', gzipSync(content, { level: 9 }));
    }
  }
}

for (const area of areas) {
  await compressAssets(join(root, area, 'assets'));
}

// Remove output from the previous build layout. A custom output directory
// may also contain unrelated files, so only remove known generated paths.
for (const legacy of ['assets', 'console.html', 'auth.html']) {
  await rm(join(root, legacy), { recursive: true, force: true });
}
