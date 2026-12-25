import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { argv } from 'node:process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const here = dirname(fileURLToPath(import.meta.url));

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.gz': 'application/gzip',
  '.wasm': 'application/wasm',
};

const OPEN = ['.woff2', '.gz'];

export const POLICY = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "worker-src 'self' blob:",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

export const HEADERS = {
  'content-security-policy': POLICY,
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};

/** Serves a built site below `prefix` with the headers that README.md asks a host for. */
export function serve({ folder, prefix = '/', port = 0, policy = POLICY }) {
  const headers = { ...HEADERS, 'content-security-policy': policy };
  const root = resolve(folder);
  const server = createServer(async (request, response) => {
    const { pathname } = new URL(request.url, 'http://localhost');
    const inside = pathname.startsWith(prefix) ? decodeURIComponent(pathname.slice(prefix.length)) : null;
    const path = inside === null ? null : normalize(join(root, inside.endsWith('/') || inside === '' ? `${inside}index.html` : inside));
    try {
      if (path === null || !(path === root || path.startsWith(root + sep))) throw new Error('outside');
      const body = await readFile(path);
      const open = OPEN.includes(extname(path)) ? { 'access-control-allow-origin': '*' } : {};
      response.writeHead(200, { ...headers, ...open, 'content-type': TYPES[extname(path)] ?? 'application/octet-stream' });
      response.end(body);
    } catch {
      const body = await readFile(join(root, '404.html')).catch(() => 'Not found');
      response.writeHead(404, { ...headers, 'content-type': TYPES['.html'] });
      response.end(body);
    }
  });
  return new Promise((ready) => {
    server.listen(port, '127.0.0.1', () => ready({ server, port: server.address().port }));
  });
}

if (argv[1] && resolve(argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      dir: { type: 'string', default: join(here, '../target/site') },
      port: { type: 'string', default: '8000' },
      prefix: { type: 'string', default: '/' },
    },
  });
  const { port } = await serve({ folder: values.dir, prefix: values.prefix, port: Number(values.port) });
  console.log(`http://127.0.0.1:${port}${values.prefix}`);
}
