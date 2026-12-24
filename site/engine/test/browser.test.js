import assert from 'node:assert/strict';
import {
  cpSync,
  createReadStream,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { extname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { SEED, cases, engineFolder, filesOf, nameOf, native, root } from './cases.js';

const { chromium } = createRequire(import.meta.url)('playwright');

const LONG_SCAN = 'examples/goals/schnorr.mb';
const SHORT = 'examples/goals/unsound_no_challenge.mb';
const TYPES = { '.js': 'text/javascript', '.gz': 'application/gzip', '.html': 'text/html' };
const PAGE = '<!doctype html><title>engine</title><script src="engine/engine.js"></script>';
const FRAME =
  '<!doctype html><title>frame</title><iframe sandbox="allow-scripts" src="page.html"></iframe>';

let server;
let origin;
let browser;

const text = (path) => readFileSync(join(root, path), 'utf8');

before(async () => {
  server = createServer((request, response) => {
    const { pathname, searchParams } = new URL(request.url, 'http://localhost');
    const pages = { '/page.html': PAGE, '/frame.html': FRAME };
    const file = join(engineFolder, pathname.replace('/engine/', ''));
    if (Object.hasOwn(pages, pathname)) {
      const policy = searchParams.get('policy');
      if (policy) response.setHeader('content-security-policy', policy);
      response.setHeader('content-type', 'text/html').end(pages[pathname]);
    } else if (pathname.startsWith('/engine/') && existsSync(file)) {
      response.setHeader('content-type', TYPES[extname(file)] ?? 'application/octet-stream');
      createReadStream(file).pipe(response);
    } else {
      response.writeHead(404).end();
    }
  });
  await new Promise((listening) => server.listen(0, '127.0.0.1', listening));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.close();
});

async function opened(t, { path = '/page.html', prepare = () => {} } = {}) {
  const page = await browser.newPage();
  t.after(() => page.close());
  const requests = [];
  page.on('request', (request) => requests.push(request.url()));
  await prepare(page);
  await page.goto(path.startsWith('/') ? origin + path : path);
  return { page, requests };
}

const versionIn = (target) =>
  target.evaluate(async () => {
    const engine = milkybarEngine.createEngine();
    try {
      const { end, code, stdout } = await engine.run({ args: ['--version'] });
      return { end, code, stdout };
    } catch (error) {
      return { error: error.code, message: error.message };
    } finally {
      engine.close();
    }
  });

const isVersion = ({ end, code, stdout }) => {
  assert.deepEqual({ end, code }, { end: 'exited', code: 0 });
  assert.match(stdout, /^milkybar \d/);
};

test('every program gives in the browser what it gives natively', async (t) => {
  const { page, requests } = await opened(t);
  const given = cases.map(({ args, stdin }, index) => ({
    args,
    stdin,
    files: filesOf(cases[index]),
  }));
  const { results, progress } = await page.evaluate(async (given) => {
    const progress = [];
    const results = [];
    const engines = [0, 1].map(() =>
      milkybarEngine.createEngine({
        onprogress: ({ loaded, total }) => progress.push([loaded, total]),
      }),
    );
    let next = 0;
    await Promise.all(
      engines.map(async (engine) => {
        while (next < given.length) {
          const index = next++;
          const { files, ...result } = await engine.run(given[index]);
          const encoded = Object.entries(files).map(([path, bytes]) => [
            path,
            btoa(String.fromCharCode(...bytes)),
          ]);
          results[index] = { ...result, files: encoded.sort(([a], [b]) => (a < b ? -1 : 1)) };
        }
        engine.close();
      }),
    );
    return { results, progress };
  }, given);
  for (const [
    index,
    { end, fault, output, code, stdout, stderr, files, ms },
  ] of results.entries()) {
    await t.test(nameOf(cases[index]), () => {
      assert.deepEqual({ end, fault }, { end: 'exited', fault: null });
      assert.deepEqual({ code, stdout, stderr, files }, native(cases[index]));
      const printed = (stream) =>
        output
          .filter((piece) => piece.stream === stream)
          .map((piece) => piece.text)
          .join('');
      assert.deepEqual([printed('stdout'), printed('stderr')], [stdout, stderr]);
      assert.ok(ms > 0);
    });
  }
  const [loaded, total] = progress.at(-1);
  assert.equal(loaded, total);
  assert.ok(progress.length > 2 && progress[0][0] < total);
  assert.ok(
    requests.every((url) => url.startsWith(`${origin}/`) || url.startsWith('blob:')),
    requests,
  );
  assert.equal(requests.filter((url) => url.includes('.wasm')).length, 1);
});

test('a report has the records and the text of one command', async (t) => {
  const { page } = await opened(t);
  const report = (request) =>
    page.evaluate(async (request) => {
      const engine = milkybarEngine.createEngine();
      const { args, seed, records, text, json } = await engine.report(request);
      engine.close();
      return { args, seed, records, text, json };
    }, request);
  const files = { 'p.mb': text(SHORT) };

  const scan = await report({ command: 'scan', file: 'p.mb', files });
  assert.match(scan.seed, /^0x[0-9a-f]{64}$/);
  assert.deepEqual(scan.args, ['scan', 'p.mb', '--seed', scan.seed]);
  assert.deepEqual([scan.text.code, scan.json.code], [2, 2]);
  assert.deepEqual(
    scan.records.map(({ verdict }) => verdict),
    ['VIOLATED'],
  );
  assert.equal(scan.records[0].vm_replay.status, 'confirmed');
  assert.match(scan.text.stdout, /VIOLATED/);
  for (const { value } of scan.records[0].attack_trace.draws) {
    assert.ok(!value.includes('<'));
  }

  const check = await report({ command: 'check', file: 'p.mb', files: { 'p.mb': 'protocol {' } });
  assert.deepEqual([check.seed, check.text.code], [null, 1]);
  assert.ok(check.records.some(({ kind }) => kind === 'diagnostic'));
  assert.match(check.text.stderr, /^error\[/);

  const cap = { 'small_cap.mb': text('examples/unified/small_cap.mb') };
  const tested = await report({
    command: 'test',
    file: 'small_cap.mb',
    files: cap,
    seed: SEED,
    flags: ['--samples', '4'],
  });
  assert.equal(tested.text.code, 0);
  assert.match(tested.text.stderr, new RegExp(SEED));
});

test('stop() ends a long scan at once and the engine still works', async (t) => {
  const { page, requests } = await opened(t);
  const source = text(LONG_SCAN);
  const seen = await page.evaluate(async (source) => {
    const engine = milkybarEngine.createEngine();
    await engine.load();
    const files = { 'p.mb': source };
    const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const running = engine.run({ args: ['scan', 'p.mb'], files });
    const busy = await engine.run({ args: ['--version'] }).catch(({ code }) => code);
    await pause(700);
    const before = performance.now();
    engine.stop();
    const { end, code, stderr } = await running;
    const took = performance.now() - before;
    const limited = await engine.run({ args: ['scan', 'p.mb'], files, limit: 300 });
    const both = engine.report({ command: 'scan', file: 'p.mb', files });
    await pause(300);
    engine.stop();
    const { text, json, records } = await both;
    const early = engine.run({ args: ['--version'] });
    engine.stop();
    const next = await engine.run({ args: ['--version'] });
    engine.close();
    return {
      stopped: { end, code, stderr },
      took,
      busy,
      limited: limited.end,
      both: [text.end, json.end, records.length],
      early: (await early).end,
      next: next.end,
    };
  }, source);
  assert.deepEqual([seen.stopped.end, seen.stopped.code], ['stopped', null]);
  assert.ok(seen.took < 500, `${seen.took} ms`);
  assert.equal(seen.busy, 'busy');
  assert.equal(seen.limited, 'timeout');
  assert.deepEqual(seen.both, ['stopped', 'stopped', 0]);
  assert.deepEqual([seen.early, seen.next], ['stopped', 'exited']);
  assert.equal(requests.filter((url) => url.includes('.wasm')).length, 1);
});

test('a run sees nothing of the run before it', async (t) => {
  const { page } = await opened(t);
  const source = text(SHORT);
  const { first, second, third } = await page.evaluate(async (source) => {
    const engine = milkybarEngine.createEngine();
    const files = { 'p.mb': source };
    const first = await engine.run({ args: ['build', 'p.mb', '--out', 'out'], files });
    const second = await engine.run({ args: ['run', 'out/NoChallenge'] });
    const third = await engine.run({ args: ['run', 'out/NoChallenge'], files: first.files });
    engine.close();
    return { first: Object.keys(first.files), second: second.code, third: third.code };
  }, source);
  assert.ok(first.length > 3 && first.every((path) => path.startsWith('out/')));
  assert.deepEqual([second, third], [1, 0]);
});

test('a wrong request is an error, and the next one still works', async (t) => {
  const { page } = await opened(t);
  const codes = await page.evaluate(async () => {
    const engine = milkybarEngine.createEngine();
    const codeOf = (promise) => promise.then(({ end }) => end).catch(({ code }) => code);
    const codes = [
      await codeOf(engine.run({ args: ['check', '/a.mb'], files: { '/a.mb': '' } })),
      await codeOf(engine.report({ command: 'check', file: 'a.mb', files: { '../a.mb': '' } })),
      await codeOf(engine.report({ command: 'audit', file: 'a.mb' })),
      await codeOf(engine.run({ args: ['--version'], files: { 'a.mb': () => {} } })),
      await codeOf(engine.run({ args: ['--version'] })),
    ];
    engine.close();
    return codes;
  });
  assert.deepEqual(codes, ['usage', 'usage', 'usage', 'usage', 'exited']);
});

test('a command that needs a desktop is refused with a reason', async (t) => {
  const { page } = await opened(t);
  const results = await page.evaluate(async () => {
    const engine = milkybarEngine.createEngine();
    const commands = [
      ['debug', 'p.mb'],
      ['--color', 'always', 'lsp'],
      ['fmt', 'p.mb'],
      ['debug', '--help'],
    ];
    const results = [];
    for (const args of commands) results.push(await engine.run({ args }));
    engine.close();
    return results.map(({ end, code, stderr }) => ({ end, code, stderr }));
  });
  for (const [index, name] of ['debug', 'lsp', 'fmt'].entries()) {
    assert.deepEqual([results[index].end, results[index].code], ['refused', null]);
    assert.match(results[index].stderr, new RegExp(`^error: \`milkybar ${name}\` `));
  }
  assert.equal(results[3].end, 'exited');
});

for (const [missing, words] of [
  ['WebAssembly', /no WebAssembly/],
  ['Worker', /no web workers/],
  ['DecompressionStream', /no decompression of streams/],
]) {
  test(`a browser without ${missing} gives a clear error`, async (t) => {
    const prepare = (page) => page.addInitScript((name) => delete globalThis[name], missing);
    const { page } = await opened(t, { prepare });
    const { error, message } = await versionIn(page);
    assert.equal(error, 'unsupported');
    assert.match(message, words);
  });
}

test('a page in place of the engine gives a clear error, and a good server is asked again', async (t) => {
  let isBroken = true;
  const prepare = (page) =>
    page.route(/wasm|parts/, (route) =>
      isBroken ? route.fulfill({ contentType: 'text/html', body: PAGE }) : route.continue(),
    );
  const { page } = await opened(t, { prepare });
  const { error, message } = await versionIn(page);
  assert.equal(error, 'download');
  assert.match(message, /something else \(text\/html\)/);
  isBroken = false;
  isVersion(await versionIn(page));
});

test('a server that sends the engine as text or not at all does no harm', async (t) => {
  const asText = (page) =>
    page.route(/wasm\.gz/, (route) =>
      route.fulfill({
        contentType: 'text/plain',
        body: readFileSync(join(engineFolder, 'milkybar.wasm.gz')),
      }),
    );
  isVersion(await versionIn((await opened(t, { prepare: asText })).page));
  const gone = (page) => page.route(/wasm\.gz/, (route) => route.fulfill({ status: 404 }));
  isVersion(await versionIn((await opened(t, { prepare: gone })).page));
});

test('the engine works in a sandboxed frame and from a file', async (t) => {
  const { page } = await opened(t, { path: '/frame.html' });
  const frame = page.frames().find((candidate) => candidate.url().endsWith('/page.html'));
  assert.equal(await frame.evaluate(() => origin), 'null');
  isVersion(await versionIn(frame));

  const folder = mkdtempSync(join(tmpdir(), 'milkybar-engine-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  cpSync(engineFolder, join(folder, 'engine'), { recursive: true });
  writeFileSync(join(folder, 'page.html'), PAGE);
  const local = await opened(t, { path: pathToFileURL(join(folder, 'page.html')).href });
  isVersion(await versionIn(local.page));
});

test('the engine works under a policy that allows only files of the site', async (t) => {
  const policy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'";
  const { page } = await opened(t, { path: `/page.html?policy=${encodeURIComponent(policy)}` });
  isVersion(await versionIn(page));
  const strict = await opened(t, {
    path: `/page.html?policy=${encodeURIComponent("default-src 'self'")}`,
  });
  const { error, message } = await versionIn(strict.page);
  assert.equal(error, 'blocked');
  assert.match(message, /refused the engine/);
});
