const GZIP = [0x1f, 0x8b];
const WASM = [0x00, 0x61, 0x73, 0x6d];
const JSON_COMMANDS = ['check', 'run', 'test', 'scan'];

const NEEDED = {
  WebAssembly: 'WebAssembly',
  Worker: 'web workers',
  DecompressionStream: 'decompression of streams',
};

const NOT_HERE = {
  debug: '`milkybar debug` opens a page of its own and does not work in a browser tab',
  lsp: '`milkybar lsp` talks to an editor and does not work in a browser tab',
  fmt: '`milkybar fmt` cannot replace a file in a browser tab; use `milkybar fmt -` with the text as standard input',
};

export const EngineError = class extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = 'EngineError';
    this.code = code;
  }
};

const bare = (message) => String(message).replace(/[.\s]+$/, '');

const startsWith = (bytes, magic) => magic.every((byte, index) => bytes[index] === byte);

/** Gives 32 random bytes in the form that `--seed` takes. */
export function randomSeed() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

function joined(chunks) {
  const bytes = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return bytes;
}

async function fetched(url, build, progress) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`the server answered ${response.status} for ${url}`);
  const chunks = [];
  let loaded = 0;
  let total = build.gzipSize;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!chunks.length && startsWith(value, WASM)) total = build.size;
    chunks.push(value);
    loaded += value.length;
    progress(Math.min(loaded, total), total);
  }
  const bytes = joined(chunks);
  if (startsWith(bytes, GZIP) || startsWith(bytes, WASM)) return bytes;
  const type = response.headers.get('content-type') ?? 'no type';
  throw new Error(`the server sent something else (${type}) for ${url}`);
}

function script(url) {
  return new Promise((resolve, reject) => {
    const element = document.createElement('script');
    element.src = url;
    element.onload = resolve;
    element.onerror = () => reject(new Error(`the browser did not load ${url}`));
    document.head.append(element);
  }).finally(() => document.querySelector(`script[src="${CSS.escape(url)}"]`)?.remove());
}

async function fromScripts(base, build, progress) {
  const received = (globalThis.milkybarEnginePart = {});
  let loaded = 0;
  const chunks = [];
  for (const name of build.parts) {
    await script(new URL(name, base).href);
    const part = received[name];
    if (!part) throw new Error(`the server sent something else for ${name}`);
    delete received[name];
    chunks.push(Uint8Array.from(atob(part), (character) => character.charCodeAt(0)));
    loaded += chunks.at(-1).length;
    progress(loaded, build.gzipSize);
  }
  return joined(chunks);
}

async function unpacked(bytes, build) {
  let wasm = bytes;
  if (startsWith(bytes, GZIP)) {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    wasm = new Uint8Array(await new Response(stream).arrayBuffer());
  }
  if (wasm.length !== build.size) {
    throw new Error(`the engine has ${wasm.length} bytes instead of ${build.size}`);
  }
  return wasm;
}

async function download(base, build, progress) {
  try {
    const url = new URL(`${build.file}?${build.sha256.slice(0, 16)}`, base).href;
    return await unpacked(await fetched(url, build, progress), build);
  } catch (first) {
    try {
      return await unpacked(await fromScripts(base, build, progress), build);
    } catch (second) {
      const message = `The engine could not be downloaded: ${bare(first.message)}, and ${bare(second.message)}.`;
      throw new EngineError('download', message, { cause: first });
    }
  }
}

async function compiled(base, build, progress) {
  for (const [name, words] of Object.entries(NEEDED)) {
    if (typeof globalThis[name] === 'undefined') {
      throw new EngineError('unsupported', `This browser has no ${words}, which the engine needs.`);
    }
  }
  const wasm = await download(base, build, progress);
  try {
    return await WebAssembly.compile(wasm);
  } catch (cause) {
    throw new EngineError('blocked', `The browser refused the engine: ${bare(cause.message)}.`, { cause });
  }
}

const modules = new Map();

function moduleOf(base, build, progress) {
  if (!modules.has(base)) {
    const shared = { listeners: new Set(), latest: null };
    shared.promise = compiled(base, build, (loaded, total) => {
      shared.latest = { loaded, total };
      for (const listener of shared.listeners) listener(shared.latest);
    });
    shared.promise.catch(() => modules.delete(base));
    modules.set(base, shared);
  }
  const shared = modules.get(base);
  shared.listeners.add(progress);
  if (shared.latest) progress(shared.latest);
  return shared.promise.finally(() => shared.listeners.delete(progress));
}

function answered(worker, module) {
  return new Promise((resolve, reject) => {
    worker.onerror = (event) => {
      event.preventDefault();
      reject(new Error(event.message || 'the browser did not load it'));
    };
    worker.onmessage = ({ data }) => {
      if (data.ready) resolve(worker);
      else reject(new Error(data.refused));
    };
    worker.postMessage({ module });
  }).catch((error) => {
    worker.terminate();
    throw error;
  });
}

async function startedWorker(module, base, source) {
  const blob = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
  const failures = [];
  try {
    for (const url of [new URL('worker.js', base).href, blob]) {
      try {
        return await answered(new Worker(url), module);
      } catch (error) {
        failures.push(bare(error.message));
      }
    }
  } finally {
    URL.revokeObjectURL(blob);
  }
  const message = `The browser refused the engine's worker: ${failures.join(', and ')}.`;
  throw new EngineError('blocked', message);
}

function transcript() {
  const decoders = new Map();
  const output = [];
  const add = (stream, text) => {
    if (!text) return;
    if (output.at(-1)?.stream === stream) output.at(-1).text += text;
    else output.push({ stream, text });
  };
  const textOf = (stream) =>
    output.map((piece) => (piece.stream === stream ? piece.text : '')).join('');
  return {
    print(stream, bytes) {
      if (!decoders.has(stream)) {
        decoders.set(stream, new TextDecoder('utf-8', { ignoreBOM: true }));
      }
      add(stream, decoders.get(stream).decode(bytes, { stream: true }));
    },
    result({ end, code = null, fault = null, files = [], ms }) {
      for (const [stream, decoder] of decoders) add(stream, decoder.decode());
      return {
        end,
        code,
        fault,
        stdout: textOf('stdout'),
        stderr: textOf('stderr'),
        output,
        files: Object.fromEntries(files),
        ms,
      };
    },
  };
}

/** One worker and the run in it, if there is one. */
function createLane(start) {
  let worker = null;
  let job = null;
  let nextId = 1;

  const settle = (settled) => {
    clearTimeout(job.timer);
    settled(job);
    job = null;
  };
  const receive = ({ data }) => {
    if (data.id !== job?.id) return;
    if (data.printed) {
      for (const [stream, bytes] of data.printed) job.transcript.print(stream, bytes);
    } else if (data.ended) {
      settle(({ resolve, transcript }) => resolve(transcript.result(data.ended)));
    } else {
      settle(({ reject }) => reject(new EngineError('usage', data.failed)));
    }
  };
  const close = () => {
    worker?.then(
      (running) => running.terminate(),
      () => {},
    );
    worker = null;
  };
  const cut = (ended) => {
    close();
    settle(({ resolve, transcript, began }) => {
      resolve(transcript.result({ ...ended, ms: began === null ? 0 : performance.now() - began }));
    });
  };
  const stop = (end) => {
    if (job) cut({ end });
  };

  const run = ({ args, files = {}, stdin = '', limit = null }) => {
    const entries = files instanceof Map ? [...files] : Object.entries(files);
    return new Promise((resolve, reject) => {
      const mine = {
        id: nextId,
        resolve,
        reject,
        transcript: transcript(),
        began: null,
        timer: null,
      };
      nextId += 1;
      job = mine;
      worker ??= start();
      const starting = worker;
      const begin = (running) => {
        if (job !== mine) return;
        running.onmessage = receive;
        running.onerror = (event) => {
          event.preventDefault();
          if (job) cut({ end: 'crashed', fault: event.message || 'the worker failed' });
        };
        running.postMessage({ id: mine.id, args: args.map(String), files: entries, stdin });
        mine.began = performance.now();
        if (limit !== null) mine.timer = setTimeout(() => stop('timeout'), limit);
      };
      const fail = (error) => {
        if (worker === starting) close();
        const known = error instanceof EngineError;
        const reason = known ? error : new EngineError('usage', error.message, { cause: error });
        if (job === mine) settle(() => reject(reason));
      };
      starting.then(begin).catch(fail);
    });
  };
  return { run, stop, close, isBusy: () => job !== null };
}

function refusal(args) {
  const command = args.find((arg, index) => !arg.startsWith('-') && args[index - 1] !== '--color');
  const isHelp = args.some((arg) => arg === '--help' || arg === '-h');
  if (isHelp || !Object.hasOwn(NOT_HERE, command ?? '')) return null;
  if (command === 'fmt' && (args.includes('-') || args.includes('--check'))) return null;
  const printed = transcript();
  printed.print('stderr', new TextEncoder().encode(`error: ${NOT_HERE[command]}\n`));
  return printed.result({ end: 'refused', ms: 0 });
}

function recordsOf(stdout) {
  const lines = stdout.split('\n');
  lines.pop();
  return lines.map((line) => JSON.parse(line));
}

/**
 * Makes an engine that runs the `milkybar` tool in web workers. README.md describes it. All text
 * and every file that it gives can come from a hostile program: set it as `textContent`, never
 * as HTML.
 */
export function createEngine({ base, build, worker, onprogress = () => {} }) {
  const home = new URL(base, document.baseURI).href;
  const start = async () => startedWorker(await moduleOf(home, build, onprogress), home, worker);
  const lanes = [createLane(start), createLane(start)];
  const stop = () => {
    for (const lane of lanes) lane.stop('stopped');
  };
  const requireIdle = () => {
    if (lanes.some((lane) => lane.isBusy())) {
      throw new EngineError(
        'busy',
        'The engine runs one request at a time. Stop the present one first.',
      );
    }
  };

  const run = async (request) => {
    requireIdle();
    return refusal(request.args) ?? lanes[0].run(request);
  };

  const report = async ({ command, file, flags = [], seed = null, ...request }) => {
    if (!JSON_COMMANDS.includes(command)) {
      throw new EngineError('usage', `\`${command}\` is none of ${JSON_COMMANDS.join(', ')}`);
    }
    requireIdle();
    const draws = command === 'run' || command === 'scan' || flags.includes('--samples');
    const used = seed ?? (draws ? randomSeed() : null);
    const args = [command, file, ...flags, ...(used === null ? [] : ['--seed', used])];
    const both = [args, [...args, '--json']].map((args, index) =>
      lanes[index].run({ ...request, args }),
    );
    const [text, json] = await Promise.all(both).catch((error) => {
      stop();
      throw error;
    });
    return { args, seed: used, text, json, records: recordsOf(json.stdout) };
  };

  return {
    build,
    stop,
    load: async () => void (await moduleOf(home, build, onprogress)),
    run,
    report,
    close: () => {
      stop();
      for (const lane of lanes) lane.close();
    },
  };
}
