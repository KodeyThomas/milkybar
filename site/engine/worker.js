import { run } from './wasi.js';

const SHOWN_EVERY = 50;

let module;

function execute({ id, args, files, stdin }) {
  const began = performance.now();
  let printed = [];
  let shown = began;
  const show = () => {
    if (printed.length) postMessage({ id, printed });
    printed = [];
    shown = performance.now();
  };
  const write = (stream, bytes) => {
    printed.push([stream, bytes]);
    if (performance.now() - shown >= SHOWN_EVERY) show();
  };
  try {
    const ended = run(module, { args, files, stdin, write });
    show();
    postMessage({ id, ended: { ...ended, ms: performance.now() - began } });
  } catch (error) {
    postMessage({ id, failed: error.message });
  }
}

addEventListener('messageerror', () =>
  postMessage({ refused: 'it cannot receive the compiled engine' }),
);
addEventListener('message', ({ data }) => {
  if (data.module) {
    module = data.module;
    postMessage({ ready: true });
  } else {
    execute(data);
  }
});
