import { createRoot } from 'react-dom/client';
import { App } from './app/App.tsx';
import { initial, storeOf } from './state/store.ts';
import { parse } from './trace/format.ts';

const root = createRoot(document.getElementById('root')!);
try {
  const from = document.getElementById('trace')!, trace = parse(from.textContent);
  document.title = `${trace.protocol}, Milkybar debugger`;
  root.render(<App trace={trace} store={storeOf(trace, initial(trace))} opened={from.dataset['from'] === 'file'} />);
} catch (error) {
  root.render(<p className="broken" role="alert">This page cannot show its trace. {error instanceof Error ? error.message : ''}</p>);
}
