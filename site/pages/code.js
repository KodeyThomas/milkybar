import { escapeHtml, tokenize } from '../docs/highlight.js';

const span = (kind, text, wires) => {
  if (kind === 'name' && wires[text]) return `<span class="${wires[text]}">${escapeHtml(text)}</span>`;
  if (kind === 'space' || kind === 'name' || kind === 'punctuation') return escapeHtml(text);
  return `<span class="tok-${kind}">${escapeHtml(text)}</span>`;
};

/** Highlighted lines of a program, each with its number and, with `anchor`, an id such as `file-24`. */
export function numbered(source, { wires = {}, anchor, first = 1, last = Infinity } = {}) {
  const lines = [[]];
  for (const { kind, text } of tokenize(source.replace(/\n$/, ''), 'milkybar')) {
    const pieces = text.split('\n');
    pieces.forEach((piece, index) => {
      if (index) lines.push([]);
      if (piece) lines.at(-1).push(span(kind, piece, wires));
    });
  }
  return lines
    .map((line, index) => ({ line, n: index + 1 }))
    .filter(({ n }) => n >= first && n <= last)
    .map(({ line, n }) => {
      const id = anchor ? ` id="${anchor}-${n}"` : '';
      return `<span class="l"${id} data-n="${n}">${line.join('')}\n</span>`;
    })
    .join('');
}

const VERDICT = /\b(PASS|FAIL|NOT RUN|HOLDS|UNKNOWN|VACUOUS|UNSUPPORTED)\b/g;
const ATTACKER = /\b(TAMPERED|DROPPED|VIOLATED|DERIVED|ATTACKER-CHOSEN)\b/g;

/** What the tool printed, with its own words for an answer set apart. */
export function printed(text) {
  return escapeHtml(text.replace(/\n+$/, ''))
    .replace(ATTACKER, '<span class="alt">$1</span>')
    .replace(VERDICT, '<b>$1</b>');
}

const FLAG = /^--/;

/** A command line in which a flag stays with its value when the line breaks. */
export function commandLine(args) {
  const parts = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (FLAG.test(arg) && index + 1 < args.length) {
      const value = args[index + 1];
      const long = value.length > 24 ? ' class="long"' : '';
      parts.push(`<span class="flag">${escapeHtml(arg)} <span${long}>${escapeHtml(value)}</span></span>`);
      index += 1;
    } else {
      parts.push(FLAG.test(arg) ? `<span class="flag">${escapeHtml(arg)}</span>` : escapeHtml(arg));
    }
  }
  return `<span class="cmd">milkybar ${parts.join(' ')}</span>`;
}

export const shellLine = (args) => `milkybar ${args.join(' ')}`;
