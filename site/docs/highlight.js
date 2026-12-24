const words = (text) => new Set(text.split(' '));

const KEYWORDS = words('import as pub fn return test let assert');
const LABELS = words('secret public nonce');
const TYPES = words(
  'bool bytes usize nat Self Bytes UInt Int Checked Option Result Vec CapacityError',
);
const BUILTINS = words(
  'declassify select len target_isa checked_add checked_sub checked_mul saturating_add ' +
    'saturating_sub saturating_mul inv try_inv sqrt pow to_u256 to_le_bytes to_be_bytes ' +
    'random now hash hash_scalar be_bytes',
);
const SIZED_TYPE = /^[ui](8|16|32|64|128|256)$/;
const CAMEL_CASE = /^[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*$/;
const TYPE_DECLARATIONS = words('type distinct struct enum field trait');

const VALUES = words('name constant number string bytes');
const STARTS = new Set([undefined, ';', '{', '}']);
const BEFORE_ROLES = words(
  'knows verify reveal from corrupt leak sessions secrecy agreement soundness with',
);
const NEVER_BEGINS = new Set(['=', '.', undefined]);
const BEGINS_TYPE_ARGUMENTS = new Set(['fn', 'struct', 'enum', 'trait', 'type', 'role']);

const lexers = {
  milkybar: {
    space: /[ \t\n\f\r]+/,
    comment: /\/\/[^\n]*|\/\*[^]*?(?:\*\/|$)/,
    bytes: /b"(?:[^"\\\n]|\\[^])*(?:"|(?=\n)|\\?$)/,
    string: /"(?:[^"\\\n]|\\[^])*(?:"|(?=\n)|\\?$)/,
    number: /(?:0[xX][0-9a-fA-F_]*|0[bB][01_]*|[0-9][0-9_]*)(?:[A-Za-z][A-Za-z0-9]*)?/,
    name: /[A-Za-z_][A-Za-z0-9_]*/,
    operator: /->|=>|\.\.|::|\+[%+]|-%|\*%|[=!<>]=|<<|>>|&&|\|\||[-+*/%~=!<>&|^]/,
    punctuation: /[(){}[\],:;.]/,
    error: /[^]/,
  },
  sh: {
    space: /\s+/,
    comment: /(?<=^|\s)#[^\n]*/,
    string: /'[^']*(?:'|$)|"(?:[^"\\]|\\[^])*(?:"|\\?$)/,
    variable: /\$(?:\w+|\{[^}\n]*\})/,
    option: /(?<=^|\s)--?[A-Za-z][\w-]*/,
    operator: /&&|\|\||[|;<>&]/,
    text: /[^\s'"$|;<>&]+|[^]/,
  },
  json: {
    space: /\s+/,
    property: /"(?:[^"\\\n]|\\[^])*"(?=\s*:)/,
    string: /"(?:[^"\\\n]|\\[^])*(?:"|(?=\n)|\\?$)/,
    number: /-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?/,
    constant: /\b(?:true|false|null)\b/,
    punctuation: /[[\]{},:]/,
    text: /[^]/,
  },
  ebnf: {
    space: /\s+/,
    string: /"[^"\n]*"/,
    definition: /(?<=^|\n)[ \t]*[A-Za-z]\w*(?=\s*=)/,
    name: /[A-Za-z]\w*/,
    operator: /[=|;,]/,
    punctuation: /[[\]{}()]/,
    text: /[^]/,
  },
  text: { text: /[^]+/ },
};

for (const [name, rules] of Object.entries(lexers)) {
  const kinds = Object.keys(rules);
  const pattern = kinds.map((kind) => `(?<${kind}>${rules[kind].source})`).join('|');
  lexers[name] = { kinds, pattern: new RegExp(pattern, 'gu') };
}

function scan(source, language) {
  const { kinds, pattern } = lexers[language];
  return Array.from(source.matchAll(pattern), ({ 0: text, groups }) => ({
    kind: kinds.find((kind) => groups[kind] !== undefined),
    text,
  }));
}

function milkybar(source) {
  const all = scan(source, 'milkybar');
  const tokens = all.filter(({ kind }) => kind !== 'space' && kind !== 'comment');
  const text = (at) => tokens[at]?.text;
  const isName = (at) => tokens[at]?.kind === 'name';
  const isValue = (at) => VALUES.has(tokens[at]?.kind) || [')', ']', '}', '>'].includes(text(at));
  const starts = (at) => STARTS.has(text(at - 1));
  const declares = (at) =>
    (starts(at) || ['pub', 'opaque'].includes(text(at - 1))) && isName(at + 1);
  const adjoins = (at) => isValue(at - 1) && !NEVER_BEGINS.has(text(at + 1));
  const begins = (at) => starts(at) && !NEVER_BEGINS.has(text(at + 1));
  const sendsTo = (at) => {
    for (let end = at + 1; end < tokens.length && text(end) !== ';'; end++) {
      if (text(end) === 'to' && isName(end + 1)) return true;
    }
    return false;
  };
  const after =
    (...before) =>
    (at) =>
      before.includes(text(at - 1));
  const statement = (at) => starts(at) && isName(at + 1);
  const goal = (at) => text(at - 1) === 'goal';
  const effect = (at) => text(at - 2) === 'effects' || text(at - 4) === 'effects';

  const contextual = {
    type: declares,
    struct: declares,
    enum: declares,
    trait: declares,
    field: declares,
    property: declares,
    protocol: declares,
    role: declares,
    table: declares,
    const: (at) => (declares(at) || after('<', ',')(at)) && isName(at + 1),
    opaque: (at) => text(at + 1) === 'struct',
    impl: (at) => starts(at) && (isName(at + 1) || text(at + 1) === '<'),
    distinct: (at) => text(at - 1) === '=' && (isName(at + 1) || text(at + 1) === '['),
    where: adjoins,
    requires: adjoins,
    ensures: adjoins,
    encoding: adjoins,
    effects: (at) => isValue(at - 1) && text(at + 1) === '(',
    by: (at) => isValue(at - 1) && text(at + 1) === '{',
    big_endian: after('encoding'),
    little_endian: after('encoding'),
    group: statement,
    mac: statement,
    kdf: statement,
    aead: statement,
    sig: statement,
    kem: statement,
    psk: statement,
    hash: (at) => statement(at) || text(at - 2) === 'encoding',
    shared: (at) => isValue(at - 1) && isName(at + 1),
    state: (at) => statement(at) || effect(at),
    time: effect,
    set: statement,
    reveal: statement,
    step: (at) => statement(at) || text(at - 1) === 'after',
    knows: (at) => (starts(at) || text(at - 1) === '=>') && isName(at + 1),
    verify: (at) => starts(at) && (isName(at + 1) || text(at + 1) === '{'),
    on: (at) =>
      (starts(at) && ['timeout', 'receive'].includes(text(at + 1))) ||
      (isValue(at - 1) && text(at + 1) === '{'),
    timeout: after('on'),
    receive: after('on'),
    from: (at) => text(at - 1) === ')' && isName(at + 1),
    peer: (at) => after('(', ',')(at) && isName(at + 1),
    index: (at) => after('(', ',')(at) && isName(at + 1),
    send: (at) => begins(at) && sendsTo(at),
    to: (at) => isValue(at - 1) && isName(at + 1),
    if: (at) => begins(at) || text(at - 1) === 'else',
    else: (at) => text(at - 1) === '}' && ['if', '{'].includes(text(at + 1)),
    for: (at) => begins(at) || (isValue(at - 1) && isName(at + 1)),
    in: (at) => text(at - 2) === 'for',
    mut: (at) => text(at - 1) === 'let' && isName(at + 1),
    while: begins,
    match: (at) => isName(at + 1),
    goal: statement,
    threat: (at) => starts(at) && text(at + 1) === '{',
    sessions: statement,
    network: statement,
    corrupt: statement,
    leak: statement,
    interleave: (at) => starts(at) && text(at + 1) === ';',
    active: after('network'),
    passive: after('network'),
    rom: (at) => text(at + 1) === 'programmable',
    programmable: after('rom'),
    secrecy: goal,
    agreement: goal,
    soundness: goal,
    zero_knowledge: goal,
    never: goal,
    accepts: (at) => isValue(at - 1) && ['with', '=>'].includes(text(at + 1)),
    with: after('accepts'),
    after: (at) => text(at + 1) === 'step',
    forward: (at) => isValue(at - 1),
    healing: (at) => isValue(at - 1),
    non_injective: (at) => text(at - 1) === '}',
  };
  const labels = (at) =>
    isName(at + 1) || (text(at + 1) === '[' && [':', '->', '<', ',', '('].includes(text(at - 1)));
  const isContextual = (at) =>
    text(at - 1) !== '.' && Object.hasOwn(contextual, text(at)) && contextual[text(at)](at);

  const types = new Set();
  const roles = new Set();
  const declaresNames = (at) => {
    if (TYPE_DECLARATIONS.has(text(at - 1))) types.add(text(at));
    if (text(at - 1) === 'role') roles.add(text(at));
    if (text(at + 1) === '<' && BEGINS_TYPE_ARGUMENTS.has(text(at - 1))) addParameters(at + 1);
  };
  const addParameters = (open) => {
    for (let at = open; at < tokens.length && !['>', '(', '{', ';'].includes(text(at)); at++) {
      if (['<', ','].includes(text(at)) && isName(at + 1) && text(at + 1) !== 'const') {
        types.add(text(at + 1));
      }
    }
  };

  tokens.forEach((token, at) => {
    if (token.kind !== 'name') return;
    if (['true', 'false'].includes(token.text)) token.kind = 'constant';
    else if (KEYWORDS.has(token.text)) token.kind = 'keyword';
    else if (LABELS.has(token.text) && labels(at)) token.kind = 'label';
    else if (isContextual(at)) token.kind = 'keyword';
    else declaresNames(at);
    if (token.text === 'impl' && token.kind === 'keyword') addParameters(at + 1);
  });
  tokens.forEach((token, at) => {
    if (token.kind !== 'name' || text(at - 1) === '.') return;
    const { text: name } = token;
    const calls = text(at + 1) === '(';
    if (roles.has(name)) token.kind = 'role';
    else if (starts(at) && ['->', '{'].includes(text(at + 1))) token.kind = 'role';
    else if (text(at - 1) === '->' && tokens[at - 2]?.kind === 'role') token.kind = 'role';
    else if (tokens[at - 1]?.kind === 'keyword' && BEFORE_ROLES.has(text(at - 1)))
      token.kind = 'role';
    else if (types.has(name) || TYPES.has(name) || SIZED_TYPE.test(name)) token.kind = 'type';
    else if (CAMEL_CASE.test(name)) token.kind = 'type';
    else if (calls && BUILTINS.has(name) && text(at - 1) !== '::') token.kind = 'builtin';
    else if (calls || text(at - 1) === 'fn') token.kind = 'function';
  });
  for (const token of tokens) {
    if (['.', '::'].includes(token.text)) token.kind = 'punctuation';
  }
  return all;
}

function lines(source) {
  return source.match(/[^\n]*\n|[^\n]+$/g) ?? [];
}

function session(source) {
  return lines(source).flatMap((line) =>
    line.startsWith('$ ')
      ? [{ kind: 'prompt', text: '$ ' }, ...scan(line.slice(2), 'sh')]
      : [{ kind: 'output', text: line }],
  );
}

const SIGNS = { '+': 'inserted', '-': 'deleted', ' ': 'unchanged' };

function diff(source, language) {
  const rows = lines(source).map((line) => {
    const signed = Object.hasOwn(SIGNS, line[0]);
    return { sign: signed ? line[0] : '', body: signed ? line.slice(1) : line };
  });
  const tokens = tokenize(rows.map(({ body }) => body).join(''), language).flatMap(
    ({ kind, text }) => lines(text).map((part) => ({ kind, text: part })),
  );
  let next = 0;
  return rows.flatMap(({ sign, body }) => {
    const row = sign ? [{ kind: SIGNS[sign], text: sign }] : [];
    for (let length = 0; length < body.length; next++) {
      row.push(tokens[next]);
      length += tokens[next].text.length;
    }
    return row;
  });
}

const languages = {
  milkybar,
  diff: (source) => diff(source, 'text'),
  'diff-milkybar': (source) => diff(source, 'milkybar'),
  console: session,
  sh: (source) => scan(source, 'sh'),
  json: (source) => scan(source, 'json'),
  ebnf: (source) => scan(source, 'ebnf'),
  text: (source) => scan(source, 'text'),
};
languages.mb = languages.milkybar;
languages.jsonl = languages.json;
languages.bash = languages.sh;

const PLAIN = new Set(['space', 'name', 'text', 'punctuation', 'unchanged']);

export function supports(language) {
  return Object.hasOwn(languages, language);
}

/** Splits `source` into `{kind, text}` tokens whose texts, joined, are `source`. */
export function tokenize(source, language = 'milkybar') {
  return languages[supports(language) ? language : 'text'](source);
}

export function escapeHtml(text) {
  const entities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return text.replace(/[&<>"']/g, (character) => entities[character]);
}

function span(kind, html) {
  return PLAIN.has(kind) ? html : `<span class="tok-${kind}">${html}</span>`;
}

/**
 * Returns HTML for the inside of a `<code>`: escaped text with `<span class="tok-KIND">`. In a
 * diff, one more span holds each inserted or deleted line, without its line feed.
 */
export function highlight(source, language = 'milkybar') {
  if (!language.startsWith('diff')) {
    return tokenize(source, language)
      .map(({ kind, text }) => span(kind, escapeHtml(text)))
      .join('');
  }
  const signs = Object.values(SIGNS);
  let html = '';
  let open = false;
  for (const { kind, text } of tokenize(source, language)) {
    if (signs.includes(kind)) {
      open = kind !== 'unchanged';
      html += open ? `<span class="tok-${kind}">${text}` : text;
      continue;
    }
    const ends = open && text.endsWith('\n');
    const shown = span(kind, escapeHtml(ends ? text.slice(0, -1) : text));
    html += ends ? `${shown}</span>\n` : shown;
    if (ends) open = false;
  }
  return open ? `${html}</span>` : html;
}
