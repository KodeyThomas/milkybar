const SPEC = 'docs/single-language/SPEC.md';

const chapter = (section, description) => ({
  path: `specification/${section}.html`,
  source: SPEC,
  sections: [section],
  description,
});

export const site = {
  title: 'Documentation',
  description:
    'Learn Milkybar, choose how to check a protocol, and look up commands, libraries and rules.',
};

export const groups = [
  {
    title: 'Start',
    summary: 'Build the tool, find an attack, and learn what a verdict covers.',
    pages: [
      {
        path: 'start.html',
        source: 'README.md',
        title: 'Get started',
        sections: ['try-it', 'example', 'what-a-verdict-means', 'commands', 'model-and-limits'],
        description:
          'Build Milkybar from source, scan a broken proof, and read what each verdict does and does not say.',
      },
    ],
  },
  {
    title: 'Learn the language',
    summary: 'Six short tutorials. CI runs all of them.',
    pages: [
      {
        path: 'tutorials/index.html',
        source: 'docs/tutorials/README.md',
        omit: ['edit-a-page'],
        description: 'What each tutorial covers, how to set up, and how to read the pages.',
      },
      {
        path: 'tutorials/first-program.html',
        source: 'docs/tutorials/01-first-program.md',
        description: 'Write one rule, use it in a test and in a protocol, then break it.',
      },
      {
        path: 'tutorials/modules.html',
        source: 'docs/tutorials/02-modules.md',
        description: 'Import your own module and one from the standard library.',
      },
      {
        path: 'tutorials/messages.html',
        source: 'docs/tutorials/03-messages.md',
        description: 'Send integers, arrays and structures between roles, and read their bytes.',
      },
      {
        path: 'tutorials/properties.html',
        source: 'docs/tutorials/04-properties.md',
        description: 'State a property and find an overflow that a test misses.',
      },
      {
        path: 'tutorials/secrets.html',
        source: 'docs/tutorials/05-secrets.md',
        description: 'Compare a secret without leaking it, and list what you release.',
      },
      {
        path: 'tutorials/builds.html',
        source: 'docs/tutorials/06-builds.md',
        description:
          'Run a protocol without its source, and keep a good build when the next one fails.',
      },
    ],
  },
  {
    title: 'Check a protocol',
    summary: 'Pick a command, and know what its answer leaves out.',
    pages: [
      {
        path: 'choose-a-check.html',
        source: 'docs/single-language/14a-capabilities.md',
        description:
          'Pick between check, run, test, build and scan, see what each supports, and read its verdicts and limits.',
      },
      {
        path: 'what-scan-covers.html',
        source: 'crates/milkybar-core/src/attack/README.md',
        sections: ['what-the-search-covers-today'],
        until: 'The rest of this page',
        description:
          'The bounds, sessions, cryptography and randomness that the attack search assumes.',
      },
      {
        path: 'known-limitations.html',
        source: 'docs/single-language/12a-known-limitations.md',
        omit: ['change-a-limitation'],
        description:
          'What a valid program, or one that the specification describes, cannot do yet.',
      },
      {
        path: 'debugger.html',
        source: 'gui/README.md',
        title: 'Debugger',
        omit: ['files'],
        description: 'Step through one session in your browser, or export its trace.',
      },
    ],
  },
  {
    title: 'Look it up',
    summary: 'Commands, spelling, library modules and formats for scripts.',
    pages: [
      {
        path: 'commands.html',
        source: 'crates/milkybar-cli/README.md',
        title: 'Command reference',
        description: 'The flags, output, JSON records and exit codes of the milkybar command.',
      },
      {
        path: 'grammar.html',
        source: 'docs/single-language/12-grammar-reference.md',
        omit: ['change-the-grammar'],
        description: 'The syntax that Milkybar accepts today, construct by construct.',
      },
      {
        path: 'library.html',
        source: 'docs/single-language/14b-library-reference.md',
        description: 'Find a standard library module, its import path and how it reports failure.',
      },
      {
        path: 'library-notes.html',
        source: 'lib/lang/README.md',
        title: 'Library notes',
        omit: ['adding-a-module'],
        description:
          'What each library file exports, rejects and was checked against, and how integers behave.',
      },
      {
        path: 'tooling.html',
        source: 'docs/single-language/14c-tooling-contracts.md',
        description:
          'Call Milkybar from a script or CI job: exit statuses, JSON records and builds.',
      },
      {
        path: 'changelog.html',
        source: 'CHANGELOG.md',
        description: 'Breaking changes to the language, the commands and the file formats.',
      },
    ],
  },
  {
    title: 'Specification',
    summary: 'The exact rules for programs, messages, verdicts and builds.',
    pages: [
      {
        path: 'specification/index.html',
        source: SPEC,
        title: 'Specification',
        intro: true,
        sections: ['language-revision', 'find-your-answer', 'from-source-to-result'],
        contents: true,
        description: 'What a Milkybar program means. Find the rule that answers your question.',
      },
      chapter(
        'status',
        'What the rules bind, how to use one, and which changes need a new revision.',
      ),
      chapter('approval', 'A complete small program, and one value followed through it.'),
      chapter('source', 'Source text, identifiers, literals and source positions.'),
      chapter('grammar', 'The EBNF of the Preview subset, and the order inside a declaration.'),
      chapter('names', 'Modules, visibility, scopes and which definition a name refers to.'),
      chapter('types', 'Type identity, structures, variants, bounded vectors and wide integers.'),
      chapter('expressions', 'Evaluation order, operators, built-in functions and byte buffers.'),
      chapter('effects', 'What a function may touch, and how secrecy labels travel.'),
      chapter('protocols', 'Roles, steps, messages and their bytes, and verification.'),
      chapter('execution', 'What an entry commits, and what survives when it fails.'),
      chapter(
        'threats-and-goals',
        'What the attacker can do, what a goal claims, and what a verdict means.',
      ),
      chapter(
        'algebra',
        'Generic code, traits, exact numbers, rings, fields, groups, curves and pairings.',
      ),
      chapter('primitives', 'The bytes behind hashes, declared primitives and counters.'),
      chapter('events', 'Handlers, role families, delivery policies and accepting runs.'),
      chapter('properties', 'What a test or a property claims, and reproducible sampling.'),
      chapter('quota', 'One program that ties the rules together, and three ways to change it.'),
      chapter('outcomes', 'What a command reports, and what a build or project file contains.'),
      chapter('conformance', 'The test cases behind the rules.'),
      chapter('draft-03-decisions', 'The larger design choices, with their rules and cases.'),
    ],
  },
];
