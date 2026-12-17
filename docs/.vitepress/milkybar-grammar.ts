const milkybarGrammar = {
  name: 'milkybar',
  scopeName: 'source.milkybar',
  fileTypes: ['.mb'],
  patterns: [
    { include: '#comment' },
    { include: '#string' },
    { include: '#keyword' },
    { include: '#contextual' },
    { include: '#boolean' },
    { include: '#type' },
    { include: '#builtin' },
    { include: '#number' },
    { include: '#operator' },
    { include: '#punctuation' },
    { include: '#identifier' },
  ],
  repository: {
    comment: {
      match: '//.*$',
      name: 'comment.line.double-slash.milkybar',
    },
    string: {
      name: 'string.quoted.double.milkybar',
      begin: '"',
      end: '"',
      patterns: [
        { match: '\\\\.', name: 'constant.character.escape.milkybar' },
      ],
    },
    keyword: {
      match: '\\b(protocol|group|fn|role|step|verify|threat|goal|secret|nonce|public|let|knows|reveal|assert)\\b',
      name: 'keyword.control.milkybar',
    },
    contextual: {
      match: '\\b(secrecy|agreement|soundness|zero_knowledge|never|forward|non_injective|sessions|network|active|passive|corrupt|leak|after|accepts|with|on)\\b',
      name: 'keyword.other.milkybar',
    },
    boolean: {
      match: '\\b(true|false)\\b',
      name: 'constant.language.boolean.milkybar',
    },
    type: {
      match: '\\b(Scalar|Point|Bytes|Bool|Ristretto255)\\b',
      name: 'support.type.milkybar',
    },
    builtin: {
      match: '\\b(random|hash|hash_scalar|inv)\\b(?=\\s*\\()',
      name: 'support.function.builtin.milkybar',
    },
    number: {
      match: '\\b[0-9]+\\b',
      name: 'constant.numeric.milkybar',
    },
    operator: {
      match: '->|=>|==|!=|[+\\-*=:<>]',
      name: 'keyword.operator.milkybar',
    },
    punctuation: {
      match: '[{}()\\[\\];,.]',
      name: 'punctuation.milkybar',
    },
    identifier: {
      match: '\\b[A-Za-z_][A-Za-z0-9_]*\\b',
      name: 'variable.other.milkybar',
    },
  },
}

export default milkybarGrammar
