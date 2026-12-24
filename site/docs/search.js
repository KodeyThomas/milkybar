const WEIGHTS = { heading: 8, title: 4, code: 3, text: 1 };
const EXACT = 3;
const PREFIX = 2;
const INSIDE = 1;
const SHORTEST_INSIDE = 3;

function split(text) {
  return text.toLowerCase().match(/[\p{L}\p{N}_]+/gu) ?? [];
}

function closeness(word, term) {
  if (word === term) return EXACT;
  if (word.startsWith(term)) return PREFIX;
  return term.length >= SHORTEST_INSIDE && word.includes(term) ? INSIDE : 0;
}

function best(words, term) {
  let found = 0;
  for (const word of words) found = Math.max(found, closeness(word, term));
  return found;
}

/**
 * Takes the parsed `search.json` and returns `search(query, limit)`. A result matches every word of
 * the query, and the best result is first: `{title, group, heading, href, text}`, with `href`
 * relative to the directory of the index.
 */
export function createSearch({ pages, sections }) {
  const entries = sections.map(([page, anchor, heading, text, code]) => {
    const { title, group, path } = pages[page];
    return {
      result: { title, group, heading, href: anchor ? `${path}#${anchor}` : path, text },
      name: (heading || title).toLowerCase(),
      fields: [
        [split(heading), WEIGHTS.heading],
        [split(title), WEIGHTS.title],
        [split(code), WEIGHTS.code],
        [split(text), WEIGHTS.text],
      ],
    };
  });

  const score = ({ name, fields }, terms, phrase) => {
    let total = 0;
    for (const term of terms) {
      const found = Math.max(...fields.map(([words, weight]) => weight * best(words, term)));
      if (found === 0) return 0;
      total += found;
    }
    if (name === phrase) return 3 * total;
    return name.startsWith(phrase) ? 2 * total : total;
  };

  return (query, limit = 20) => {
    const terms = split(query);
    if (terms.length === 0) return [];
    const phrase = query.trim().toLowerCase();
    return entries
      .map(({ result, ...entry }) => ({ result, score: score(entry, terms, phrase) }))
      .filter((match) => match.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit)
      .map(({ result }) => result);
  };
}
