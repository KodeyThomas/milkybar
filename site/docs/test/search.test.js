import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createSearch } from '../search.js';

const search = createSearch({
  pages: [
    { title: 'Effects', group: 'Specification', path: 'specification/effects.html' },
    { title: 'Command reference', group: 'Look it up', path: 'commands.html' },
  ],
  sections: [
    [0, '', '', 'What a function may touch.', ''],
    [
      0,
      'secrecy-labels',
      'Secrecy labels',
      'Labels mark a value.',
      'declassify secret to_be_bytes',
    ],
    [0, 'E11', 'E11', 'Releases a secret for a stated reason.', 'declassify'],
    [1, 'milkybar-scan', 'milkybar scan', 'Search for attacks. See E11.', 'json budget'],
    [1, 'milkybar-scan-exit-codes', 'milkybar scan exit codes', 'What each status means.', ''],
  ],
});
const hrefs = (query, limit) => search(query, limit).map(({ href }) => href);

test('a result names its page, group, heading and link', () => {
  assert.deepEqual(search('releases'), [
    {
      title: 'Effects',
      group: 'Specification',
      heading: 'E11',
      href: 'specification/effects.html#E11',
      text: 'Releases a secret for a stated reason.',
    },
  ]);
});

test('an exact heading comes first, then a heading that starts with the query', () => {
  assert.deepEqual(hrefs('e11'), ['specification/effects.html#E11', 'commands.html#milkybar-scan']);
  assert.deepEqual(hrefs('milkybar scan'), [
    'commands.html#milkybar-scan',
    'commands.html#milkybar-scan-exit-codes',
  ]);
  assert.equal(hrefs('Effects')[0], 'specification/effects.html');
});

test('every word must match, whole, as a beginning or inside a longer one', () => {
  assert.deepEqual(hrefs('scan bud'), ['commands.html#milkybar-scan']);
  assert.deepEqual(hrefs('be_bytes'), ['specification/effects.html#secrecy-labels']);
  assert.deepEqual(hrefs('--json'), ['commands.html#milkybar-scan']);
  assert.deepEqual(hrefs('scan nothing'), []);
});

test('an empty query and characters without a meaning find nothing', () => {
  for (const query of ['', '  ', '()[]*+?', '\\', '<script>x</script>zz']) {
    assert.deepEqual(search(query), []);
  }
});

test('the limit holds', () => {
  assert.equal(hrefs('a', 2).length, 2);
});
