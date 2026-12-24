import assert from 'node:assert/strict';
import { test } from 'node:test';
import { diagram } from '../diagram.js';

const SOURCE = `flowchart TD
    accTitle: How it goes
    accDescr: First one, then the other.
    one["<b>First</b><br/>a < b"] --> two([Second]) --> three{{Third}}
    one -. on failure .-> four[[Fourth]]
    four ~~~ two
    classDef good fill:#fff
    class one,two good
`;

test('a flowchart has its shapes, classes, labels and a description', () => {
  const html = diagram(SOURCE, 'd');
  assert.match(html, /<title id="d-title">How it goes<\/title>/);
  assert.match(html, /<desc id="d-text">First one, then the other\.<\/desc>/);
  assert.match(html, /<g class="node node-rectangle kind-good">/);
  assert.match(html, /<g class="node node-stadium kind-good">/);
  assert.match(html, /<g class="node node-hexagon">/);
  assert.match(html, /<g class="node node-subroutine">/);
  assert.match(html, /font-weight="600">First<\/tspan><tspan [^>]*>a &lt; b<\/tspan>/);
  assert.equal(html.match(/<g class="edge edge-solid">/g).length, 2);
  assert.equal(html.match(/<g class="edge edge-dashed">/g).length, 1);
});

test('the text of a flowchart lists each arrow and no hidden link', () => {
  const [, list] = /<ul>(.*)<\/ul>/.exec(diagram(SOURCE, 'd'));
  assert.equal(
    list,
    '<li>First a &lt; b → Second</li><li>Second → Third</li>' +
      '<li>First a &lt; b → Fourth (on failure)</li>',
  );
});

test('no coordinate is missing and the output is stable', () => {
  const html = diagram(SOURCE, 'd');
  assert.ok(!/NaN|undefined|Infinity/.test(html));
  assert.equal(diagram(SOURCE, 'd'), html);
});

test('unknown syntax is left to the caller', () => {
  for (const source of [
    'sequenceDiagram\n A->>B: x',
    'flowchart TB\n a{x} --> b',
    'flowchart TB\n a ==> b',
    '',
  ]) {
    assert.equal(diagram(source, 'd'), undefined);
  }
});
