import { Graph, layout } from '@dagrejs/dagre';
import { escapeHtml } from './highlight.js';

const SHAPES = [
  ['stadium', /^\(\[(.*?)\]\)/],
  ['subroutine', /^\[\[(.*?)\]\]/],
  ['hexagon', /^\{\{(.*?)\}\}/],
  ['rectangle', /^\[(.*?)\]/],
];
const LINKS = [
  ['solid', /^\s*-->\s*/],
  ['dashed', /^\s*-\.->\s*/],
  ['dashed', /^\s*-\.\s+(.+?)\s+\.->\s*/],
  ['hidden', /^\s*~~~\s*/],
];
const DIRECTIONS = { TB: 'TB', TD: 'TB', LR: 'LR' };

const FONT_SIZE = 14;
const LINE_HEIGHT = 20;
const BASELINE = 0.35 * FONT_SIZE;
const CHARACTER = 0.6 * FONT_SIZE;
const PADDING = { x: 16, y: 10 };
const INSET = { stadium: 6, subroutine: 8, hexagon: 14, rectangle: 0 };
const ARROW = { length: 9, half: 4.5 };

class Unsupported extends Error {}

function label(text) {
  const quoted = /^"(.*)"$/.exec(text)?.[1] ?? text;
  return quoted.split(/<br\s*\/?>/).map((line) => {
    const strong = /^<b>(.*)<\/b>$/.exec(line)?.[1];
    return { text: strong ?? line, strong: strong !== undefined };
  });
}

function parseStatement(statement, graph) {
  let rest = statement;
  const take = (patterns) => {
    for (const [kind, pattern] of patterns) {
      const match = pattern.exec(rest);
      if (!match) continue;
      rest = rest.slice(match[0].length);
      return { kind, text: match[1] };
    }
    return undefined;
  };
  const node = () => {
    const id = take([['id', /^([A-Za-z]\w*)/]])?.text;
    if (!id) throw new Unsupported(statement);
    const shape = take(SHAPES);
    const known = graph.nodes.get(id) ?? { shape: 'rectangle', lines: label(id), kinds: [] };
    if (shape) Object.assign(known, { shape: shape.kind, lines: label(shape.text) });
    graph.nodes.set(id, known);
    return id;
  };
  let from = node();
  while (rest) {
    const link = take(LINKS);
    if (!link) throw new Unsupported(statement);
    const to = node();
    graph.edges.push({ from, to, line: link.kind, label: link.text ?? '' });
    from = to;
  }
}

function parse(source) {
  const [header, ...statements] = source
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('%%'));
  const direction = DIRECTIONS[/^(?:flowchart|graph) (\w+)$/.exec(header)?.[1]];
  if (!direction) throw new Unsupported(header);
  const graph = { direction, title: '', description: '', nodes: new Map(), edges: [] };
  const classes = [];
  for (const statement of statements) {
    const [, name, value] = /^(accTitle|accDescr): *(.*)$/.exec(statement) ?? [];
    const [, members, kind] = /^class ([\w,]+) (\w+)$/.exec(statement) ?? [];
    if (name) graph[name === 'accTitle' ? 'title' : 'description'] = value;
    else if (kind) classes.push([members.split(','), kind]);
    else if (!statement.startsWith('classDef ')) parseStatement(statement, graph);
  }
  for (const [members, kind] of classes) {
    for (const id of members) graph.nodes.get(id)?.kinds.push(kind);
  }
  return graph;
}

function measure(lines) {
  return CHARACTER * Math.max(...lines.map(({ text }) => text.length));
}

function place({ direction, nodes, edges }) {
  const graph = new Graph({ multigraph: true });
  graph.setGraph({ rankdir: direction, nodesep: 24, ranksep: 44, marginx: 2, marginy: 2 });
  for (const [id, { shape, lines }] of nodes) {
    const width = measure(lines) + 2 * (PADDING.x + INSET[shape]);
    graph.setNode(id, { width, height: LINE_HEIGHT * lines.length + 2 * PADDING.y });
  }
  edges.forEach(({ from, to, label: text }, at) => {
    const size = text ? { width: CHARACTER * text.length + 8, height: LINE_HEIGHT } : {};
    graph.setEdge(from, to, { width: 0, height: 0, labelpos: 'c', ...size }, String(at));
  });
  layout(graph);
  return graph;
}

function number(value) {
  return String(Math.round(value * 10) / 10);
}

function points(list) {
  return list.map(([x, y]) => `${number(x)},${number(y)}`).join(' ');
}

function outline(shape, { x, y, width, height }) {
  const [left, right] = [x - width / 2, x + width / 2];
  const [top, bottom] = [y - height / 2, y + height / 2];
  if (shape === 'hexagon') {
    const cut = INSET.hexagon;
    const corners = [
      [left + cut, top],
      [right - cut, top],
      [right, y],
      [right - cut, bottom],
      [left + cut, bottom],
      [left, y],
    ];
    return `<polygon class="shape" points="${points(corners)}" fill="none" stroke="currentColor"/>`;
  }
  const radius = shape === 'stadium' ? height / 2 : 4;
  const box = [left, top, width, height, radius].map(number);
  const names = ['x', 'y', 'width', 'height', 'rx'];
  const attributes = names.map((name, at) => `${name}="${box[at]}"`).join(' ');
  const frame = `<rect class="shape" ${attributes} fill="none" stroke="currentColor"/>`;
  if (shape !== 'subroutine') return frame;
  const bars = [left + INSET.subroutine, right - INSET.subroutine].map(
    (at) => `M${number(at)} ${number(top)}V${number(bottom)}`,
  );
  return `${frame}<path class="shape-bars" d="${bars.join('')}" stroke="currentColor"/>`;
}

function drawNode({ shape, lines, kinds }, box) {
  const first = box.y - ((lines.length - 1) * LINE_HEIGHT) / 2;
  const text = lines.map(({ text: line, strong }, at) => {
    const weight = strong ? ' font-weight="600"' : '';
    const [x, y] = [number(box.x), number(first + at * LINE_HEIGHT + BASELINE)];
    return `<tspan x="${x}" y="${y}"${weight}>${escapeHtml(line)}</tspan>`;
  });
  const names = ['node', `node-${shape}`, ...kinds.map((kind) => `kind-${kind}`)];
  return `<g class="${names.join(' ')}">${outline(shape, box)}<text>${text.join('')}</text></g>`;
}

function maskLabels(id, boxes, { width, height }) {
  if (boxes.length === 0) return '';
  const rect = (values, fill) => {
    const [x, y, w, h] = values.map(number);
    return `<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${fill}"/>`;
  };
  const holes = boxes.map((box) =>
    rect([box.x - box.width / 2, box.y - box.height / 2, box.width, box.height], 'black'),
  );
  const all = rect([0, 0, width, height], 'white');
  return `<mask id="${id}" maskUnits="userSpaceOnUse">${all}${holes.join('')}</mask>`;
}

function drawEdge({ line, label: text }, { points: route, x, y }, mask) {
  const end = route.at(-1);
  const before = route.at(-2);
  const length = Math.hypot(end.x - before.x, end.y - before.y) || 1;
  const [dx, dy] = [(end.x - before.x) / length, (end.y - before.y) / length];
  const base = { x: end.x - dx * ARROW.length, y: end.y - dy * ARROW.length };
  const stops = [...route.slice(0, -1), base];
  let path = `M${points([[stops[0].x, stops[0].y]])}`;
  for (const [index, here] of stops.slice(1, -1).entries()) {
    const next = stops[index + 2];
    const middle = [(here.x + next.x) / 2, (here.y + next.y) / 2];
    path += `Q${points([[here.x, here.y], middle])}`;
  }
  path += `L${points([[base.x, base.y]])}`;
  const head = [
    [end.x, end.y],
    [base.x - dy * ARROW.half, base.y + dx * ARROW.half],
    [base.x + dy * ARROW.half, base.y - dx * ARROW.half],
  ];
  const dashes = line === 'dashed' ? ' stroke-dasharray="4 4"' : '';
  const at = `x="${number(x)}" y="${number(y + BASELINE)}"`;
  const caption = text && `<text ${at}>${escapeHtml(text)}</text>`;
  const hole = text && ` mask="url(#${mask})"`;
  const style = `fill="none" stroke="currentColor"${dashes}${hole}`;
  return (
    `<g class="edge edge-${line}"><path d="${path}" ${style}/>` +
    `<polygon points="${points(head)}" fill="currentColor"/>${caption}</g>`
  );
}

function describe({ nodes, edges }) {
  const name = (id) =>
    escapeHtml(
      nodes
        .get(id)
        .lines.map(({ text }) => text)
        .join(' '),
    );
  const items = edges
    .filter(({ line }) => line !== 'hidden')
    .map(({ from, to, label: text }) => {
      const note = text && ` (${escapeHtml(text)})`;
      return `<li>${name(from)} → ${name(to)}${note}</li>`;
    });
  const list = `<ul>${items.join('')}</ul>`;
  return `<details class="diagram-text"><summary>Diagram as text</summary>${list}</details>`;
}

/**
 * Draws a Mermaid flowchart as a figure, or returns undefined for one with syntax that the
 * repository doesn't use yet. `id` prefixes the ids in it.
 */
export function diagram(source, id) {
  let graph;
  try {
    graph = parse(source);
  } catch (error) {
    if (error instanceof Unsupported) return undefined;
    throw error;
  }
  const placed = place(graph);
  const { width, height } = placed.graph();
  const boxOf = ({ from, to }, at) => placed.edge(from, to, String(at));
  const labelled = graph.edges.map(boxOf).filter((_, at) => graph.edges[at].label);
  const mask = maskLabels(`${id}-labels`, labelled, placed.graph());
  const edges = graph.edges.map((edge, at) =>
    edge.line === 'hidden' ? '' : drawEdge(edge, boxOf(edge, at), `${id}-labels`),
  );
  const nodes = Array.from(graph.nodes, ([name, node]) => drawNode(node, placed.node(name)));
  const title = `<title id="${id}-title">${escapeHtml(graph.title || 'Diagram')}</title>`;
  const summary = graph.description || 'The arrows are listed under “Diagram as text”.';
  const description = `<desc id="${id}-text">${escapeHtml(summary)}</desc>`;
  const [w, h] = [Math.ceil(width), Math.ceil(height)];
  return (
    `<figure class="diagram"><svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" ` +
    `aria-labelledby="${id}-title" aria-describedby="${id}-text" font-size="${FONT_SIZE}" ` +
    `text-anchor="middle" fill="currentColor">` +
    `${title}${description}${mask}${edges.join('')}${nodes.join('')}</svg>${describe(graph)}</figure>\n`
  );
}
