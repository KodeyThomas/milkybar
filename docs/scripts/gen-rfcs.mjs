#!/usr/bin/env node
// Generate the RFC index and one site page per design/*.md document.
//
// Metadata comes from design/rfcs.json. The design documents themselves are
// read at build time and never copied into git. Files missing from the manifest
// still get a page (with draft/unregistered metadata and a warning) so a new
// design document appears in the site automatically; scripts/check-docs.sh
// rejects the missing manifest entry in CI.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const designDir = path.join(repoRoot, 'design');
const docsRfcsDir = path.join(repoRoot, 'docs', 'rfcs');
const recordsDir = path.join(docsRfcsDir, 'records');
const manifestPath = path.join(designDir, 'rfcs.json');
const generatedMetaPath = path.join(docsRfcsDir, '.generated.json');
const repoBlobBase = 'https://github.com/KodeyThomas/milkybar/blob/main';

const validStatuses = new Set(['draft', 'proposed', 'accepted', 'merged', 'superseded']);

function fail(message) {
  console.error(`gen-rfcs: ${message}`);
  process.exit(1);
}

function readManifest() {
  let raw;
  try {
    raw = fs.readFileSync(manifestPath, 'utf8');
  } catch (err) {
    fail(`cannot read ${path.relative(repoRoot, manifestPath)}: ${err.message}`);
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch (err) {
    fail(`${path.relative(repoRoot, manifestPath)} is not valid JSON: ${err.message}`);
  }
  if (!data || data.schema !== 1 || !Array.isArray(data.rfcs)) {
    fail(`${path.relative(repoRoot, manifestPath)} must have schema 1 and an rfcs array`);
  }
  const byFile = new Map();
  const numbers = new Set();
  for (const entry of data.rfcs) {
    if (!entry || typeof entry !== 'object') fail('every rfcs entry must be an object');
    if (typeof entry.file !== 'string' || !entry.file.startsWith('design/') || !entry.file.endsWith('.md')) {
      fail(`entry has invalid file field: ${JSON.stringify(entry.file)}`);
    }
    if (byFile.has(entry.file)) fail(`duplicate manifest entry for ${entry.file}`);
    if (!Number.isInteger(entry.number) || entry.number < 1) {
      fail(`${entry.file} needs a positive integer number`);
    }
    if (numbers.has(entry.number)) fail(`duplicate RFC number ${entry.number}`);
    numbers.add(entry.number);
    if (typeof entry.title !== 'string' || !entry.title.trim()) fail(`${entry.file} needs a title`);
    if (!validStatuses.has(entry.status)) {
      fail(`${entry.file} has invalid status ${JSON.stringify(entry.status)}; expected draft, proposed, accepted, merged or superseded`);
    }
    if (typeof entry.owner_thread !== 'string' || !entry.owner_thread.trim()) {
      fail(`${entry.file} needs an owner_thread`);
    }
    if (!('linear_issue' in entry)) fail(`${entry.file} needs a linear_issue field (use null when none)`);
    if (!('pr' in entry)) fail(`${entry.file} needs a pr field (use null when none)`);
    if (typeof entry.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(entry.date)) {
      fail(`${entry.file} needs a date in YYYY-MM-DD form`);
    }
    byFile.set(entry.file, entry);
  }
  return byFile;
}

function firstHeading(content, fallback) {
  const match = content.match(/^#\s+(.+?)\s*$/m);
  return match ? match[1] : fallback;
}

function safeSlug(file) {
  return path.basename(file, '.md');
}

function yamlValue(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'number') return String(value);
  return JSON.stringify(String(value));
}

function escapeTitleAngle(text) {
  return text.replace(/</g, '&lt;');
}

function rewriteLinks(line, sourceAbs, designByAbs) {
  return line.replace(/\[([^\]]+)\]\(([^)\s]+)(\s+"[^"]*")?\)/g, (match, text, target, title) => {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target) || target.startsWith('#') || target.startsWith('/')) {
      return match;
    }
    const hashIndex = target.indexOf('#');
    const targetPath = hashIndex === -1 ? target : target.slice(0, hashIndex);
    const anchor = hashIndex === -1 ? '' : target.slice(hashIndex);
    const resolved = path.resolve(path.dirname(sourceAbs), targetPath);
    if (!resolved.startsWith(repoRoot + path.sep)) return match;
    const linkedEntry = designByAbs.get(resolved);
    if (linkedEntry) {
      const slug = safeSlug(linkedEntry.file);
      return `[${text}](/rfcs/records/${slug}${anchor})${title || ''}`;
    }
    if (fs.existsSync(resolved)) {
      const stat = fs.statSync(resolved);
      const rel = path.relative(repoRoot, resolved).split(path.sep).join('/');
      if (stat.isDirectory()) {
        const suffix = rel.endsWith('/') ? rel : `${rel}/`;
        return `[${text}](https://github.com/KodeyThomas/milkybar/tree/main/${suffix}${anchor})${title || ''}`;
      }
      if (stat.isFile()) {
        return `[${text}](${repoBlobBase}/${rel}${anchor})${title || ''}`;
      }
    }
    return match;
  });
}

function escapeAnglesLine(line, state) {
  let out = '';
  let i = 0;
  while (i < line.length) {
    if (state.tickLen > 0) {
      const marker = '`'.repeat(state.tickLen);
      const end = line.indexOf(marker, i);
      if (end === -1) {
        out += line.slice(i);
        i = line.length;
        continue;
      }
      out += line.slice(i, end + state.tickLen);
      i = end + state.tickLen;
      state.tickLen = 0;
      continue;
    }
    if (line[i] === '`') {
      let run = 0;
      while (line[i + run] === '`') run += 1;
      const marker = '`'.repeat(run);
      const end = line.indexOf(marker, i + run);
      if (end === -1) {
        out += line.slice(i);
        state.tickLen = run;
        i = line.length;
        continue;
      }
      out += line.slice(i, end + run);
      i = end + run;
      continue;
    }
    const ch = line[i];
    out += ch === '<' ? '&lt;' : ch;
    i += 1;
  }
  return out;
}

function transformBody(content, sourceAbs, designByAbs) {
  let text = content.replace(/\r\n/g, '\n');
  if (text.startsWith('\uFEFF')) text = text.slice(1);
  let lines = text.split('\n');

  if (lines[0] === '---') {
    const end = lines.findIndex((line, idx) => idx > 0 && line === '---');
    if (end !== -1) lines = lines.slice(end + 1);
  }

  const firstNonBlank = lines.findIndex((line) => line.trim() !== '');
  if (firstNonBlank !== -1 && /^#\s+/.test(lines[firstNonBlank])) {
    lines.splice(firstNonBlank, 1);
  }
  while (lines.length && lines[0].trim() === '') lines.shift();

  let inFence = false;
  const inlineState = { tickLen: 0 };
  const out = [];
  for (const line of lines) {
    if (/^\s*(```|~~~)/.test(line)) {
      inFence = !inFence;
      out.push(line);
      continue;
    }
    if (inFence) {
      out.push(line);
      continue;
    }
    let next = rewriteLinks(line, sourceAbs, designByAbs);
    next = escapeAnglesLine(next, inlineState);
    out.push(next);
  }
  return out.join('\n').replace(/\s+$/g, '') + '\n';
}

function statusLine(entry) {
  const linear = entry.linear_issue ?? 'none';
  const pr = entry.pr === null || entry.pr === undefined ? 'none' : `#${entry.pr}`;
  const date = entry.date ?? 'none';
  return `Status: ${entry.status}. Owner thread: ${entry.owner_thread}. Linear: ${linear}. PR: ${pr}. Date: ${date}.`;
}

function formatPr(pr) {
  return pr === null || pr === undefined ? 'none' : `#${pr}`;
}

function escapeTableCell(text) {
  return String(text).replace(/\|/g, '\\|');
}

function main() {
  const byFile = readManifest();
  const designFiles = fs.existsSync(designDir)
    ? fs.readdirSync(designDir).filter((name) => name.endsWith('.md')).sort()
    : [];
  const designRelFiles = new Set(designFiles.map((name) => `design/${name}`));

  for (const file of [...byFile.keys()].sort()) {
    if (!designRelFiles.has(file)) {
      console.warn(`gen-rfcs: warning: manifest entry ${file} has no design document`);
    }
  }

  const entries = [];
  const missingManifest = [];
  for (const name of designFiles) {
    const relFile = `design/${name}`;
    const sourceAbs = path.join(designDir, name);
    const content = fs.readFileSync(sourceAbs, 'utf8');
    let entry = byFile.get(relFile);
    if (!entry) {
      missingManifest.push(relFile);
      console.warn(`gen-rfcs: warning: ${relFile} is missing from design/rfcs.json; generating with draft/unregistered metadata`);
      entry = {
        file: relFile,
        number: null,
        title: firstHeading(content, name.replace(/\.md$/, '')),
        short_title: firstHeading(content, name.replace(/\.md$/, '')),
        status: 'draft',
        owner_thread: 'unassigned',
        linear_issue: null,
        pr: null,
        date: null,
        unregistered: true,
      };
    }
    entries.push(entry);
  }

  entries.sort((a, b) => {
    const an = a.number ?? Number.MAX_SAFE_INTEGER;
    const bn = b.number ?? Number.MAX_SAFE_INTEGER;
    if (an !== bn) return an - bn;
    return a.file.localeCompare(b.file);
  });

  const entriesByFile = new Map(entries.map((entry) => [entry.file, entry]));
  const designByAbs = new Map(entries.map((entry) => [path.join(repoRoot, entry.file), entry]));

  fs.rmSync(recordsDir, { recursive: true, force: true });
  fs.mkdirSync(recordsDir, { recursive: true });

  const sidebarEntries = [];
  for (const entry of entries) {
    const slug = safeSlug(entry.file);
    const sourceAbs = path.join(repoRoot, entry.file);
    const content = fs.readFileSync(sourceAbs, 'utf8');
    const label = entry.number === null || entry.number === undefined
      ? 'Unregistered'
      : `RFC-${String(entry.number).padStart(4, '0')}`;
    const displayTitle = entry.unregistered ? `${entry.title} (unregistered)` : entry.title;
    const body = transformBody(content, sourceAbs, designByAbs);
    const lines = [];
    lines.push('---');
    lines.push(`number: ${yamlValue(entry.number)}`);
    lines.push(`title: ${yamlValue(entry.title)}`);
    lines.push(`short_title: ${yamlValue(entry.short_title || entry.title)}`);
    lines.push(`status: ${yamlValue(entry.status)}`);
    lines.push(`owner_thread: ${yamlValue(entry.owner_thread)}`);
    lines.push(`linear_issue: ${yamlValue(entry.linear_issue ?? null)}`);
    lines.push(`pr: ${yamlValue(entry.pr ?? null)}`);
    lines.push(`date: ${yamlValue(entry.date ?? null)}`);
    lines.push(`design_file: ${yamlValue(entry.file)}`);
    if (entry.superseded_by) lines.push(`superseded_by: ${yamlValue(entry.superseded_by)}`);
    lines.push('editLink: false');
    lines.push('---');
    lines.push('');
    lines.push(`# ${label}: ${escapeTitleAngle(entry.title)}`);
    lines.push('');
    lines.push(statusLine(entry));
    lines.push('');
    lines.push(`Source: [\`${entry.file}\`](${repoBlobBase}/${entry.file}). This page is generated at build time from the design document; edit the source, not this page.`);
    if (entry.unregistered) {
      lines.push('');
      lines.push('This design document is not yet listed in `design/rfcs.json`, so the fields above are placeholders and `scripts/check-docs.sh` will fail until an entry is added.');
    }
    if (entry.superseded_by) {
      const superEntry = entriesByFile.get(entry.superseded_by);
      if (superEntry) {
        const superLabel = `RFC-${String(superEntry.number).padStart(4, '0')}`;
        lines.push('');
        lines.push(`Superseded by [${superLabel}: ${superEntry.title}](/rfcs/records/${safeSlug(superEntry.file)}).`);
      } else {
        lines.push('');
        lines.push(`Superseded by \`${entry.superseded_by}\`.`);
      }
    }
    lines.push('');
    lines.push(body);
    fs.writeFileSync(path.join(recordsDir, `${slug}.md`), lines.join('\n'), 'utf8');
    sidebarEntries.push({
      label,
      title: entry.short_title || entry.title,
      link: `/rfcs/records/${slug}`,
      status: entry.status,
      number: entry.number ?? null,
      file: entry.file,
    });
  }

  const indexLines = [];
  indexLines.push('---');
  indexLines.push('title: RFC index');
  indexLines.push('---');
  indexLines.push('');
  indexLines.push('# Design RFCs');
  indexLines.push('');
  indexLines.push('These pages come from `design/*.md` when the site builds. Metadata in `design/rfcs.json` gives each RFC its number, title, status, owner thread, Linear issue, PR and date. Adding a design document makes it appear here and in the sidebar; `scripts/check-docs.sh` fails until the document has a manifest entry.');
  indexLines.push('');
  indexLines.push('See [RFC process](/rfcs/process) for when a design document is required and how it is reviewed, and [RFC template](/rfcs/template) for the starting skeleton.');
  indexLines.push('');
  indexLines.push('| RFC | Title | Status | Owner | Linear | PR | Date |');
  indexLines.push('|---|---|---|---|---|---|---|');
  for (const entry of entries) {
    const slug = safeSlug(entry.file);
    const label = entry.number === null || entry.number === undefined
      ? 'unregistered'
      : `RFC-${String(entry.number).padStart(4, '0')}`;
    indexLines.push(`| ${label} | [${escapeTableCell(entry.title)}](/rfcs/records/${slug}) | ${escapeTableCell(entry.status)} | ${escapeTableCell(entry.owner_thread)} | ${escapeTableCell(entry.linear_issue ?? 'none')} | ${formatPr(entry.pr)} | ${escapeTableCell(entry.date ?? 'none')} |`);
  }
  indexLines.push('');
  indexLines.push('Statuses: `draft` is still being written; `proposed` is written and waiting for review or an owner decision; `accepted` is approved but not merged; `merged` is approved and on `main`; `superseded` has been replaced by a later RFC.');
  indexLines.push('');
  fs.writeFileSync(path.join(docsRfcsDir, 'index.md'), indexLines.join('\n'), 'utf8');

  fs.writeFileSync(generatedMetaPath, `${JSON.stringify({ entries: sidebarEntries, missingManifest }, null, 2)}\n`, 'utf8');
  console.log(`gen-rfcs: ${entries.length} RFC page(s), ${missingManifest.length} missing manifest entr${missingManifest.length === 1 ? 'y' : 'ies'}`);
}

main();
