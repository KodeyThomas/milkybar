import { foot, head, top } from './shell.js';

/** With `url`, every link is absolute, so the page works for a missing address at any depth. */
export function notFound({ url }) {
  const root = url ?? '';
  return `${head({
    title: 'Page not found · Milkybar',
    description: 'This address has no page.',
    root,
    path: '404.html',
  })}
${top({ root })}
<main class="wrap lost" id="content">
  <span class="cut" aria-hidden="true"></span>
  <h1>This message was dropped.</h1>
  <p>No page has this address. It may have moved when the documentation was rearranged.</p>
  <ul>
    <li><a href="${root}index.html">The home page</a></li>
    <li><a href="${root}docs/index.html">The documentation, with a search</a></li>
    <li><a href="${root}playground.html">The playground</a></li>
  </ul>
</main>
${foot({ root })}`;
}
