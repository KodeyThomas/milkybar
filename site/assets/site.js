(() => {
  const selectText = (node) => {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  };

  const copyButton = (label, text, fallback) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'copy';
    button.textContent = label;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(text());
        button.textContent = 'Copied';
      } catch {
        selectText(fallback);
        button.textContent = 'Selected. Press Ctrl or Cmd and C';
      }
      setTimeout(() => {
        button.textContent = label;
      }, 2400);
    });
    return button;
  };

  const commandsOf = (text) =>
    text
      .split('\n')
      .filter((line) => line.startsWith('$ '))
      .map((line) => line.slice(2))
      .join('\n');

  for (const pre of document.querySelectorAll('pre[data-copy]')) {
    const bar = pre.previousElementSibling;
    if (!bar) continue;
    const several = pre.dataset.copy.includes('\n');
    const button = copyButton(several ? 'Copy the commands' : 'Copy the command', () => pre.dataset.copy, pre);
    (bar.querySelector('.acts') ?? bar).append(button);
  }

  for (const figure of document.querySelectorAll('figure.code')) {
    const bar = figure.querySelector('.acts');
    const code = figure.querySelector('pre code');
    if (!bar || !code) continue;
    const commands = figure.dataset.language === 'console' ? commandsOf(code.textContent) : '';
    const several = commands.includes('\n');
    const label = commands ? (several ? 'Copy the commands' : 'Copy the command') : 'Copy';
    bar.append(copyButton(label, () => commands || code.textContent, code));
  }

  const boxes = document.querySelectorAll('.code pre, .table, .term pre, .scrolls');
  const cut = (box) => box.classList.toggle('cut', box.scrollLeft + box.clientWidth < box.scrollWidth - 1);
  const scrollers = () => {
    for (const box of boxes) {
      if (box.scrollWidth > box.clientWidth + 1) box.tabIndex = 0;
      else box.removeAttribute('tabindex');
      cut(box);
    }
  };
  for (const box of boxes) box.addEventListener('scroll', () => cut(box), { passive: true });
  scrollers();
  window.addEventListener('resize', scrollers);
  if (document.fonts?.ready) document.fonts.ready.then(scrollers);

  const bench = document.getElementById('bench');
  const trouble = document.getElementById('trouble');
  if (bench && trouble) {
    window.addEventListener('load', () => {
      if (!bench.hidden || !trouble.hidden) return;
      trouble.textContent = 'A part of this page did not load, so the playground cannot start. Load the page again.';
      trouble.hidden = false;
    });
  }

  const rig = document.querySelector('.rig');
  const live = document.getElementById('live');
  if (rig && live) {
    rig.addEventListener('change', () => {
      const shown = [...rig.querySelectorAll('#verdict .st')].find((node) => node.checkVisibility({ visibilityProperty: true }));
      if (shown) live.textContent = shown.querySelector('.says').textContent;
    });
  }
})();
