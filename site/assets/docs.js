(() => {
  const box = document.querySelector('.search');
  if (!box) return;
  const input = box.querySelector('input');
  const list = box.querySelector('[role=listbox]');
  const status = box.querySelector('[role=status]');
  const base = box.dataset.base;
  let loading;
  let active = -1;

  const load = () => {
    loading ??= new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = box.dataset.script;
      script.onload = () => resolve(globalThis.milkybarSearch.search);
      script.onerror = () => {
        loading = undefined;
        reject(new Error('The search index did not load.'));
      };
      document.head.append(script);
    });
    return loading;
  };

  const close = () => {
    list.hidden = true;
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
    active = -1;
  };

  const select = (index) => {
    const options = list.querySelectorAll('[role=option]');
    if (!options.length) return;
    active = (index + options.length) % options.length;
    options.forEach((option, at) => option.setAttribute('aria-selected', String(at === active)));
    input.setAttribute('aria-activedescendant', options[active].id);
    options[active].scrollIntoView({ block: 'nearest' });
  };

  const line = (className, text) => {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
  };

  const show = (results, query) => {
    list.replaceChildren();
    active = -1;
    input.removeAttribute('aria-activedescendant');
    results.forEach(({ title, group, heading, href, text }, index) => {
      const item = document.createElement('li');
      item.id = `q-${index}`;
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', 'false');
      const link = document.createElement('a');
      link.href = base + href;
      link.tabIndex = -1;
      link.append(line('r-title', heading || title), line('r-where', heading ? `${group}, ${title}` : group));
      if (text) link.append(line('r-text', text));
      item.append(link);
      list.append(item);
    });
    if (!results.length) {
      const none = document.createElement('li');
      none.className = 'r-none';
      none.textContent = `Nothing matches “${query}”. A result needs every word.`;
      list.append(none);
    }
    status.textContent = results.length === 1 ? '1 result' : `${results.length} results`;
    list.hidden = false;
    input.setAttribute('aria-expanded', 'true');
  };

  const search = async () => {
    const query = input.value.trim();
    if (!query) {
      close();
      status.textContent = '';
      return;
    }
    const waiting = setTimeout(() => {
      const wait = document.createElement('li');
      wait.className = 'r-none';
      wait.textContent = 'Loading the search index.';
      list.replaceChildren(wait);
      list.hidden = false;
      status.textContent = wait.textContent;
    }, 300);
    try {
      const find = await load();
      if (query === input.value.trim()) show(find(query, 12), query);
    } catch (error) {
      list.replaceChildren();
      const failed = document.createElement('li');
      failed.className = 'r-none';
      failed.textContent = error.message;
      list.append(failed);
      list.hidden = false;
      input.setAttribute('aria-expanded', 'true');
      status.textContent = error.message;
    } finally {
      clearTimeout(waiting);
    }
  };

  input.addEventListener('focus', () => load().catch(() => {}), { once: true });
  input.addEventListener('input', search);
  input.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (list.hidden) search();
      else select(active + (event.key === 'ArrowDown' ? 1 : -1));
    } else if (event.key === 'Enter') {
      const options = list.querySelectorAll('[role=option] a');
      const chosen = options[active < 0 ? 0 : active];
      if (!list.hidden && chosen) {
        event.preventDefault();
        window.location.href = chosen.href;
      }
    } else if (event.key === 'Escape') {
      if (!list.hidden) event.preventDefault();
      close();
    }
  });
  document.addEventListener('click', (event) => {
    if (!box.contains(event.target)) close();
  });
  box.addEventListener('focusout', (event) => {
    if (!box.contains(event.relatedTarget)) close();
  });
  box.hidden = false;

  const entries = [...document.querySelectorAll('.toc a')];
  const targets = entries.map((entry) => document.getElementById(decodeURIComponent(entry.hash.slice(1)))).filter(Boolean);
  if (targets.length && 'IntersectionObserver' in window) {
    const mark = () => {
      const passed = targets.filter((target) => target.getBoundingClientRect().top < 120);
      const current = passed.at(-1) ?? targets[0];
      for (const entry of entries) {
        if (decodeURIComponent(entry.hash.slice(1)) === current.id) entry.setAttribute('aria-current', 'location');
        else entry.removeAttribute('aria-current');
      }
    };
    let queued = false;
    document.addEventListener('scroll', () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => {
        queued = false;
        mark();
      });
    }, { passive: true });
    mark();
  }
})();
