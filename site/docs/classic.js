/** Turns a module without imports into a script that sets `globalThis[name]` to its exports. */
export function classicScript(source, name) {
  const exported = Array.from(
    source.matchAll(/^export (?:function|const) (\w+)/gm),
    ([, id]) => id,
  );
  const body = source.replace(/^export /gm, '');
  return `globalThis.${name} = (() => {\n${body}\nreturn { ${exported.join(', ')} };\n})();\n`;
}
