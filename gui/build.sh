#!/bin/bash
# usage: gui/build.sh [OUT_DIR]
set -euo pipefail
cd "$(dirname "$0")"
out="${1:-../target/gui}"
mkdir -p "$out"
python3 - "$out" <<'P'
import base64, json, re, sys
from pathlib import Path

text = lambda name: Path(name).read_text(encoding='utf-8')
font = lambda m: f'url(data:font/woff2;base64,{base64.b64encode(Path(m[1]).read_bytes()).decode()})'
css = lambda name: re.sub(r'url\(([\w-]+\.woff2)\)', font, text(name))
js = lambda source: source.replace('</script', '<\\/script')

debugger = text('shell.html')
for slot, content in {
    '/*CSS*/': css('gui.css') + '\n' + css('trace.css'),
    '/*TRACE*/': js(text('trace.js')),
    '/*LIGHT*/': js(text('icons.js') + text('light.js')),
    '/*DATA*/': text('data.b64'),
    '/*JS*/': js(text('gui.js').replace("/*PATCH*/''", json.dumps(text('fix.patch')))),
}.items():
    debugger = debugger.replace(slot, content)

sheet = re.sub(r'<link rel="stylesheet" href="([\w-]+\.css)">', lambda m: f'<style>{css(m[1])}</style>', text('components.html'))
sheet = re.sub(r'<script src="([\w-]+\.js)"></script>', lambda m: f'<script>{js(text(m[1]))}</script>', sheet)

for name, page in {'debugger.html': debugger, 'components.html': sheet}.items():
    path = Path(sys.argv[1], name)
    path.write_text(page, encoding='utf-8')
    print(path.resolve())
P
