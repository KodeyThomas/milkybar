# Debugger GUI mockup

A clickable mockup of a graphical debugger for Milkybar protocols. It replays 22 recorded runs of [`examples/goals/schnorr.mb`](../examples/goals/schnorr.mb), in which an attacker delivers, alters or drops each message, and shows why the agreement goal breaks. It is not connected to the `milkybar` binary.

The design rules are in [DESIGN.md](DESIGN.md).

## Build

```sh
gui/build.sh
```

This needs Python 3 and writes two self-contained pages to `target/gui/`:

- `debugger.html` is the debugger. Press `?` in it for the keys.
- `components.html` shows every component in all its states, with a place to leave feedback on each.

## Files

| File | Contents |
|---|---|
| `gui.css` | Design tokens and components, shared by both pages |
| `light.js` | Everything that glows or slides: the Play rim, the wires, the timeline, the switches |
| `icons.js` | Icons |
| `shell.html`, `gui.js` | The debugger |
| `components.html`, `sheet.css`, `sheet.js` | The component page |
| `data.b64` | The recorded runs, as gzipped JSON in base64 |
| `fix.patch` | The change the debugger suggests for `schnorr.mb` |

A case is named by one letter for each of `R`, `c` and `s`: `d` delivered, `s` one step added (`G` or 1), `X` the public key added, `x` dropped. `sds` adds `G` to `R` and 1 to `s`.

## Limits

- The recorder is not in this repository, so `data.b64` cannot be regenerated here. If `schnorr.mb` changes, the recording no longer matches it.
- Long stretches that pack or unpack saved state keep only their first 14 instructions.
- The layout is made for a desktop window and is cramped on a phone.

## Fonts

Geist and Ioskeley Mono are subsets, under the SIL Open Font License: [Geist](Geist-OFL.txt), [Ioskeley Mono](IoskeleyMono-OFL.txt).
