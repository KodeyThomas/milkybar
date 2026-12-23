---
name: Milkybar debugger
description: A protocol debugger where the only colour is the protocol's own.
colors:
  # dark, then light. gui.css is the source; these are copies
  shell: ["#050506", "#eeeef0"]
  panel: ["#0c0c0e", "#fdfdfd"]
  rail: ["#101013", "#f7f7f8"]
  raised: ["#19191c", "#ffffff"]
  cap: ["#1d1d20", "#ffffff"]
  t1: ["oklch(97% 0 0)", "oklch(20% 0 0)"]
  t2: ["oklch(76% .006 280)", "oklch(41% .006 280)"]
  t3: ["oklch(67% .008 280)", "oklch(47% .007 280)"]
  t4: ["oklch(60% .008 280)", "oklch(52% .007 280)"]
  value-X: ["oklch(75% .14 262)", "oklch(48% .2 262)"]
  value-x: ["oklch(74% .17 302)", "oklch(50% .22 300)"]
  value-k: ["oklch(78% .15 55)", "oklch(50% .14 48)"]
  value-R: ["oklch(83% .13 184)", "oklch(46% .09 190)"]
  value-c: ["oklch(88% .16 98)", "oklch(48% .1 86)"]
  value-s: ["oklch(77% .18 342)", "oklch(49% .21 342)"]
  ok: ["oklch(80% .18 150)", "oklch(60% .16 150)"]
  warn: ["oklch(82% .16 76)", "oklch(68% .16 66)"]
  bad: ["oklch(67% .22 25)", "oklch(60% .23 27)"]
typography:
  headline: { fontFamily: Geist, fontSize: 22px, fontWeight: 600, letterSpacing: -.02em }
  equation: { fontFamily: Ioskeley Mono Term, fontSize: 20px, fontWeight: 500 }
  body: { fontFamily: Geist, fontSize: 14px, lineHeight: 21px }
  control: { fontFamily: Geist, fontSize: 13px, fontWeight: 500 }
  detail: { fontFamily: Geist, fontSize: 12px }
  code: { fontFamily: Ioskeley Mono Term, fontSize: 12px }
rounded: { plate: 5px, control: 7px, panel: 12px, card: 14px, play: 999px }
---

# Milkybar debugger design language

## Overview

Someone opens this window to find out why a proof was accepted when it should not have been. Four rules decide how everything looks.

1. **Colour belongs to the protocol.** Six values and three verdicts have a colour. The app has none, not even for focus.
2. **Red is altered.** A message the attacker changed leaves in its own colour and arrives red. A wire is one colour on each side of the attacker, never a gradient, and always an unbroken line. A prime on the value (`R′`) says the same thing without colour.
3. **White is where you are.** The playhead, the current line and the ring round the current operation use the strongest ink. In the light theme that is black.
4. **One key glows.** Play is the only button with light on it and the only pill. Its light is white, or red once a goal breaks.

Dark is the default. Light has the same rules and its own ink values.

## Colors

`X` is blue, `x` violet, `k` orange, `R` teal, `c` yellow, `s` magenta. A value keeps its colour on the wire, in the code, in the stack, on the timeline and in the command palette.

Verdicts differ by mark as well as colour: a disc for holds, a disc gone to grain for violated, a ring for unknown or stopped, a dash for vacuous. `--ok`, `--warn` and `--bad` colour marks and beams. Words use `--ok-ink`, `--warn-ink` and `--bad-ink`.

Text has four steps. `--t1` is what matters now, `--t2` is reading text, `--t3` is detail, and `--t4` is line numbers and code that has already run. All four reach 4.5:1 on the surfaces they are used on. Dim text by choosing a lower step, never with opacity.

## Typography

Geist is for what a person reads. Ioskeley Mono is for what the machine reads: code, bytes, opcodes and the equation. Controls never use mono. Headings are sentence case, with no label above them.

## Layout

The sidebar holds goals and cases, the panel holds the current view, the right side explains it, and the dock moves through the run. Rows are dense and groups are separated by space. Lines appear only between panes and between rows of the same kind.

## Elevation & Depth

The window is flat. Surfaces step up in brightness: shell, panel, rail, raised. Only things over the window cast a shadow (`--lift`). A plate is the selected part of anything, and in a switch it slides.

## Shapes

Plates 5 to 6px, controls 7px, the panel 12px, cards over the window 14px, Play fully round. Grain is a 2px square on a 3px grid wherever it is tiled.

## Components

Every component is shown in all its states in `components.html`.

- **Play key** (`.prism`, `Light.rim`): white light fills the rim in five steps, for `X`, `R`, `c`, `s` and the verdict. The whole rim turns red if the run breaks a goal. Pressing it sends one wave round the edge.
- **Keys** (`kbd`): a cap when the key is itself the control. Inside a button or switch it is a quiet suffix, never a box in a box. Add `data-key` so the one on screen goes down when the real one is pressed.
- **Switch** (`.seg`): one well and one sliding plate. Mark a choice that alters the run with `.hot` and its plate turns red.
- **Wire** (`Light.beam`): modes are `d` delivered, `a` altered (red past the attacker), `x` dropped (fades out).
- **Timeline** (`Light.track`): each phase fills with the colour of the value it sends. Grain rises where the stack differs from the honest run.
- **Instructions** (`.ir`): ranked by weight and brightness, not hue. Moving words is dim, arithmetic brighter, cryptography bold.

### Motion

Light moves while someone is using the window and settles a few seconds after they stop. Controls answer within about 0.3 seconds. With reduced motion on, everything is drawn in its final state and nothing drifts.

## Do's and Don'ts

- Do give a new protocol value its own hue, at least 30 degrees from its neighbours.
- Do give a new state its own shape before giving it a colour.
- Don't use a value colour for a button, link or heading.
- Don't add a second glowing control.
- Don't put a word in a pill, a card in a card, or a stripe down one side of a box.
- Don't run several hues along one line. No rainbows.
- Don't use pixel grain on a wire or the Play key. It stays in the check, the timeline and the violated mark, and always means the attacker was here.
