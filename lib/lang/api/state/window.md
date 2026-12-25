| Item | Meaning |
|---|---|
| `Window<W>` | The highest accepted number, and which of the W numbers up to it were accepted. W is the width of an unsigned integer. |
| `ReplayError` | Why a number is refused |
| `ReplayError::Repeated` | It was accepted before |
| `ReplayError::TooOld` | It is W or more below the highest accepted number |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `empty()` | A window that has accepted nothing. The expected type gives W. | None | — |
| `accept(window, value)` | The window with `value` accepted. The numbers start at 0 and may come in any order. | `Repeated`, `TooOld` | — |

```milkybar
import "std/result.mb" as result;
import "std/state/window.mb" as window;

type Seen = window::Window<8>;

fn after(before: Seen, value: u64) -> Seen {
    return result::unwrap_or(window::accept(before, value), before);
}

test "Window, empty, accept" {
    let none: window::Window<8> = window::empty();
    assert result::is_ok(window::accept(none, 0));
    assert result::is_ok(window::accept(after(none, 9), 2));
}

test "ReplayError, ReplayError::Repeated, ReplayError::TooOld" {
    let seen = after(window::empty(), 9);
    assert result::err(window::accept(seen, 9)) == Option::Some(window::ReplayError::Repeated);
    assert result::err(window::accept(seen, 1)) == Option::Some(window::ReplayError::TooOld);
}
```
