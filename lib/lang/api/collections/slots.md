| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `count_filled(slots)` | How many of the N options hold a value | None | — |
| `first_free(slots)` | The index of the first `None` | `None` if every slot is filled | — |
| `all_filled(slots)` | Whether every slot is filled, true for no slots | None | — |

```milkybar
import "std/collections/slots.mb" as slots;

test "count_filled, first_free, all_filled" {
    let half: [Option<u8>; 2] = [Option::Some(7), Option::None];
    let full: [Option<u8>; 2] = [Option::Some(7), Option::Some(8)];
    assert slots::count_filled(half) == 1;
    assert slots::first_free(half) == Option::Some(1) && slots::first_free(full) == Option::None;
    assert slots::all_filled(full) && !slots::all_filled(half);
}
```
