| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `next(last)` | `last + 1`, for an unsigned integer of any width | `None` at the highest value | — |
| `accept(last, value)` | `value`, if it is greater than `last` | `None` otherwise | — |

```milkybar
import "std/state/counter.mb" as counter;

test "next, accept" {
    assert counter::next(7u8) == Option::Some(8) && counter::next(255u8) == Option::None;
    assert counter::accept(7u64, 9) == Option::Some(9) && counter::accept(7u64, 7) == Option::None;
}
```
