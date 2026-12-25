| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `is_some(value)` | Whether there is a value | None | — |
| `is_none(value)` | Whether there is none | None | — |
| `unwrap_or(value, fallback)` | The value, or `fallback` for `None` | None | `fallback` |
| `or(first, second)` | `first` if it has a value, otherwise `second` | None | `second` |
| `ok_or(value, error)` | `Ok` with the value | `Err(error)` for `None` | `error` |

```milkybar
import "std/option.mb" as option;

const SEAT: Option<u8> = Option::Some(4);
const NONE: Option<u8> = Option::None;

test "is_some, is_none" {
    assert option::is_some(SEAT) && option::is_none(NONE);
}

test "unwrap_or, or" {
    assert option::unwrap_or(SEAT, 1) == 4 && option::unwrap_or(NONE, 1) == 1;
    assert option::or(NONE, SEAT) == SEAT;
}

test "ok_or" {
    assert option::ok_or(SEAT, false) == Result::Ok(4);
    assert option::ok_or(NONE, false) == Result::Err(false);
}
```
