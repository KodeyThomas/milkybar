| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `is_ok(value)` | Whether it is a success | None | — |
| `is_err(value)` | Whether it is an error | None | — |
| `unwrap_or(value, fallback)` | The value, or `fallback` for an error | None | `fallback` |
| `ok(value)` | The value, without the reason of an error | `None` for an error | — |
| `err(value)` | The error | `None` for a success | — |

```milkybar
import "std/result.mb" as result;

const FULL: Result<u8, CapacityError> = Result::Err(CapacityError::Full);
const SEAT: Result<u8, CapacityError> = Result::Ok(4);

test "is_ok, is_err" {
    assert result::is_ok(SEAT) && result::is_err(FULL);
}

test "unwrap_or, ok, err" {
    assert result::unwrap_or(SEAT, 1) == 4 && result::unwrap_or(FULL, 1) == 1;
    assert result::ok(SEAT) == Option::Some(4) && result::ok(FULL) == Option::None;
    assert result::err(FULL) == Option::Some(CapacityError::Full);
}
```
