| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `take(used, amount, limit)` | The exact sum `used + amount`, if it is at most `limit` | `None` otherwise. It never wraps. | — |

```milkybar
import "std/state/quota.mb" as quota;

test "take" {
    assert quota::take(2u8, 1, 3) == Option::Some(3);
    assert quota::take(3u8, 1, 3) == Option::None && quota::take(255u8, 1, 255) == Option::None;
}
```
