| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `count_true(flags)` | How many of the N flags are true, 0 for an empty array | None | `flags` |

```milkybar
import "std/collections/count.mb" as count;

test "count_true" {
    assert count::count_true([true, false, true]) == 2;
    assert count::count_true([]) == 0;
}
```
