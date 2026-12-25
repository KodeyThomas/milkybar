| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `count(xs, x)` | How many elements equal x | None | `xs`, `x` |
| `contains(xs, x)` | Whether an element equals x | None | `xs`, `x` |
| `find(xs, x)` | The index of the first element that equals x | `None` if there is none | — |
| `fill(xs, start, end, x)` | The array with x from `start` up to but not including `end` | `None` if `start` is above `end`, or `end` above N | `xs`, `x` |
| `reverse(xs)` | The elements from the last to the first | None | `xs` |
| `copy_part(xs, start)` | The M elements from `start` on. The expected type gives M. | `None` if fewer are left; a compile error for M = 0 | `xs` |

```milkybar
import "std/collections/array.mb" as array;

const TIDES: [u8; 4] = [3, 5, 3, 1];

test "count, contains, find" {
    assert array::count(TIDES, 3) == 2 && array::contains(TIDES, 5);
    assert array::find(TIDES, 3) == Option::Some(0) && array::find(TIDES, 4) == Option::None;
}

test "fill, reverse" {
    assert array::fill(TIDES, 1, 3, 0) == Option::Some([3, 0, 0, 1]);
    assert array::fill(TIDES, 1, 5, 0) == Option::None;
    assert array::reverse(TIDES) == [1, 3, 5, 3];
}

test "copy_part" {
    let middle: Option<[u8; 2]> = array::copy_part(TIDES, 1);
    assert middle == Option::Some([5, 3]);
    assert array::copy_part::<u8, 4, 2>(TIDES, 3) == Option::None;
}
```
