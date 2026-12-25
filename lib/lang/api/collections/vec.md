| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `length(xs)` | The number of elements | None | — |
| `is_empty(xs)` | Whether there are none | None | — |
| `last(xs)` | The element that was added last | `None` if there are none | — |
| `append(xs, ys)` | The elements of xs and then those of ys, with the capacity of xs | `CapacityError::Full` if they don't all fit. Then none is added. | — |
| `from_array(items)` | The M elements in order. The expected type gives the capacity N. | A compile error for M > N | — |
| `contains(xs, x)` | Whether an element equals x | None | `x` |

```milkybar
import "std/collections/vec.mb" as vec;

fn list() -> Vec<u8, 3> {
    return vec::from_array([4, 9]);
}

test "from_array, length, is_empty, last" {
    assert vec::length(list()) == 2 && !vec::is_empty(list());
    assert vec::last(list()) == Option::Some(9);
    let none: Vec<u8, 3> = Vec::empty();
    assert vec::is_empty(none) && vec::last(none) == Option::None;
}

test "append, contains" {
    let more: Vec<u8, 1> = vec::from_array([5]);
    let all: Vec<u8, 3> = vec::from_array([4, 9, 5]);
    assert vec::append(list(), more) == Result::Ok(all);
    assert vec::append(list(), list()) == Result::Err(CapacityError::Full);
    assert vec::contains(all, 5) && !vec::contains(list(), 5);
}
```
