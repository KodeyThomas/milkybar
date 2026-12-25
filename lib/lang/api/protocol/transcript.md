| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `begin(label)` | A transcript with the domain label as its first part. Each part is its length in four big-endian bytes, then its bytes. | Traps for 2³² bytes or more | `label` |
| `add(transcript, part)` | The transcript with one more part | As `begin` | `transcript`, `part` |
| `add_array(transcript, part)` | The same for the N bytes of an array | As `begin` | `transcript`, `part` |
| `add_integer(transcript, x)` | The same for the B / 8 big-endian bytes of an unsigned integer | None | `transcript`, `x` |

```milkybar
import "std/protocol/transcript.mb" as transcript;

test "begin, add, add_array, add_integer" {
    let start = transcript::begin(b"vote");
    assert start == b"\x00\x00\x00\x04vote";
    assert transcript::add(start, b"yes") == start + b"\x00\x00\x00\x03yes";
    assert transcript::add_array(start, [7, 8]) == start + b"\x00\x00\x00\x02\x07\x08";
    assert transcript::add_integer(start, 258u16) == start + b"\x00\x00\x00\x02\x01\x02";
}
```
