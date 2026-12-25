| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `leaf(entry)` | The SHA-256 hash of the byte 0 and the entry | None | `entry` |
| `node(left, right)` | The SHA-256 hash of the byte 1 and two subtrees | None | `left`, `right` |
| `root(leaves)` | The root of a list of leaf hashes, which may be empty | None | — |
| `prove(leaves, index)` | The hashes that lead from the entry at `index` to the root | `None` if there is no such entry; a compile error for a capacity of 0 | — |
| `verify(entry, index, size, proof, root_hash)` | Whether the proof leads from this entry, at this index of a list of `size` entries, to the root | `false` also for a size of 0, an index of `size` or more, and a short or long proof | `entry`, `root_hash` |

```milkybar
import "std/collections/vec.mb" as vec;
import "std/merkle.mb" as merkle;

fn list() -> Vec<[u8; 32], 2> {
    return vec::from_array([merkle::leaf(b"tea"), merkle::leaf(b"milk")]);
}

test "leaf, node, root" {
    assert merkle::root(list()) == merkle::node(merkle::leaf(b"tea"), merkle::leaf(b"milk"));
}

test "prove, verify" {
    let proof: Vec<[u8; 32], 1> = vec::from_array([merkle::leaf(b"tea")]);
    assert merkle::prove(list(), 1) == Option::Some(proof);
    assert merkle::prove(list(), 2) == Option::None;
    assert merkle::verify(b"milk", 1, 2, proof, merkle::root(list()));
    assert !merkle::verify(b"salt", 1, 2, proof, merkle::root(list()));
}
```
