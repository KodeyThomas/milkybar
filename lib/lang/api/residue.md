| Item | Meaning |
|---|---|
| `Residue<M>` | An integer modulo M, for M ≥ 2 in the type. Two moduli don't mix, and nothing divides. |
| `Residue::SIZE` | The bytes that M − 1 needs |
| `Modular<B>` | An unsigned integer of B bits with a modulus that is known only at run time. It has no operators and no encoding. |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Residue::new(x)` | The residue x, for x < M | `NotCanonical` for any other x | — |
| `Residue::reduce(x)` | The residue of an unsigned integer of any width | None | `x` |
| `Residue::value(a)` | The integer below M | None | `a` |
| `Residue::zero()`, `Residue::one()` | 0 and 1 | None | — |
| `Residue::add(a, b)`, `a + b` | The sum modulo M | None | `a`, `b` |
| `a - b` | The difference modulo M | None | `a`, `b` |
| `Residue::neg(a)`, `-a` | The negation modulo M | None | `a` |
| `Residue::mul(a, b)`, `a * b` | The product modulo M | None | `a`, `b` |
| `Residue::equal(a, b)`, `a == b` | Whether they are the same residue | None | `a`, `b` |
| `Residue::encode(value)` | Its big-endian bytes | None: always `Some` | `value` |
| `Residue::decode(wire)` | The residue with this encoding | `None` for an integer of M or more | — |
| `Modular::new(x, m)` | The residue x modulo m, for m ≥ 2 and x < m | `InvalidModulus`, then `NotCanonical` | — |
| `Modular::reduce(x, m)` | The residue of x modulo m, for m ≥ 2 | `InvalidModulus` | — |
| `Modular::value(a)` | The integer below the modulus | None | `a` |
| `Modular::modulus(a)` | The modulus | None | `a` |
| `Modular::add(a, b)` | The sum, for equal moduli | `ModulusMismatch` | — |
| `Modular::sub(a, b)` | The difference, for equal moduli | `ModulusMismatch` | — |
| `Modular::mul(a, b)` | The product, for equal moduli | `ModulusMismatch` | — |
| `Modular::equal(a, b)` | Whether they are the same residue, for equal moduli | `ModulusMismatch` | — |
| `Modular::neg(a)` | The negation | None | `a` |
| `Modular::pow(a, e)` | a to the power of the unsigned integer e. e = 0 gives one. | None | — |
| `Modular::inverse(a)` | The inverse of a value that has no common factor with the modulus | `NotInvertible` | — |

```milkybar
import "std/algebra.mb" as algebra;
import "std/residue.mb" as residue;

type Hour = residue::Residue<12>;
type Mod = residue::Modular<8>;
type Error = algebra::ArithmeticError;

fn of(x: u8, m: u8) -> Mod {
    let none: Vec<Mod, 1> = Vec::empty();
    return match Mod::new(x, m) {
        Result::Ok(a) => a,
        Result::Err(e) => none[0]
    };
}

fn is(found: Result<Mod, Error>, x: u8) -> bool {
    return match found {
        Result::Ok(a) => Mod::value(a) == x,
        Result::Err(e) => false
    };
}

fn fails(found: Result<Mod, Error>, error: Error) -> bool {
    return match found {
        Result::Ok(a) => false,
        Result::Err(e) => e == error
    };
}

test "Residue, Residue::new, Residue::reduce, Residue::value" {
    let three: residue::Residue<12> = residue::Residue::reduce(15u8);
    assert Hour::new(3u8) == Result::Ok(three);
    assert Hour::new(12u8) == Result::Err(Error::NotCanonical);
    assert Hour::value(three) == 3;
}

test "Residue::zero, Residue::one, Residue::add, Residue::neg, Residue::mul, Residue::equal" {
    let eleven = Hour::reduce(11u8);
    assert eleven + Hour::one() == Hour::zero();
    assert -eleven == Hour::one();
    assert Hour::zero() - Hour::one() == eleven;
    assert eleven * eleven == Hour::one() && eleven != Hour::one();
}

test "Residue::SIZE, Residue::encode, Residue::decode" {
    assert Hour::SIZE == 1;
    assert Hour::encode(Hour::reduce(23u8)) == Option::Some([11]);
    assert Hour::decode([11]) == Option::Some(Hour::reduce(11u8));
    assert Hour::decode([12]) == Option::None;
}

test "Modular, Modular::new, Modular::reduce" {
    let two: Result<residue::Modular<8>, Error> = residue::Modular::reduce(7, 5);
    assert is(two, 2) && is(Mod::new(2, 5), 2);
    assert fails(Mod::new(5, 5), Error::NotCanonical);
    assert fails(Mod::new(1, 1), Error::InvalidModulus);
    assert fails(Mod::reduce(7, 0), Error::InvalidModulus);
}

test "Modular::value, Modular::modulus, Modular::neg, Modular::pow" {
    let two = of(2, 5);
    assert Mod::value(two) == 2 && Mod::modulus(two) == 5;
    assert Mod::value(Mod::neg(two)) == 3;
    assert Mod::value(Mod::pow(two, 3u8)) == 3 && Mod::value(Mod::pow(two, 0u8)) == 1;
}

test "Modular::add, Modular::sub, Modular::mul" {
    assert is(Mod::add(of(3, 5), of(4, 5)), 2);
    assert is(Mod::sub(of(3, 5), of(4, 5)), 4);
    assert is(Mod::mul(of(3, 5), of(4, 5)), 2);
    assert fails(Mod::add(of(3, 5), of(4, 7)), Error::ModulusMismatch);
}

test "Modular::equal, Modular::inverse" {
    assert Mod::equal(of(3, 5), of(3, 5)) == Result::Ok(true);
    assert Mod::equal(of(3, 5), of(3, 7)) == Result::Err(Error::ModulusMismatch);
    assert is(Mod::inverse(of(3, 5)), 2);
    assert fails(Mod::inverse(of(2, 4)), Error::NotInvertible);
}
```
