| Item | Meaning |
|---|---|
| `Vector<T, N>`, `Vector::coords` | N elements, and the array of them. N may be 0. |
| `Matrix<T, R, C>`, `Matrix::rows` | R rows of C elements, and the array of the rows. Either size may be 0. |
| `Vector::Scalar`, `Matrix::Scalar` | The type of the elements |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Vector::from_array(coords)` | The vector of an array, of any length and element type | None | `coords` |
| `Vector::dot(a, b)` | The dot product of equal lengths. Length 0 gives zero. | None | `a`, `b` |
| `Matrix::from_rows(rows)` | The matrix of an array of rows, of any shape and element type | None | `rows` |
| `Matrix::transpose(a)` | Rows and columns exchanged, for any shape and element type | None | `a` |
| `Matrix::apply(a, x)` | The product of a matrix and a vector with one coordinate for each column | None | `a`, `x` |
| `Matrix::mul(a, b)` | The matrix product, for as many rows in b as columns in a | None | `a`, `b` |
| `Vector::zero()`, `Matrix::zero()` | Every element zero | None | — |
| `Vector::add(a, b)`, `Matrix::add(a, b)`, `a + b` | The sum of equal shapes, element by element | None | `a`, `b` |
| `a - b` | The difference of equal shapes, for elements with a negation | None | `a`, `b` |
| `Vector::neg(a)`, `Matrix::neg(a)`, `-a` | The negation, for elements that have one | None | `a` |
| `Vector::scale(k, a)`, `Matrix::scale(k, a)`, `k * a` | k times every element. k has the type of the elements, a `Ring`. | None | `k`, `a` |
| `a == b` | Whether equal shapes have equal elements | None | `a`, `b` |

```milkybar
import "std/linear.mb" as linear;

type V = linear::Vector<i32, 2>;
type M = linear::Matrix<i32, 2, 2>;

fn v(x: i32, y: i32) -> V {
    return linear::Vector::from_array([x, y]);
}

fn m(first: [i32; 2], second: [i32; 2]) -> M {
    return linear::Matrix::from_rows([first, second]);
}

test "Vector, Vector::coords, Vector::from_array" {
    let point: linear::Vector<i32, 2> = linear::Vector::from_array([3, 4]);
    assert point.coords == [3, 4];
}

test "Matrix, Matrix::rows, Matrix::from_rows, Matrix::transpose" {
    let wide: linear::Matrix<i32, 1, 2> = linear::Matrix::from_rows([[1, 2]]);
    assert linear::Matrix::transpose(wide).rows == [[1], [2]];
}

test "Vector::dot, Matrix::apply, Matrix::mul" {
    let turn = m([0, -1], [1, 0]);
    assert V::dot(v(1, 2), v(3, 4)) == 11;
    assert M::apply(turn, v(1, 2)) == v(-2, 1);
    assert linear::Matrix::mul(turn, turn) == m([-1, 0], [0, -1]);
}

test "Vector::zero, Vector::add, Vector::neg, Vector::Scalar, Vector::scale" {
    let k: V::Scalar = 3;
    assert v(1, 2) + v(3, 4) == v(4, 6);
    assert v(1, 2) + -v(1, 2) == V::zero();
    assert k * v(1, 2) == v(3, 6);
}

test "Matrix::zero, Matrix::add, Matrix::neg, Matrix::Scalar, Matrix::scale" {
    let k: M::Scalar = 2;
    let ones = m([1, 1], [1, 1]);
    assert ones + ones == k * ones;
    assert ones + -ones == M::zero();
}
```
