#!/usr/bin/env python3
"""Print crates/milkybar-proto/tests/mathematics/vectors.txt, the expected values of std/algebra.mb,
std/linear.mb, std/encoding.mb and std/collections/count.mb.

The values are exact integers of Python. A field element is reduced once, at the end, and a checked
integer traps if a step of the definition in docs/single-language/14b-library-reference.md leaves
its type. No code of Milkybar takes part. Inputs are derived from SHA-256 of a counter, so every run
prints the same text.

Each line has the module, the type of the result, an expression and its value, or `trap`. The
test in mathematics.rs declares the names that an expression uses.

Usage: scripts/gen-math-vectors.py > crates/milkybar-proto/tests/mathematics/vectors.txt
"""

from hashlib import sha256

FIELDS = {"F": 17, "Q": 3329, "L": 3329, "P": 2**255 - 19}
LITTLE_ENDIAN = {"L"}
SIZES = [0, 1, 2, 7]


class Inputs:
    def __init__(self):
        self.counter = 0

    def below(self, bound):
        out = b""
        while len(out) < 40:
            out += sha256(b"milkybar mathematics %d" % self.counter).digest()
            self.counter += 1
        return int.from_bytes(out, "big") % bound


INPUTS = Inputs()
PRINTED = set()


def bounds(ty):
    if ty in FIELDS:
        return 0, FIELDS[ty] - 1
    bits = int(ty[1:])
    if ty[0] == "u":
        return 0, 2**bits - 1
    return -(2 ** (bits - 1)), 2 ** (bits - 1) - 1


def draw(ty, limit=None):
    low, high = bounds(ty)
    if limit is not None:
        low, high = max(low, -limit), min(high, limit)
    return low + INPUTS.below(high - low + 1)


def draws(ty, count, limit=None):
    return [draw(ty, limit) for _ in range(count)]


class Overflow(Exception):
    pass


def fit(ty, value):
    """The value in `ty`: reduced in a field, unchanged in an integer type that holds it."""
    if ty in FIELDS:
        return value % FIELDS[ty]
    low, high = bounds(ty)
    if not low <= value <= high:
        raise Overflow
    return value


def show(value):
    if value is None:
        return "Option::None"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (list, bytes)):
        return "[%s]" % ", ".join(show(v) for v in value)
    return str(value)


def some(value):
    return value if value is None else "Option::Some(%s)" % show(value)


def row(module, ty, expression, value):
    try:
        found = value() if callable(value) else value
        found = found if isinstance(found, str) else show(found)
    except Overflow:
        found = "trap"
    line = "%s | %s | %s | %s" % (module, ty, expression, found)
    if line not in PRINTED:
        PRINTED.add(line)
        print(line)


def total(ty, terms):
    acc = 0
    for term in terms:
        acc = fit(ty, acc + fit(ty, term))
    return acc


def dot(ty, a, b):
    return total(ty, [x * y for x, y in zip(a, b)])


def columns(rows, count):
    return [[r[j] for r in rows] for j in range(count)]


def wire(ty, value):
    if ty == "bool":
        return bytes([value])
    if ty in FIELDS:
        size = (FIELDS[ty].bit_length() + 7) // 8
        return value.to_bytes(size, "little" if ty in LITTLE_ENDIAN else "big")
    return value.to_bytes(int(ty[1:]) // 8, "big", signed=ty[0] == "i")


def literal(data):
    return 'b"%s"' % "".join("\\x%02x" % b for b in data)


def algebra():
    def out(ty, expression, value):
        row("algebra", ty, expression, value)

    for ty in ["u8", "i8", "i64", "F", "P"]:
        for size in SIZES:
            for limit in [None, 15]:
                xs = draws(ty, size, limit)
                array = "algebra::sum::<%s, %d>(%s)" % (ty, size, show(xs))
                out(ty, array, lambda: total(ty, xs))
        for k in [0, 1, 2, 5, 6, 255]:
            for x in [0, 1, draw(ty, 9), draw(ty)]:
                last = k | 1 if k else 0
                times = lambda: (fit(ty, last * x), fit(ty, k * x))[1]
                out(ty, "algebra::multiply::<%s, 8>(%d, %s)" % (ty, k, show(x)), times)
                exact = FIELDS.get(ty)
                raised = lambda e: pow(x, e, exact) if exact else fit(ty, x**e)
                power = lambda: (raised(last), raised(k))[1]
                out(ty, "algebra::power::<%s, 8>(%s, %d)" % (ty, show(x), k), power)
        for a, b in [draws(ty, 2), draws(ty, 2, 9), list(bounds(ty)), [bounds(ty)[1]] * 2]:
            out(ty, "%s::add(%s, %s)" % (ty, show(a), show(b)), lambda: fit(ty, a + b))
            out(ty, "%s::mul(%s, %s)" % (ty, show(a), show(b)), lambda: fit(ty, a * b))
        if ty != "u8":
            for a in [0, 1, *bounds(ty), draw(ty)]:
                out(ty, "%s::neg(%s)" % (ty, show(a)), lambda: fit(ty, -a))

    for ty, p in FIELDS.items():
        for a in [0, 1, 2, p - 1, draw(ty)]:
            inverse = some(pow(a, -1, p)) if a else None
            out("Option<%s>" % ty, "%s::inverse(%d)" % (ty, a), inverse)
            out("u256", "value_of::<%s>(%d)" % (ty, a), a)
    for ty in ["bool", "u8", "u16", "u256", "i8", "i16", "i64", *FIELDS]:
        values = [False, True] if ty == "bool" else [0, 1, *bounds(ty), draw(ty)]
        for value in values:
            data = wire(ty, value)
            array = "Option<[u8; %d]>" % len(data)
            out(array, "encode::<%s>(%s)" % (ty, show(value)), some(data))
            out("Option<%s>" % ty, "algebra::Codec::decode(%s)" % show(data), some(value))
    refused = [("bool", b"\x02"), ("bool", b"\xff")]
    for ty, p in FIELDS.items():
        size = len(wire(ty, 0))
        order = "little" if ty in LITTLE_ENDIAN else "big"
        refused += [(ty, p.to_bytes(size, order)), (ty, b"\xff" * size)]
    for ty, data in refused:
        out("Option<%s>" % ty, "algebra::Codec::decode(%s)" % show(data), None)
    for bits, size in [(16, 0), (16, 1), (16, 2), (16, 5), (256, 32), (256, 40), (256, 3)]:
        x = draw("u%d" % bits)
        low = (x % 256**size).to_bytes(size, "big")
        out("[u8; %d]" % size, "algebra::bytes_of::<%d, %d>(%d)" % (bits, size, x), low)
        data = bytes(draws("u8", size))
        value = int.from_bytes(data, "big") % 2**bits
        call = "algebra::integer_of::<%d, %d>(%s)" % (bits, size, show(data))
        out("u%d" % bits, call, value)


def linear():
    def out(ty, expression, value):
        row("linear", ty, expression, value)

    def matrix(ty, rows, r, c):
        return "matrix::<%s, %d, %d>(%s)" % (ty, r, c, show(rows))

    def vector(ty, xs):
        return "vector::<%s, %d>(%s)" % (ty, len(xs), show(xs))

    for ty, limit in [("F", None), ("P", None), ("i32", 9999), ("i32", 40000), ("u8", 7), ("u8", 12)]:
        for r, k, c in [(0, 2, 1), (1, 1, 1), (2, 0, 3), (2, 3, 4), (3, 3, 3), (4, 1, 2)]:
            a = [draws(ty, k, limit) for _ in range(r)]
            b = [draws(ty, c, limit) for _ in range(k)]
            other = [draws(ty, k, limit) for _ in range(r)]
            x, y = draws(ty, k, limit), draws(ty, k, limit)
            s = draw(ty, limit)
            shape = "[[%s; %d]; %d]"
            left = matrix(ty, a, r, k)
            product = lambda: [[dot(ty, u, v) for v in columns(b, c)] for u in a]
            call = "linear::Matrix::mul(%s, %s).rows" % (left, matrix(ty, b, k, c))
            out(shape % (ty, c, r), call, product)
            turned = "linear::Matrix::transpose(%s).rows" % left
            out(shape % (ty, r, k), turned, columns(a, k))
            call = "linear::Matrix::apply(%s, %s).coords" % (left, vector(ty, x))
            out("[%s; %d]" % (ty, r), call, lambda: [dot(ty, u, x) for u in a])
            call = "linear::Vector::dot(%s, %s)" % (vector(ty, x), vector(ty, y))
            out(ty, call, lambda: dot(ty, x, y))
            pairs = [list(zip(u, v)) for u, v in zip(a, other)]
            plus = lambda: [[fit(ty, p + q) for p, q in line] for line in pairs]
            out(shape % (ty, k, r), "(%s + %s).rows" % (left, matrix(ty, other, r, k)), plus)
            if ty != "u8":
                minus = lambda: [[fit(ty, p - q) for p, q in line] for line in pairs]
                out(shape % (ty, k, r), "(%s - %s).rows" % (left, matrix(ty, other, r, k)), minus)
                scaled = lambda: [fit(ty, s * p) for p in x]
                out("[%s; %d]" % (ty, k), "(%s * %s).coords" % (show(s), vector(ty, x)), scaled)


def encoding():
    def out(ty, data, value):
        row("encoding", "Option<%s>" % ty, "encoding::decode_bytes(%s)" % literal(data), value)

    for ty in ["bool", "u16", "i16", "u256", *FIELDS]:
        value = True if ty == "bool" else draw(ty)
        data = wire(ty, value)
        for read in [data, data[:-1], data + b"\x00", b""]:
            out(ty, read, some(value) if read == data else None)
    for ty, p in FIELDS.items():
        size = len(wire(ty, 0))
        for name, order in [("BigEndian", "big"), ("LittleEndian", "little")]:
            wrapped = "encoding::%s<%s>" % (name, ty)
            for value in [0, 1, p - 1, draw(ty)]:
                data = value.to_bytes(size, order)
                made = "%s::<%s>(%d)" % (order, ty, value)
                array = "Option<[u8; %d]>" % size
                row("encoding", array, "encode(%s)" % made, some(data))
                out(wrapped, data, "Option::Some(%s)" % made)
            for data in [p.to_bytes(size, order), b"\xff" * size, bytes(size + 1), bytes(size - 1)]:
                out(wrapped, data, None)


def count():
    for size in [0, 1, 2, 7, 64, 300]:
        for flags in [[False] * size, [True] * size, [bool(b & 1) for b in draws("u8", size)]]:
            call = "count::count_true::<%d>(%s)" % (size, show(flags))
            row("collections/count", "u64", call, len([f for f in flags if f]))


print("# Printed by scripts/gen-math-vectors.py, which says where the values come from.")
algebra()
linear()
encoding()
count()
