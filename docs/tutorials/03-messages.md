# 3 · Send structured messages

[Tutorials](README.md) / Previous: [Share code between files](02-modules.md) / Next: [Check every input](04-properties.md)

A shop sends an invoice, the customer answers with the total, and the shop confirms it. You see how each value travels and what happens when a sum is too large.

## Send a structure

Save this as `purchase.mb`:

```milkybar purchase.mb
struct Invoice { number: u16, prices: [u32; 2], paid: bool }

fn total(prices: [u32; 2]) -> u32 {
    return prices[0] + prices[1];
}

protocol Purchase {
    role Shop {}
    role Customer {}

    step bill {
        Shop {
            let invoice = Invoice { number: 258, prices: [500, 250], paid: false };
        }
        Shop -> Customer: invoice;
        Customer { let payment = total(invoice.prices); }
        Customer -> Shop: payment;
        Shop { let settled = payment == total(invoice.prices); }
        Shop -> Customer: settled;
    }

    verify Customer { assert settled; }
}

test "the total is the sum of the prices" {
    assert total([500, 250]) == 750;
}
```

```console
$ milkybar test purchase.mb --unified
ok: the total is the sum of the prices (gas …)
summary: 1 test(s) passed, 0 failed
$ milkybar run purchase.mb --unified
protocol Purchase
  [bill] Shop -> Customer send invoice: 0102000001f4000000fa00
  [bill] Customer -> Shop send payment: 000002ee
  [bill] Shop -> Customer send settled: 01
  verify Customer: PASS
```

## Read the bytes

A structure is sent as its fields in the order you declared them, with nothing between them. The invoice is eleven bytes:

| Bytes | Field | Value |
|---|---|---|
| `0102` | `number: u16` | 258 |
| `000001f4` | `prices[0]: u32` | 500 |
| `000000fa` | `prices[1]: u32` | 250 |
| `00` | `paid: bool` | `false` |

An integer always takes its full width, with the most significant byte first. The receiver knows the type, so it rejects a message of any other length. The [specification](../single-language/SPEC.md#message-and-storage-lifetimes) gives the encoding of every type.

## Meet an overflow

Raise the first price to the largest `u32`:

```diff purchase.mb
-            let invoice = Invoice { number: 258, prices: [500, 250], paid: false };
+            let invoice = Invoice { number: 258, prices: [4_294_967_295, 250], paid: false };
```

```console fails
$ milkybar run purchase.mb --unified
protocol Purchase
error[V0001]: `Customer_step_bill_0` trapped: ArithmeticOverflow
  --> purchase.mb:4:12
   |
 4 |     return prices[0] + prices[1];
   |            ^^^^^^^^^^^^^^^^^^^^^
   = note: called here (purchase.mb:16:34)
execute failed
```

The sum does not fit in a `u32`. The customer stops at the addition instead of paying a wrong amount. A run that stops this way lists no messages.

`check` accepts this program, because every type in it is right. The overflow depends on the values.

## Choose a wider type

Widen the prices before you add them:

```diff purchase.mb
-fn total(prices: [u32; 2]) -> u32 {
-    return prices[0] + prices[1];
+fn total(prices: [u32; 2]) -> u64 {
+    return (prices[0] as u64) + (prices[1] as u64);
```

```console
$ milkybar test purchase.mb --unified
ok: the total is the sum of the prices (gas …)
summary: 1 test(s) passed, 0 failed
$ milkybar run purchase.mb --unified
protocol Purchase
  [bill] Shop -> Customer send invoice: 0102ffffffff000000fa00
  [bill] Customer -> Shop send payment: 00000001000000f9
  [bill] Shop -> Customer send settled: 01
  verify Customer: PASS
```

`payment` is now a `u64`, so it takes eight bytes. You did not have to change the protocol, because `let` takes its type from the function.
