//! Types and their values can nest more levels than the stack holds calls.

/// What `fold` finds in a place: a result, or parts whose results make one.
pub enum Nested<S, K, T> {
    Leaf(T),
    Node(K, Vec<S>),
}

/// Takes `seed` apart with `open` and joins the results of the parts with `close`. This is the
/// recursion that visits each part before the next, without a call for each level.
pub fn fold<S, K, T>(
    seed: S,
    mut open: impl FnMut(S) -> Nested<S, K, T>,
    mut close: impl FnMut(K, Vec<T>) -> T,
) -> T {
    let mut around: Vec<(K, std::vec::IntoIter<S>, Vec<T>)> = Vec::new();
    let mut found = open(seed);
    loop {
        let mut result = match found {
            Nested::Leaf(result) => result,
            Nested::Node(node, parts) => {
                let results = Vec::with_capacity(parts.len());
                let mut parts = parts.into_iter();
                if let Some(first) = parts.next() {
                    around.push((node, parts, results));
                    found = open(first);
                    continue;
                }
                close(node, results)
            }
        };
        found = loop {
            let Some((node, mut parts, mut results)) = around.pop() else {
                return result;
            };
            results.push(result);
            if let Some(next) = parts.next() {
                around.push((node, parts, results));
                break open(next);
            }
            result = close(node, results);
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_are_opened_and_closed_from_the_first_to_the_last() {
        let mut opened = Vec::new();
        let text = fold(
            3,
            |n: usize| {
                opened.push(n);
                match n {
                    0 => Nested::Leaf("0".to_string()),
                    2 => Nested::Node(n, Vec::new()),
                    _ => Nested::Node(n, (0..n).collect()),
                }
            },
            |n, parts| format!("{n}({})", parts.join(" ")),
        );
        assert_eq!(text, "3(0 1(0) 2())");
        assert_eq!(opened, [3, 0, 1, 0, 2]);
    }
}
