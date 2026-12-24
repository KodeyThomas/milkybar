//! Types and their values can nest more levels than the stack holds calls, and hold one part in more
//! places than can be visited.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;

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

/// As `fold`, but takes the parts to which `id` gives the same name apart once. Their results are in
/// `known`.
pub fn fold_once<S, I: Hash + Eq, K, T: Clone>(
    seed: S,
    known: &RefCell<HashMap<I, T>>,
    id: impl Fn(&S) -> Option<I>,
    mut open: impl FnMut(S) -> Nested<S, K, T>,
    mut close: impl FnMut(K, Vec<T>) -> T,
) -> T {
    let open = |seed| {
        let id = id(&seed);
        let found = id.as_ref().and_then(|id| known.borrow().get(id).cloned());
        if let Some(result) = found {
            return Nested::Leaf(result);
        }
        match open(seed) {
            Nested::Leaf(result) => Nested::Leaf(result),
            Nested::Node(node, parts) => Nested::Node((id, node), parts),
        }
    };
    fold(seed, open, |(id, node), parts| {
        let result = close(node, parts);
        if let Some(id) = id {
            known.borrow_mut().insert(id, result.clone());
        }
        result
    })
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

    #[test]
    fn a_part_in_many_places_is_opened_once() {
        let mut opened = 0;
        let paths = fold_once(
            60u64,
            &RefCell::default(),
            |level| Some(*level),
            |level| {
                opened += 1;
                match level {
                    0 => Nested::Leaf(1u64),
                    _ => Nested::Node((), vec![level - 1; 2]),
                }
            },
            |(), parts| parts.iter().sum(),
        );
        assert_eq!(paths, 1 << 60);
        assert_eq!(opened, 62);
    }
}
