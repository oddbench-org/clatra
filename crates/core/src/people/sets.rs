//! Sets of changes as numbers, for the rules: a hash is only looked at once.

use super::Id;

/// A set of numbers below a bound.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Bits(Box<[u64]>);

impl Bits {
    pub fn below(bound: usize) -> Bits {
        Bits(vec![0; bound.div_ceil(64)].into())
    }

    pub fn contains(&self, number: usize) -> bool {
        self.0[number / 64] >> (number % 64) & 1 == 1
    }

    /// Whether it is new.
    pub fn insert(&mut self, number: usize) -> bool {
        let is_new = !self.contains(number);
        self.0[number / 64] |= 1 << (number % 64);
        is_new
    }

    pub fn remove(&mut self, number: usize) {
        self.0[number / 64] &= !(1 << (number % 64));
    }

    pub fn len(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }

    /// Whether any of them is new.
    pub fn add(&mut self, others: &Bits) -> bool {
        let mut grew = false;
        for (word, other) in self.0.iter_mut().zip(&others.0) {
            grew |= other & !*word != 0;
            *word |= other;
        }
        grew
    }
}

/// Which of the changes that are here one change names.
///
/// Mostly these are nearly all that were there before, and bits are small.
/// But whoever was once an Admin can leave a hundred thousand changes that
/// name one each. Bits for all of them would take more than a gigabyte.
#[derive(Debug)]
pub(super) enum Named {
    /// In ascending order.
    Few(Box<[u32]>),
    Many(Bits),
}

impl Named {
    pub fn new(mut numbers: Vec<u32>, bound: usize) -> Named {
        // A number takes as much room as the bits for 32.
        if numbers.len() < bound / 32 {
            numbers.sort_unstable();
            return Named::Few(numbers.into());
        }
        let mut bits = Bits::below(bound);
        for number in numbers {
            bits.insert(number as usize);
        }
        Named::Many(bits)
    }

    pub fn contains(&self, number: usize) -> bool {
        match self {
            Named::Few(few) => few.binary_search(&(number as u32)).is_ok(),
            Named::Many(bits) => bits.contains(number),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Named::Few(few) => few.len(),
            Named::Many(bits) => bits.len(),
        }
    }

    pub fn add_to(&self, set: &mut Bits) {
        match self {
            Named::Few(few) => {
                for number in few {
                    set.insert(*number as usize);
                }
            }
            Named::Many(bits) => {
                set.add(bits);
            }
        }
    }

    /// How many are in `set` as well.
    pub fn count_in(&self, set: &Bits) -> usize {
        match self {
            Named::Few(few) => few.iter().filter(|n| set.contains(**n as usize)).count(),
            Named::Many(bits) => {
                let words = bits.0.iter().zip(&set.0);
                words.map(|(a, b)| (a & b).count_ones() as usize).sum()
            }
        }
    }

    pub fn first_not_in(&self, set: &Bits) -> Option<usize> {
        match self {
            Named::Few(few) => {
                let mut numbers = few.iter().map(|number| *number as usize);
                numbers.find(|number| !set.contains(*number))
            }
            Named::Many(bits) => {
                let mut words = bits.0.iter().zip(&set.0).map(|(a, b)| a & !b);
                let at = words.position(|word| word != 0)?;
                let word = bits.0[at] & !set.0[at];
                Some(64 * at + word.trailing_zeros() as usize)
            }
        }
    }
}

/// The places in `all` of those that are also in `some`, ascending like both.
///
/// Either can have two million and the other a few, so the shorter one is
/// walked through and looked up in the longer one.
pub(super) fn places(all: &[Id], some: &[Id]) -> Vec<u32> {
    let all_is_shorter = all.len() < some.len();
    let (short, long) = if all_is_shorter {
        (all, some)
    } else {
        (some, all)
    };
    let mut places = Vec::with_capacity(short.len());
    let mut start = 0;
    for (at, id) in short.iter().enumerate() {
        start += count_below(&long[start..], id);
        if long.get(start) == Some(id) {
            places.push(if all_is_shorter { at } else { start } as u32);
        }
    }
    places
}

/// How many in the ascending `list` are less than `id`. It takes long only if
/// they are many: where two lists are alike, the next one is close.
fn count_below(list: &[Id], id: &Id) -> usize {
    let mut end = 1;
    while end < list.len() && list[end - 1] < *id {
        end *= 2;
    }
    let start = end / 2;
    let end = end.min(list.len());
    start + list[start..end].partition_point(|one| one < id)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::{collection::btree_set, prelude::*};

    use super::*;

    fn id(number: u32) -> Id {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&number.to_be_bytes());
        id
    }

    proptest! {
        #[test]
        fn places_are_those_in_both(
            all in btree_set(0..300u32, 0..200),
            some in btree_set(0..300u32, 0..200),
            divisor in 1..50u32,
        ) {
            // One of them much shorter than the other, either way.
            for (all, some) in [
                (all.clone(), some.clone()),
                (all.clone(), some.iter().filter(|n| *n % divisor == 0).copied().collect()),
                (all.iter().filter(|n| *n % divisor == 0).copied().collect(), some.clone()),
            ] {
                let ids = |numbers: &BTreeSet<u32>| numbers.iter().map(|n| id(*n)).collect::<Vec<_>>();
                let expected = all.iter().enumerate().filter(|(_, n)| some.contains(n));
                let expected: Vec<_> = expected.map(|(at, _)| at as u32).collect();
                prop_assert_eq!(places(&ids(&all), &ids(&some)), expected);
            }
        }

        /// Whichever of its two forms a set has, it says the same.
        #[test]
        fn named_is_a_set(
            numbers in btree_set(0..200u32, 0..100),
            others in btree_set(0..200u32, 0..200),
        ) {
            let mut set = Bits::below(200);
            for other in &others {
                prop_assert!(set.insert(*other as usize));
                prop_assert!(!set.insert(*other as usize));
            }
            prop_assert_eq!(set.len(), others.len());
            let union: BTreeSet<u32> = numbers.union(&others).copied().collect();
            let backwards: Vec<u32> = numbers.iter().rev().copied().collect();
            for named in [
                Named::new(backwards.clone(), usize::MAX),
                // Bits, unless there are very few.
                Named::new(backwards, 200),
            ] {
                prop_assert_eq!(named.len(), numbers.len());
                prop_assert!((0..200).all(|n| named.contains(n as usize) == numbers.contains(&n)));
                prop_assert_eq!(named.count_in(&set), numbers.intersection(&others).count());
                let first = numbers.difference(&others).next().map(|n| *n as usize);
                prop_assert_eq!(named.first_not_in(&set), first);
                let mut both = set.clone();
                named.add_to(&mut both);
                for number in 0..200 {
                    prop_assert_eq!(both.contains(number as usize), union.contains(&number));
                }
            }
        }
    }
}
