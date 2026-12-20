//! Block hash tree that is updated in place.

use sha2::{Digest, Sha256};

use crate::header::node_hash;

/// Same shape as [`crate::header::merkle_root`], but changing one leaf hashes
/// only the path to the root.
#[derive(Clone)]
pub(crate) struct Tree {
    /// Leaves first; every next level is half as long, the last has one node.
    levels: Vec<Vec<[u8; 32]>>,
}

impl Tree {
    pub(crate) fn new(leaves: Vec<[u8; 32]>) -> Tree {
        let mut levels = vec![leaves];
        while let Some(level) = levels.last().filter(|level| level.len() > 1) {
            levels.push(level.chunks(2).map(parent).collect());
        }
        Tree { levels }
    }

    pub(crate) fn leaves(&self) -> &[[u8; 32]] {
        &self.levels[0]
    }

    pub(crate) fn root(&self) -> [u8; 32] {
        let top = self.levels.last().and_then(|level| level.first());
        top.copied().unwrap_or_else(|| Sha256::digest(b"").into())
    }

    /// Replaces a leaf, or adds one if `index` is the number of leaves.
    ///
    /// # Panics
    /// If `index` is beyond that.
    pub(crate) fn set(&mut self, index: u64, leaf: [u8; 32]) {
        let index = usize::try_from(index).expect("the leaves fit in memory");
        put(&mut self.levels[0], index, leaf);
        self.update_path(index);
    }

    pub(crate) fn truncate(&mut self, len: u64) {
        let Some(mut len) = usize::try_from(len)
            .ok()
            .filter(|l| *l < self.leaves().len())
        else {
            return;
        };
        let last = len.saturating_sub(1);
        for level in &mut self.levels {
            level.truncate(len);
            len = len.div_ceil(2);
        }
        self.update_path(last);
    }

    /// Recomputes the nodes above a leaf and drops levels no longer needed.
    fn update_path(&mut self, mut index: usize) {
        let mut depth = 0;
        while self.levels[depth].len() > 1 {
            index /= 2;
            let start = index * 2;
            let level = &self.levels[depth];
            let node = parent(&level[start..level.len().min(start + 2)]);
            depth += 1;
            if depth == self.levels.len() {
                self.levels.push(Vec::new());
            }
            put(&mut self.levels[depth], index, node);
        }
        self.levels.truncate(depth + 1);
    }
}

/// An unpaired node moves up unchanged.
fn parent(pair: &[[u8; 32]]) -> [u8; 32] {
    match pair {
        [left, right] => node_hash(left, right),
        _ => pair[0],
    }
}

fn put(level: &mut Vec<[u8; 32]>, index: usize, node: [u8; 32]) {
    if index == level.len() {
        level.push(node);
    } else {
        level[index] = node;
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::header::merkle_root;

    proptest! {
        #[test]
        fn root_matches_full_computation(
            start in 0usize..40,
            steps in prop::collection::vec((any::<bool>(), any::<prop::sample::Index>(), any::<u8>()), 0..40),
        ) {
            let mut leaves = vec![[7; 32]; start];
            let mut tree = Tree::new(leaves.clone());
            prop_assert_eq!(tree.root(), merkle_root(&leaves));
            for (truncate, index, byte) in steps {
                let index = index.index(leaves.len() + 1);
                if truncate {
                    leaves.truncate(index);
                    tree.truncate(index as u64);
                } else {
                    leaves.truncate(leaves.len().max(index));
                    if index == leaves.len() {
                        leaves.push([byte; 32]);
                    } else {
                        leaves[index] = [byte; 32];
                    }
                    tree.set(index as u64, [byte; 32]);
                }
                prop_assert_eq!(tree.leaves(), &leaves[..]);
                prop_assert_eq!(tree.root(), merkle_root(&leaves));
            }
        }
    }
}
