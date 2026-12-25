//! Name → position and position → slot tables, without a second copy of the
//! names.

use std::hash::BuildHasher;
use std::sync::Arc;

use super::str_list::StrList;

/// A free cell.
const EMPTY: u32 = u32::MAX;

/// Where each of a spec's feature names sits in the feature vector.
///
/// The names stay in the spec's own list, shared here; the table holds only
/// positions into it. A `HashMap<String, usize>` copied every name, some 9 MB
/// for each route's 80–130 thousand features, and a directory scan loads
/// dozens of routes.
#[derive(Debug)]
pub(super) struct NameIndex {
    names: Arc<StrList>,
    /// Open-addressed positions into `names`, a power of two long and at most
    /// half full, so a probe always ends at an [`EMPTY`] cell.
    cells: Box<[u32]>,
    /// The positions of names that come again later, in order: none, in a
    /// spec as trained.
    repeated: Vec<u32>,
}

impl NameIndex {
    /// Index `names` by position. Of two equal names the later one is found,
    /// as collecting them into a map would have it.
    pub(super) fn new(names: Arc<StrList>) -> Self {
        let cells = vec![EMPTY; (names.len() * 2).next_power_of_two()].into_boxed_slice();
        let mut index = Self {
            names,
            cells,
            repeated: Vec::new(),
        };
        // A position that does not fit a cell is left out: no spec comes
        // within orders of magnitude of four billion features.
        let positions = (0..EMPTY).zip(index.names.iter());
        for (position, name) in positions {
            let cell = index.cell(name);
            let earlier = std::mem::replace(&mut index.cells[cell], position);
            if earlier != EMPTY {
                index.repeated.push(earlier);
            }
        }
        index.repeated.sort_unstable();
        index
    }

    /// The cell holding `name`, or the empty one where it would go.
    fn cell(&self, name: &str) -> usize {
        let mask = self.cells.len() - 1;
        // Not SipHash: the table is built and probed here alone, so the hash
        // need only spread names, and a 10,400-member archive looks up
        // millions of them per route.
        let hash = rustc_hash::FxBuildHasher.hash_one(name);
        // The low half of the hash: more bits than any table has cells.
        let [a, b, c, d, ..] = hash.to_le_bytes();
        let mut cell = u32::from_le_bytes([a, b, c, d]) as usize & mask;
        while let Some(found) = self.names.get(self.cells[cell] as usize) {
            if found == name {
                break;
            }
            cell = (cell + 1) & mask;
        }
        cell
    }

    /// The slot of the feature called `name`.
    #[inline]
    pub(super) fn get(&self, name: &str) -> Option<usize> {
        let position = self.cells[self.cell(name)];
        (position != EMPTY).then_some(position as usize)
    }

    /// The slot [`Self::get`] finds for `prefix` joined to each of `members`,
    /// in their order.
    ///
    /// A spec as trained lists a family's features in its vocabulary's
    /// order, so each is first looked for right after the one before it: a
    /// name that comes once in the spec is at the one position it is found
    /// at. Looked up one by one, the 940,000 of a route of a million
    /// features took 0.04 s at every load.
    pub(super) fn family<'m>(
        &self,
        prefix: &str,
        members: impl IntoIterator<Item = &'m str>,
    ) -> Slots {
        let mut name = String::new();
        // The position after the last one found, when no name comes twice.
        let mut next = None;
        let mut slot = |member: &str| {
            name.clear();
            name.push_str(prefix);
            name.push_str(member);
            let slot = next
                .filter(|&next| self.names.get(next) == Some(name.as_str()))
                .or_else(|| self.get(&name));
            next = slot
                .filter(|_| self.repeated.is_empty())
                .map(|slot| slot + 1)
                .filter(|&next| next < EMPTY as usize);
            slot
        };
        members.into_iter().map(&mut slot).collect()
    }

    /// Whether the spec has a feature called `name`.
    pub(super) fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Every distinct name with its slot, in slot order. Looking each name
    /// up to see whether its slot is the one found cost a route of a million
    /// features 0.05 s at every load, to resolve its 400 metrics.
    pub(super) fn iter(&self) -> impl Iterator<Item = (&str, usize)> {
        (0..EMPTY)
            .zip(self.names.iter())
            .filter(|(position, _)| self.repeated.binary_search(position).is_err())
            .map(|(position, name)| (name, position as usize))
    }
}

/// The feature slot of each member of a vocabulary, by the member's
/// position; a member the spec has no feature for has none.
///
/// A quarter the size of a `Vec<Option<usize>>`, of which every route held
/// five as long as its vocabularies.
#[derive(Debug, Default)]
pub(super) struct Slots(Box<[u32]>);

impl Slots {
    /// The slot of the vocabulary's `member`th entry.
    #[inline]
    pub(super) fn get(&self, member: usize) -> Option<usize> {
        let slot = *self.0.get(member)?;
        (slot != EMPTY).then_some(slot as usize)
    }

    /// Whether no member has a slot.
    pub(super) fn is_vacant(&self) -> bool {
        self.0.iter().all(|&slot| slot == EMPTY)
    }
}

impl FromIterator<Option<usize>> for Slots {
    /// A slot is a position a [`NameIndex`] found, so it fits a cell.
    fn from_iter<I: IntoIterator<Item = Option<usize>>>(slots: I) -> Self {
        let cell = |slot: Option<usize>| slot.and_then(|s| u32::try_from(s).ok());
        Self(
            slots
                .into_iter()
                .map(|s| cell(s).unwrap_or(EMPTY))
                .collect(),
        )
    }
}

#[cfg(test)]
impl PartialEq<Vec<Option<usize>>> for Slots {
    fn eq(&self, other: &Vec<Option<usize>>) -> bool {
        (0..self.0.len())
            .map(|member| self.get(member))
            .eq(other.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::NameIndex;
    use std::sync::Arc;

    fn index(names: &[&str]) -> NameIndex {
        NameIndex::new(Arc::new(names.iter().collect()))
    }

    #[test]
    fn finds_each_name_at_its_position_and_nothing_else() {
        let names: Vec<String> = (0..5000).map(|i| format!("present:rule/{i}")).collect();
        let index = NameIndex::new(Arc::new(names.iter().collect()));
        for (slot, name) in names.iter().enumerate() {
            assert_eq!(index.get(name), Some(slot));
        }
        assert_eq!(index.get("present:rule/5000"), None);
        assert_eq!(index.get(""), None);
        assert!(index.contains_key("present:rule/0"));
        assert_eq!(index.iter().count(), names.len());
    }

    #[test]
    fn the_later_of_two_equal_names_wins() {
        let index = index(&["a", "b", "a"]);
        assert_eq!(index.get("a"), Some(2));
        assert_eq!(index.get("b"), Some(1));
        assert_eq!(index.iter().collect::<Vec<_>>(), [("b", 1), ("a", 2)]);
    }

    #[test]
    fn every_earlier_copy_of_a_name_is_left_out() {
        let index = index(&["a", "b", "c", "b", "a", "a"]);
        assert_eq!(index.get("a"), Some(5));
        assert_eq!(
            index.iter().collect::<Vec<_>>(),
            [("c", 2), ("b", 3), ("a", 5)]
        );
    }

    /// What looking each of a family's names up by itself finds.
    fn one_by_one(index: &NameIndex, prefix: &str, members: &[&str]) -> Vec<Option<usize>> {
        let slot = |member: &&str| index.get(&format!("{prefix}{member}"));
        members.iter().map(slot).collect()
    }

    #[test]
    fn a_family_has_the_slot_of_each_member() {
        let index = index(&["x:a", "y:a", "y:b", "y:d", "x:c", "y:e", "x:b"]);
        for (prefix, members) in [
            // In the spec's order, with a member the spec has none of.
            ("y:", vec!["a", "b", "c", "d", "e"]),
            // Out of it, and apart.
            ("x:", vec!["c", "b", "a", "a"]),
            ("z:", vec!["a"]),
            ("y:", vec![]),
        ] {
            let slots = index.family(prefix, members.iter().copied());
            assert_eq!(slots, one_by_one(&index, prefix, &members), "{prefix}");
            assert_eq!(
                slots.is_vacant(),
                prefix != "y:" && prefix != "x:" || members.is_empty()
            );
        }
    }

    #[test]
    fn a_family_of_names_that_come_twice_has_the_later_slots() {
        let index = index(&["y:a", "y:b", "y:a", "y:b", "y:c"]);
        let members = ["a", "b", "c"];
        let slots = index.family("y:", members);
        assert_eq!(slots, vec![Some(2), Some(3), Some(4)]);
        assert_eq!(slots, one_by_one(&index, "y:", &members));
    }

    #[test]
    fn an_empty_index_finds_nothing() {
        let index = index(&[]);
        assert_eq!(index.get("a"), None);
        assert_eq!(index.iter().count(), 0);
    }
}
