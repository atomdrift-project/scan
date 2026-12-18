//! Name → position and position → slot tables, without a second copy of the
//! names.

use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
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
}

impl NameIndex {
    /// Index `names` by position. Of two equal names the later one is found,
    /// as collecting them into a map would have it.
    pub(super) fn new(names: Arc<StrList>) -> Self {
        let cells = vec![EMPTY; (names.len() * 2).next_power_of_two()].into_boxed_slice();
        let mut index = Self { names, cells };
        // A position that does not fit a cell is left out: no spec comes
        // within orders of magnitude of four billion features.
        let positions = (0..EMPTY).zip(index.names.iter());
        for (position, name) in positions {
            let cell = index.cell(name);
            index.cells[cell] = position;
        }
        index
    }

    /// The cell holding `name`, or the empty one where it would go.
    fn cell(&self, name: &str) -> usize {
        let mask = self.cells.len() - 1;
        let hash = BuildHasherDefault::<DefaultHasher>::default().hash_one(name);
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

    /// Whether the spec has a feature called `name`.
    pub(super) fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Every distinct name with its slot, in slot order.
    pub(super) fn iter(&self) -> impl Iterator<Item = (&str, usize)> {
        self.names
            .iter()
            .enumerate()
            .filter(|&(slot, name)| self.get(name) == Some(slot))
            .map(|(slot, name)| (name, slot))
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
    fn an_empty_index_finds_nothing() {
        let index = index(&[]);
        assert_eq!(index.get("a"), None);
        assert_eq!(index.iter().count(), 0);
    }
}
