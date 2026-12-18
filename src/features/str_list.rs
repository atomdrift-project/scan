//! A list of strings held in one allocation.

use std::fmt;

/// An ordered list of strings: their text end to end, and where each ends.
///
/// A feature spec lists hundreds of thousands of short names. As a
/// `Vec<String>` each costs a 24-byte header and an allocation of its own,
/// more than its text; here each costs its text and four bytes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct StrList {
    text: String,
    /// The offset in `text` just past each string, so never decreasing.
    ends: Vec<u32>,
}

impl StrList {
    /// How many strings the list holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether the list holds no strings.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The string at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&str> {
        let end = *self.ends.get(index)? as usize;
        let start = match index.checked_sub(1) {
            Some(before) => *self.ends.get(before)? as usize,
            None => 0,
        };
        self.text.get(start..end)
    }

    /// The strings in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> + Clone {
        let mut start = 0;
        self.ends.iter().map(move |&end| {
            let end = end as usize;
            // Each end is an offset `push` recorded after appending a whole
            // string, so the range is in bounds and on character boundaries.
            let string = self.text.get(start..end).unwrap_or_default();
            start = end;
            string
        })
    }

    /// Append `string`, or refuse once the text would pass what an offset
    /// can address (4 GiB).
    fn push(&mut self, string: &str) -> Result<(), TooLong> {
        let Ok(end) = u32::try_from(self.text.len() + string.len()) else {
            return Err(TooLong);
        };
        self.text.push_str(string);
        self.ends.push(end);
        Ok(())
    }
}

/// A list's text would pass 4 GiB.
#[derive(Debug)]
struct TooLong;

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string list holds at most 4 GiB of text")
    }
}

impl fmt::Debug for StrList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a StrList {
    type Item = &'a str;
    type IntoIter = Box<dyn Iterator<Item = &'a str> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

/// Reads a JSON array of strings, copying each straight into the list.
impl<'de> serde::Deserialize<'de> for StrList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct List;
        impl<'de> serde::de::Visitor<'de> for List {
            type Value = StrList;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of strings")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<StrList, A::Error> {
                let mut list = StrList::default();
                list.ends.reserve_exact(seq.size_hint().unwrap_or(0));
                while seq.next_element_seed(Append(&mut list))?.is_some() {}
                list.text.shrink_to_fit();
                list.ends.shrink_to_fit();
                Ok(list)
            }
        }

        struct Append<'a>(&'a mut StrList);
        impl<'de> serde::de::DeserializeSeed<'de> for Append<'_> {
            type Value = ();

            fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
                d.deserialize_str(self)
            }
        }
        impl serde::de::Visitor<'_> for Append<'_> {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: serde::de::Error>(self, string: &str) -> Result<(), E> {
                self.0.push(string).map_err(E::custom)
            }
        }

        deserializer.deserialize_seq(List)
    }
}

#[cfg(test)]
impl<S: AsRef<str>> FromIterator<S> for StrList {
    #[allow(clippy::expect_used)]
    fn from_iter<I: IntoIterator<Item = S>>(strings: I) -> Self {
        let mut list = Self::default();
        for string in strings {
            list.push(string.as_ref()).expect("test lists are small");
        }
        list
    }
}

#[cfg(test)]
impl From<Vec<String>> for StrList {
    fn from(strings: Vec<String>) -> Self {
        strings.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::StrList;

    #[test]
    fn reads_a_json_array_in_order() -> serde_json::Result<()> {
        let list: StrList = serde_json::from_str(r#"["present:a", "", "é\n", "agg:b"]"#)?;
        assert_eq!(list.len(), 4);
        assert_eq!(
            list.iter().collect::<Vec<_>>(),
            ["present:a", "", "é\n", "agg:b"]
        );
        assert_eq!(list.get(2), Some("é\n"));
        assert_eq!(list.get(4), None);
        // The same list from an already-parsed value, whose strings are owned.
        let value = serde_json::json!(["present:a", "", "é\n", "agg:b"]);
        assert_eq!(serde_json::from_value::<StrList>(value)?, list);
        Ok(())
    }

    #[test]
    fn rejects_what_is_not_an_array_of_strings() {
        assert!(serde_json::from_str::<StrList>(r#"["a", 1]"#).is_err());
        assert!(serde_json::from_str::<StrList>(r#""a""#).is_err());
    }

    #[test]
    fn an_empty_list_holds_nothing() -> serde_json::Result<()> {
        let list: StrList = serde_json::from_str("[]")?;
        assert!(list.is_empty());
        assert_eq!(list.get(0), None);
        assert_eq!(list.iter().next(), None);
        Ok(())
    }
}
