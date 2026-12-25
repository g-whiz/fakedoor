//! Entries under random secrets, up to a limit.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroUsize;

/// Entries of which a new one displaces the oldest at the limit, so that an
/// application can always go on.
pub(crate) struct Capped<T> {
    limit: NonZeroUsize,
    /// Each entry under its secret.
    entries: HashMap<String, Entry<T>>,
    /// The secret of each entry, oldest first.
    order: BTreeMap<u64, String>,
    next_place: u64,
}

struct Entry<T> {
    value: T,
    /// The key in [`Capped::order`].
    place: u64,
}

impl<T> Capped<T> {
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_place: 0,
        }
    }

    /// Adds an entry as the newest one.
    pub(crate) fn insert(&mut self, secret: String, value: T) {
        if self.entries.len() >= self.limit.get()
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.entries.remove(&oldest);
        }
        let place = self.append(secret.clone());
        self.entries.insert(secret, Entry { value, place });
    }

    fn append(&mut self, secret: String) -> u64 {
        let place = self.next_place;
        self.next_place = place.saturating_add(1);
        self.order.insert(place, secret);
        place
    }

    pub(crate) fn get(&self, secret: &str) -> Option<&T> {
        self.entries.get(secret).map(|entry| &entry.value)
    }

    pub(crate) fn get_mut(&mut self, secret: &str) -> Option<&mut T> {
        self.entries.get_mut(secret).map(|entry| &mut entry.value)
    }

    /// The entries in no particular order.
    pub(crate) fn values(&self) -> impl Iterator<Item = &T> {
        self.entries.values().map(|entry| &entry.value)
    }

    /// Makes an entry the newest one.
    pub(crate) fn renew(&mut self, secret: &str) -> Option<&mut T> {
        let old = self.entries.get(secret)?.place;
        let secret = self.order.remove(&old)?;
        let place = self.append(secret.clone());
        let entry = self.entries.get_mut(&secret)?;
        entry.place = place;
        Some(&mut entry.value)
    }

    pub(crate) fn remove(&mut self, secret: &str) {
        if let Some(entry) = self.entries.remove(secret) {
            self.order.remove(&entry.place);
        }
    }

    /// Keeps only the entries for which `stays` is true.
    pub(crate) fn retain(&mut self, stays: impl Fn(&T) -> bool) {
        let order = &mut self.order;
        self.entries.retain(|_, entry| {
            let stays = stays(&entry.value);
            if !stays {
                order.remove(&entry.place);
            }
            stays
        });
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use super::Capped;

    #[test]
    fn new_entry_displaces_the_oldest_and_never_one_that_has_room() {
        let mut capped = Capped::new(const { NonZeroUsize::new(3).unwrap() });
        let add = |capped: &mut Capped<u32>, value: u32| capped.insert(value.to_string(), value);
        for value in 1..=3 {
            add(&mut capped, value);
        }
        assert_eq!(capped.renew("1"), Some(&mut 1));
        add(&mut capped, 4);
        assert_eq!(capped.get("2"), None);
        capped.retain(|value| *value != 3);
        capped.remove("4");
        add(&mut capped, 5);
        add(&mut capped, 6);
        assert_eq!(capped.get("1"), Some(&1));
        add(&mut capped, 7);
        assert_eq!(capped.get("1"), None);
        assert_eq!((capped.entries.len(), capped.order.len()), (3, 3));
    }
}
