//! A string-keyed map that keeps insertion order, like a Python `dict`.

use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Dict<V> {
    index: HashMap<String, usize>,
    items: Vec<(String, V)>,
}

impl<V> Default for Dict<V> {
    fn default() -> Self {
        Dict { index: HashMap::new(), items: Vec::new() }
    }
}

impl<V> Dict<V> {
    /// Set a value. A known key keeps its position.
    pub fn insert(&mut self, key: &str, value: V) {
        match self.index.get(key) {
            Some(&i) => self.items[i].1 = value,
            None => {
                self.index.insert(key.into(), self.items.len());
                self.items.push((key.into(), value));
            }
        }
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.index.get(key).map(|&i| &self.items[i].1)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.index.get(key).map(|&i| &mut self.items[i].1)
    }
    pub fn contains(&self, key: &str) -> bool {
        self.index.contains_key(key)
    }
    pub fn remove(&mut self, key: &str) {
        if let Some(position) = self.index.remove(key) {
            self.items.remove(position);
            self.index.values_mut().filter(|i| **i > position).for_each(|i| *i -= 1);
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &V)> {
        self.items.iter().map(|(k, v)| (k.as_str(), v))
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.items.iter().map(|(_, v)| v)
    }
}
