//! Check catalog: what each infrastructure and agent check looks for and how to act on it.

use crate::json::{parse, Json};
use std::sync::OnceLock;

pub fn all() -> &'static [Json] {
    static CATALOG: OnceLock<Json> = OnceLock::new();
    CATALOG.get_or_init(|| parse(crate::assets::CHECKS).expect("valid built-in catalog")).list_at("checks")
}

pub fn find_check(id: &str) -> Option<&'static Json> {
    all().iter().find(|item| item.str_at("id") == id)
}

/// Return one definition. An unknown id is a programming error, so it panics.
pub fn get_check(id: &str) -> &'static Json {
    find_check(id).unwrap_or_else(|| panic!("unknown check {}", id))
}

pub fn list_checks(domain: Option<&str>) -> Vec<&'static Json> {
    all().iter().filter(|item| domain.is_none_or(|d| item.str_at("domain") == d)).collect()
}
