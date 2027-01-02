//! The regexes traffic has had compiled, which take tens of KiB each with the match cache every
//! thread keeps for one, and are let go when memory runs short.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use concord_common::sync::lock;
use concord_config::mitm::regex_source;
use fancy_regex::Regex;

#[derive(Default)]
pub(crate) struct RegexPool {
    sections: Mutex<Vec<Weak<Regexes>>>,
}

impl RegexPool {
    pub(crate) fn section(&self) -> Arc<Regexes> {
        let section = Arc::new(Regexes::default());
        let mut sections = lock(&self.sections);
        sections.retain(|section| section.strong_count() > 0);
        sections.push(Arc::downgrade(&section));
        section
    }

    pub(crate) fn shed(&self) {
        let sections: Vec<_> = lock(&self.sections)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for section in sections {
            section.shed();
        }
    }
}

#[derive(Default)]
pub(crate) struct Regexes {
    built: Mutex<HashMap<Arc<str>, Option<Arc<Regex>>>>,
}

impl std::fmt::Debug for Regexes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Regexes").finish_non_exhaustive()
    }
}

impl Regexes {
    pub(crate) fn get(&self, source: &Arc<str>) -> Option<Arc<Regex>> {
        if let Some(built) = lock(&self.built).get(source) {
            return built.clone();
        }
        let regex = Regex::new(&regex_source(source))
            .inspect_err(|err| tracing::warn!("[MITM] {source} matches nothing: {err}"))
            .ok()
            .map(Arc::new);
        lock(&self.built).insert(source.clone(), regex.clone());
        regex
    }

    fn shed(&self) {
        let shed: Vec<_> = lock(&self.built)
            .extract_if(|_, regex| regex.is_some())
            .collect();
        drop(shed);
    }
}

#[cfg(test)]
#[path = "regexes_tests.rs"]
mod tests;
