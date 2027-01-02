use super::*;

impl Regexes {
    pub(crate) fn holds(&self, source: &str) -> bool {
        lock(&self.built).contains_key(source)
    }
}

#[test]
fn short_memory_lets_the_regexes_of_every_section_go_once() {
    let pool = RegexPool::default();
    let (old, new) = (pool.section(), pool.section());
    let (ad, bad) = (Arc::from("^ad"), Arc::from("("));
    let running = old.get(&ad).unwrap();
    assert!(new.get(&ad).is_some());
    assert!(new.get(&bad).is_none());

    pool.shed();
    assert_eq!(Arc::strong_count(&running), 1);
    assert!(running.is_match("ad").unwrap());
    assert!(!old.holds(&ad) && !new.holds(&ad));
    assert!(
        new.holds(&bad),
        "it would be compiled, and told of, each time"
    );
    for section in [&old, &new] {
        assert!(section.get(&ad).unwrap().is_match("ad").unwrap());
        assert!(section.holds(&ad), "compiled for each request");
    }
}
