//! A domain or IP set as a file that is searched where it is mapped: a [`Header`], then each of
//! the set's arrays at the next multiple of [`ALIGN`], in this machine's byte order.

use std::net::IpAddr;
use std::ops::Range;

use concord_common::cidr::{IpCidrSet, IpRanges, range_contains};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use super::{Body, Format, ParsedRuleSet, RuleSet};
use crate::domain_set::{DomainSet, Trie};

const ALIGN: usize = 16;
const COLUMNS: usize = 5;
const DOMAIN: u64 = 0;
const IP: u64 = 1;
const FORMATS: [Format; 4] = [Format::Yaml, Format::Text, Format::Mrs, Format::DomainSet];

/// The kind of set, its place in `FORMATS`, its entry count, then the length of each array in
/// bytes.
type Header = [u64; 3 + COLUMNS];

const _: () = assert!(align_of::<u128>() <= ALIGN && size_of::<Header>().is_multiple_of(ALIGN));

/// Bytes that stay where they are for as long as this lives.
pub type FileBytes = Box<dyn AsRef<[u8]> + Send + Sync>;

pub(super) struct MappedSet {
    file: FileBytes,
    columns: [Range<usize>; COLUMNS],
}

impl MappedSet {
    fn column<T: FromBytes + Immutable + KnownLayout>(&self, at: usize) -> Option<&[T]> {
        let range = self.columns.get(at)?.clone();
        <[T]>::ref_from_bytes((*self.file).as_ref().get(range)?).ok()
    }

    fn trie(&self) -> Option<Trie<'_>> {
        Some(Trie {
            leaves: self.column(0)?,
            label_bitmap: self.column(1)?,
            labels: self.column(2)?,
            ranks: self.column(3)?,
            selects: self.column(4)?,
        })
    }

    fn ranges(&self) -> Option<IpRanges<'_>> {
        Some(IpRanges {
            v4: self.column(0)?,
            v6: self.column(1)?,
        })
    }

    fn contains(&self, ip: IpAddr) -> Option<bool> {
        Some(match ip {
            IpAddr::V4(ip) => range_contains(self.column(0)?, u32::from(ip)),
            IpAddr::V6(ip) => range_contains(self.column(1)?, u128::from(ip)),
        })
    }
}

pub(super) enum Stored<T> {
    Heap(T),
    Mapped(MappedSet),
}

impl Stored<DomainSet> {
    pub(super) fn view(&self) -> Trie<'_> {
        match self {
            Stored::Heap(set) => set.view(),
            Stored::Mapped(set) => set.trie().unwrap_or_default(),
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Stored::Heap(set) => set.heap_bytes(),
            Stored::Mapped(_) => 0,
        }
    }
}

impl Stored<IpCidrSet> {
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        match self {
            Stored::Heap(set) => set.contains(ip),
            Stored::Mapped(set) => set.contains(ip).unwrap_or(false),
        }
    }

    pub(super) fn view(&self) -> IpRanges<'_> {
        match self {
            Stored::Heap(set) => set.ranges(),
            Stored::Mapped(set) => set.ranges().unwrap_or_default(),
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Stored::Heap(set) => super::heap_bytes(set.ranges()),
            Stored::Mapped(_) => 0,
        }
    }
}

pub struct FileForm<'a> {
    header: Header,
    columns: [&'a [u8]; COLUMNS],
}

impl<'a> FileForm<'a> {
    fn new(kind: u64, set: &RuleSet, columns: [&'a [u8]; COLUMNS]) -> Option<Self> {
        let format = FORMATS.iter().position(|f| Some(*f) == set.format)?;
        let fields = [kind, format as u64, set.count as u64];
        let lengths = columns.iter().map(|column| column.len() as u64);
        let mut header = Header::default();
        for (slot, value) in header.iter_mut().zip(fields.into_iter().chain(lengths)) {
            *slot = value;
        }
        Some(FileForm { header, columns })
    }

    pub fn parts(&self) -> impl Iterator<Item = &[u8]> {
        let padded = |column: &&'a [u8]| {
            let padding = column.len().next_multiple_of(ALIGN) - column.len();
            [*column, [0; ALIGN].get(..padding).unwrap_or_default()]
        };
        std::iter::once(self.header.as_bytes()).chain(self.columns.iter().flat_map(padded))
    }
}

impl RuleSet {
    /// `None` for a set that is searched in memory: an empty one, and every classical one.
    pub fn file_form(&self) -> Option<FileForm<'_>> {
        match &self.body {
            Body::Domain(Some(set)) => {
                let set = set.view();
                let columns = [
                    set.leaves.as_bytes(),
                    set.label_bitmap.as_bytes(),
                    set.labels,
                    set.ranks.as_bytes(),
                    set.selects.as_bytes(),
                ];
                FileForm::new(DOMAIN, self, columns)
            }
            Body::Ip(set) if !set.view().is_empty() => {
                let set = set.view();
                let columns = [set.v4.as_bytes(), set.v6.as_bytes(), &[], &[], &[]];
                FileForm::new(IP, self, columns)
            }
            _ => None,
        }
    }

    /// Checks the layout alone; that the arrays are the ones written is for the caller to check.
    pub fn from_file(file: FileBytes) -> Option<ParsedRuleSet> {
        let bytes = (*file).as_ref();
        let ([kind, format, count, lengths @ ..], _) = Header::read_from_prefix(bytes).ok()?;
        let mut columns: [Range<usize>; COLUMNS] = Default::default();
        let mut at = size_of::<Header>();
        for (column, len) in columns.iter_mut().zip(lengths) {
            *column = at..at.checked_add(usize::try_from(len).ok()?)?;
            at = column.end.checked_next_multiple_of(ALIGN)?;
        }
        if at != bytes.len() {
            return None;
        }
        let set = MappedSet { file, columns };
        let body = match kind {
            DOMAIN => {
                set.trie()?;
                Body::Domain(Some(Stored::Mapped(set)))
            }
            IP => {
                set.ranges()?;
                Body::Ip(Stored::Mapped(set))
            }
            _ => return None,
        };
        Some(ParsedRuleSet {
            set: RuleSet {
                body,
                count: usize::try_from(count).ok()?,
                format: Some(*FORMATS.get(usize::try_from(format).ok()?)?),
            },
            warnings: Vec::new(),
            geo_faults: Vec::new(),
        })
    }
}
