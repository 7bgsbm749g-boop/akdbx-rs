//! The names of elements and attributes, each stored once.

use std::collections::HashMap;
use std::sync::Arc;

/// The number of a name. The names of [`KNOWN`] come first, then the other names of the document.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name(u32);

/// The names that a vault normally has.
const KNOWN: [&str; 85] = [
    "Association",
    "Attachments",
    "AutoType",
    "BackgroundColor",
    "Binaries",
    "Binary",
    "Color",
    "Compressed",
    "CreationTime",
    "CustomData",
    "CustomIconUUID",
    "CustomIcons",
    "Data",
    "DataTransferObfuscation",
    "DatabaseDescription",
    "DatabaseDescriptionChanged",
    "DatabaseName",
    "DatabaseNameChanged",
    "DefaultAutoTypeSequence",
    "DefaultSequence",
    "DefaultUserName",
    "DefaultUserNameChanged",
    "DeletedObject",
    "DeletedObjects",
    "DeletionTime",
    "EnableAutoType",
    "EnableSearching",
    "Enabled",
    "Entry",
    "EntryTemplatesGroup",
    "EntryTemplatesGroupChanged",
    "Expires",
    "ExpiryTime",
    "ForegroundColor",
    "Generator",
    "Group",
    "HeaderHash",
    "History",
    "HistoryMaxItems",
    "HistoryMaxSize",
    "ID",
    "Icon",
    "IconID",
    "IsExpanded",
    "Item",
    "KeePassFile",
    "Key",
    "KeystrokeSequence",
    "LastAccessTime",
    "LastModificationTime",
    "LastSelectedGroup",
    "LastTopVisibleEntry",
    "LastTopVisibleGroup",
    "LocationChanged",
    "MaintenanceHistoryDays",
    "MasterKeyChangeForce",
    "MasterKeyChangeForceOnce",
    "MasterKeyChangeRec",
    "MasterKeyChanged",
    "MemoryProtection",
    "Meta",
    "Name",
    "Notes",
    "OverrideURL",
    "PreviousParentGroup",
    "ProtectNotes",
    "ProtectPassword",
    "ProtectTitle",
    "ProtectURL",
    "ProtectUserName",
    "Protected",
    "QualityCheck",
    "RecycleBinChanged",
    "RecycleBinEnabled",
    "RecycleBinUUID",
    "Ref",
    "Root",
    "SettingsChanged",
    "String",
    "Tags",
    "Times",
    "UUID",
    "UsageCount",
    "Value",
    "Window",
];
const PLACES: usize = 512;
const EMPTY: u8 = u8::MAX;
/// The number of each known name, at the place that its letters give or at the next free one.
const TABLE: [u8; PLACES] = {
    let mut table = [EMPTY; PLACES];
    let mut number = 0;
    while number < KNOWN.len() {
        let mut at = place(KNOWN[number].as_bytes());
        while table[at] != EMPTY {
            at = (at + 1) % PLACES;
        }
        table[at] = number as u8;
        number += 1;
    }
    table
};

const fn place(name: &[u8]) -> usize {
    let length = name.len();
    if length == 0 {
        return 0;
    }
    let (first, middle, last) = (name[0] as usize, name[length / 2] as usize, name[length - 1] as usize);
    (length * 37 + first * 5 + middle * 59 + last * 11) % PLACES
}

fn known(name: &str) -> Option<Name> {
    let mut at = place(name.as_bytes());
    while TABLE[at] != EMPTY {
        let number = TABLE[at];
        if KNOWN[number as usize] == name {
            return Some(Name(number.into()));
        }
        at = (at + 1) % PLACES;
    }
    None
}

#[derive(Clone, Default)]
struct Others {
    names: Vec<Arc<str>>,
    numbers: HashMap<Arc<str>, u32>,
}

/// The names of one document. Copies of a document share them.
#[derive(Clone, Default)]
pub struct Names(Option<Arc<Others>>);

impl Names {
    pub fn get(&self, name: Name) -> &str {
        let number = name.0 as usize;
        match KNOWN.get(number) {
            Some(name) => name,
            None => &self.0.as_ref().expect("a name of this document").names[number - KNOWN.len()],
        }
    }

    pub fn find(&self, name: &str) -> Option<Name> {
        known(name).or_else(|| self.0.as_ref()?.numbers.get(name).copied().map(Name))
    }

    pub fn add(&mut self, name: &str) -> Name {
        if let Some(found) = self.find(name) {
            return found;
        }
        let others = Arc::make_mut(self.0.get_or_insert_default());
        let number = super::index(KNOWN.len() + others.names.len());
        let name: Arc<str> = name.into();
        others.names.push(name.clone());
        others.numbers.insert(name, number);
        Name(number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_has_one_number() {
        let mut names = Names::default();
        for (number, name) in KNOWN.iter().enumerate() {
            assert!(names.find(name) == Some(Name(number as u32)), "{name}");
        }
        assert!(names.0.is_none() && names.find("Other").is_none() && names.find("").is_none());
        let other = names.add("Other");
        let copy = names.clone();
        let last = names.add("Last");
        assert!(names.add("Other") == other && other != last);
        assert_eq!([names.get(other), names.get(last), copy.get(other)], ["Other", "Last", "Other"]);
        assert!(copy.find("Last").is_none());
    }
}
