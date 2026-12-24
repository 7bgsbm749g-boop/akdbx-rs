//! Access lists: the texts of the ones that akdbx sets, and the checks of the ones that it finds.

pub const SYSTEM: &str = "S-1-5-18";
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
pub const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// The owners of programs that no ordinary account can change.
pub const MACHINE_OWNERS: [&str; 3] = [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];

/// What the desktop user may do on the pipes of a broker in its own account: `SYNCHRONIZE`, `READ_CONTROL`,
/// `FILE_READ_ATTRIBUTES`, `FILE_READ_EA`, `FILE_WRITE_DATA` and `FILE_READ_DATA`. Not `FILE_APPEND_DATA`: on a
/// pipe it is `FILE_CREATE_PIPE_INSTANCE`, so no program of that user can add a server instance of the pipe and
/// answer the broker's clients.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_008B;
/// The SSH agent pipe only: Windows OpenSSH opens it with generic read and write, so the desktop user needs
/// `FILE_APPEND_DATA` too. A program of that user can then add an instance of this pipe, but it can already ask
/// the agent to sign, and an instance of its own reaches no key.
pub const AGENT_CLIENT_ACCESS: u32 = 0x0012_019F;

pub const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
pub const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
/// This user may identify the broker, wait for it and stop it. `PROCESS_QUERY_INFORMATION`, which the usual tools
/// ask for, reads counters and names, not memory.
pub const PROCESS_BROKER_PEER: u32 = 0x1000 | 0x0400 | 0x0010_0000 | 0x0001;
/// This user may identify a broker thread and wait for it.
pub const THREAD_BROKER_PEER: u32 = 0x0800 | 0x0010_0000;
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;

/// Every right that changes a file or folder, its links or its security, except `FILE_ADD_SUBDIRECTORY`.
const MUTATIONS: u32 = 0x1000_0000 | 0x4000_0000 | 0x000D_0152;
const ADD_SUBDIRECTORY: u32 = 0x4;
const INHERIT_ONLY: u8 = 0x8;
/// The flags for the files and the folders below, and those of an entry's scope.
const BELOW: u8 = 0x3;
const SCOPE: u8 = 0xF;
/// The entry comes from the folder above.
const INHERITED: u8 = 0x10;

pub const UNTRUSTED_OWNER: &str = "Windows path must have a trusted owner and a restrictive DACL";
pub const UNSUPPORTED_ENTRY: &str = "unsupported Windows access control entry";
pub const UNSAFE_ACCESS: &str = "Windows path grants unsafe access to another user";
pub const NOT_INSTALLED: &str = "Windows program must be installed and owned by the system";
pub const CHANGEABLE: &str = "Windows program can be changed by an ordinary account";

/// The owner and the full access of `sid` and the system. `inherit` passes the list to the files that are made in
/// a folder; `also` is another account with full access.
pub fn private_sddl(sid: &str, inherit: bool, also: Option<&str>) -> String {
    let flags = if inherit { "OICI" } else { "" };
    let also = also.map_or_else(String::new, |sid| format!("(A;{flags};FA;;;{sid})"));
    format!("O:{sid}D:P(A;{flags};FA;;;{sid})(A;{flags};FA;;;SY){also}")
}

/// A pipe of the account `sid` that another account may use with `access`.
pub fn pipe_sddl(sid: &str, client: Option<&str>, access: u32) -> String {
    match client {
        None => private_sddl(sid, false, None),
        Some(client) => format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;0x{access:x};;;{client})"),
    }
}

/// A process or thread: full access for the system only. The entry for `OW` (owner rights) replaces the owner's
/// implicit right to rewrite the list, so a program of this user cannot undo it.
pub fn guard_sddl(sid: &str, system: u32, user: u32) -> String {
    format!("D:P(A;;0x{system:x};;;SY)(A;;0x{user:x};;;{sid})(A;;0x{user:x};;;OW)")
}

/// `list` (the text of an access list) with an entry that lets `sid` copy the handles of a process.
pub fn lent_sddl(list: &str, sid: &str) -> Option<String> {
    (list.starts_with("D:") && !list.contains("NO_ACCESS_CONTROL"))
        .then(|| format!("{list}(A;;0x{PROCESS_DUP_HANDLE:x};;;{sid})"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Allowed,
    Denied,
    Other,
}

/// One entry of an access list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    pub flags: u8,
    pub mask: u32,
    /// Empty for an entry of another kind.
    pub sid: String,
}

impl Entry {
    /// The entry says something about the object itself, not only about new objects in it.
    fn applies(&self) -> bool {
        self.flags & INHERIT_ONLY == 0
    }

    /// The object has the entry itself, not from the folder above.
    pub fn is_explicit(&self) -> bool {
        self.flags & INHERITED == 0
    }

    /// Files or folders in the object get the entry too.
    pub fn goes_below(&self) -> bool {
        self.flags & BELOW != 0
    }
}

/// Who owns an object and who may use it. Without a list everybody may.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub owner: String,
    pub entries: Option<Vec<Entry>>,
}

impl Access {
    /// No entry allows an account outside of `trusted` a right of `mask`.
    fn check(
        &self,
        trusted: &[&str],
        mask: u32,
        owner: &'static str,
        unsafe_: &'static str,
    ) -> Result<(), &'static str> {
        let Some(entries) = self.entries.as_ref().filter(|_| trusted.contains(&self.owner.as_str())) else {
            return Err(owner);
        };
        for entry in entries.iter().filter(|entry| entry.applies()) {
            match entry.kind {
                Kind::Denied => {}
                Kind::Other => return Err(UNSUPPORTED_ENTRY),
                Kind::Allowed if trusted.contains(&entry.sid.as_str()) => {}
                Kind::Allowed if entry.mask & mask != 0 => return Err(unsafe_),
                Kind::Allowed => {}
            }
        }
        Ok(())
    }

    /// A private object gives no access to another account. A public folder above it may be readable, and may let
    /// others add a folder, as `C:\` does: that cannot replace a trusted child.
    pub fn check_private(&self, trusted: &[&str], private: bool) -> Result<(), &'static str> {
        self.check(trusted, if private { u32::MAX } else { MUTATIONS }, UNTRUSTED_OWNER, UNSAFE_ACCESS)
    }

    /// The object belongs to the system and no ordinary account can change it, also not this one. A folder above
    /// it (`ancestor`) may let others add folders.
    pub fn check_machine(&self, ancestor: bool) -> Result<(), &'static str> {
        let mask = MUTATIONS | if ancestor { 0 } else { ADD_SUBDIRECTORY };
        self.check(&MACHINE_OWNERS, mask, NOT_INSTALLED, CHANGEABLE)
    }

    /// An explicit entry gives `sid` at least these rights, for exactly this scope: the object alone, or (`below`) also
    /// the files and folders in it.
    pub fn gives(&self, sid: &str, rights: u32, below: bool) -> bool {
        let scope = if below { BELOW } else { 0 };
        self.entries.iter().flatten().any(|entry| {
            entry.kind == Kind::Allowed
                && entry.is_explicit()
                && entry.flags & SCOPE == scope
                && entry.sid == sid
                && entry.mask & rights == rights
        })
    }

    /// `client` owns the object, or an entry lets it change the object.
    pub fn changeable_by(&self, client: &str) -> bool {
        self.owner == client
            || self.entries.iter().flatten().any(|entry| {
                entry.kind == Kind::Allowed
                    && entry.applies()
                    && entry.mask & (MUTATIONS | ADD_SUBDIRECTORY) != 0
                    && entry.sid == client
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_counts_for_its_account_its_rights_and_exactly_its_scope() {
        let gives = |kind, flags, mask, sid: &str, below| {
            let entry = Entry { kind, flags, mask, sid: sid.to_owned() };
            let access = Access { owner: SYSTEM.to_owned(), entries: Some(vec![entry]) };
            access.gives("S-1-5-21-1", 0x6, below)
        };
        assert!(gives(Kind::Allowed, 0, 0x7, "S-1-5-21-1", false));
        assert!(gives(Kind::Allowed, 3, 0x6, "S-1-5-21-1", true));
        for (kind, flags, mask, sid, below) in [
            (Kind::Allowed, 0, 0x7, "S-1-5-21-1", true),
            (Kind::Allowed, 3, 0x7, "S-1-5-21-1", false),
            // Only for new files, only for folders, and from the folder above.
            (Kind::Allowed, 0xB, 0x7, "S-1-5-21-1", true),
            (Kind::Allowed, 0x2, 0x7, "S-1-5-21-1", true),
            (Kind::Allowed, 0x10, 0x7, "S-1-5-21-1", false),
            (Kind::Allowed, 0, 0x5, "S-1-5-21-1", false),
            (Kind::Allowed, 0, 0x7, "S-1-5-21-11", false),
            (Kind::Denied, 0, 0x7, "S-1-5-21-1", false),
        ] {
            assert!(!gives(kind, flags, mask, sid, below), "{kind:?} {flags} {mask} {sid} {below}");
        }
        assert!(!Access { owner: SYSTEM.to_owned(), entries: None }.gives("S-1-5-21-1", 0, false));
    }

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const OTHER: &str = "S-1-5-21-1-2-3-1002";
    const TRUSTED: [&str; 4] = [USER, SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];

    fn entry(kind: Kind, flags: u8, mask: u32, sid: &str) -> Entry {
        Entry { kind, flags, mask, sid: sid.to_owned() }
    }

    fn access(owner: &str, entries: &[Entry]) -> Access {
        Access { owner: owner.to_owned(), entries: Some(entries.to_vec()) }
    }

    #[test]
    fn a_private_object_gives_nobody_else_access() {
        let own = entry(Kind::Allowed, 0, 0x1F_01FF, USER);
        let read = entry(Kind::Allowed, 0, 0x12_0089, OTHER);
        assert_eq!(access(USER, std::slice::from_ref(&own)).check_private(&TRUSTED, true), Ok(()));
        let public = access(USER, &[own.clone(), read]);
        assert_eq!(public.check_private(&TRUSTED, true), Err(UNSAFE_ACCESS));
        assert_eq!(public.check_private(&TRUSTED, false), Ok(()));
        assert_eq!(access(OTHER, &[own]).check_private(&TRUSTED, true), Err(UNTRUSTED_OWNER));
        let open = Access { owner: USER.to_owned(), entries: None };
        assert_eq!(open.check_private(&TRUSTED, false), Err(UNTRUSTED_OWNER));
        for (kind, flags, wanted) in [
            (Kind::Denied, 0, Ok(())),
            (Kind::Allowed, INHERIT_ONLY, Ok(())),
            (Kind::Other, INHERIT_ONLY, Ok(())),
            (Kind::Other, 0, Err(UNSUPPORTED_ENTRY)),
        ] {
            let list = access(USER, &[entry(kind, flags, u32::MAX, OTHER)]);
            assert_eq!(list.check_private(&TRUSTED, true), wanted);
        }
    }

    #[test]
    fn only_a_folder_above_may_let_others_add_folders() {
        let adds = access(SYSTEM, &[entry(Kind::Allowed, 0, ADD_SUBDIRECTORY, OTHER)]);
        assert_eq!(adds.check_machine(true), Ok(()));
        assert_eq!(adds.check_machine(false), Err(CHANGEABLE));
        assert_eq!(adds.check_private(&TRUSTED, false), Ok(()));
        assert_eq!(access(USER, &[]).check_machine(true), Err(NOT_INSTALLED));
        for right in [0x2, 0x10, 0x40, 0x100, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000, 0x4000_0000] {
            let changes = access(SYSTEM, &[entry(Kind::Allowed, 0, right, OTHER)]);
            assert_eq!(changes.check_machine(true), Err(CHANGEABLE), "{right:x}");
            assert!(changes.changeable_by(OTHER) && !changes.changeable_by(USER));
        }
        assert!(adds.changeable_by(OTHER) && access(OTHER, &[]).changeable_by(OTHER));
        assert!(!access(USER, &[entry(Kind::Allowed, 0, 0x12_00A9, OTHER)]).changeable_by(OTHER));
    }

    #[test]
    fn the_lists_name_each_account_once() {
        assert_eq!(private_sddl(USER, false, None), format!("O:{USER}D:P(A;;FA;;;{USER})(A;;FA;;;SY)"));
        assert_eq!(
            private_sddl(USER, true, Some(OTHER)),
            format!("O:{USER}D:P(A;OICI;FA;;;{USER})(A;OICI;FA;;;SY)(A;OICI;FA;;;{OTHER})")
        );
        assert_eq!(pipe_sddl(USER, None, PIPE_CLIENT_ACCESS), private_sddl(USER, false, None));
        assert!(
            pipe_sddl(USER, Some(OTHER), PIPE_CLIENT_ACCESS).ends_with(&format!("(A;;0x12008b;;;{OTHER})"))
        );
        assert_eq!(
            guard_sddl(USER, THREAD_ALL_ACCESS, THREAD_BROKER_PEER),
            format!("D:P(A;;0x1fffff;;;SY)(A;;0x100800;;;{USER})(A;;0x100800;;;OW)")
        );
        assert_eq!(lent_sddl("D:(A;;FA;;;SY)", OTHER).unwrap(), format!("D:(A;;FA;;;SY)(A;;0x40;;;{OTHER})"));
        assert_eq!(lent_sddl("D:NO_ACCESS_CONTROL", OTHER), None);
        assert_eq!(lent_sddl("", OTHER), None);
    }
}
