//! Feeds the encoders entries that break their contract: an iterator whose clones yield different paths or sizes than
//! earlier passes, and payloads that end before or after their declared size. The buffered encoders hand out the
//! written prefix of their storage as initialized bytes, which is sound only if they notice every such change.
//!
//! An encoder may refuse such entries, or write a valid archive. Honest entries must give `encrypt_to_vec`'s archive,
//! and a payload that doesn't end at its size must be refused.
//!
//! Input: an API and engine byte, the pass and entry to change and how, then entries: each chunk of up to 11 bytes is
//! split into a path and data.
use rpgmad_lib::{
    ArchiveEntry, Engine, EntrySource, decrypt_in_place, encrypt, encrypt_seek, encrypt_to_vec, encrypt_uninit, io,
};
use std::{cell::Cell, io::Cursor, mem::MaybeUninit};

/// One entry. `path` and `data` hold one byte past the honest entry, which a changed pass may take.
struct Backing<'a> {
    path: &'a [u8],
    data: &'a [u8],
}

#[derive(Clone, Copy)]
enum Change {
    LongerPath,
    ShorterPath,
    LongerData,
    ShorterData,
}

/// What to break, and whether it happened.
struct Plan {
    /// The clone of the iterator, counted from 1, whose entry changes.
    pass: usize,
    entry: usize,
    change: Change,
    /// An entry whose payload is a byte longer or shorter than its size, in every pass.
    lying: Option<(usize, bool)>,
    passes: Cell<usize>,
    changed: Cell<bool>,
    lied: Cell<bool>,
}

struct Item<'a> {
    path: &'a [u8],
    size: usize,
    payload: &'a [u8],
    lying: bool,
    plan: &'a Plan,
}

impl EntrySource for Item<'_> {
    fn path(&self) -> &[u8] {
        self.path
    }

    fn size(&self) -> usize {
        self.size
    }

    fn open(&self) -> io::Result<impl io::Read> {
        if self.lying {
            self.plan.lied.set(true);
        }
        Ok(self.payload)
    }
}

/// Yields the honest entries, except in the planned pass.
struct Passes<'a> {
    backing: &'a [Backing<'a>],
    next: usize,
    pass: usize,
    plan: &'a Plan,
}

impl Clone for Passes<'_> {
    fn clone(&self) -> Self {
        let pass = self.plan.passes.get() + 1;
        self.plan.passes.set(pass);
        Self { pass, ..*self }
    }
}

impl<'a> Iterator for Passes<'a> {
    type Item = Item<'a>;

    fn next(&mut self) -> Option<Item<'a>> {
        let backing = self.backing.get(self.next)?;
        let index = self.next;
        self.next += 1;

        let honest_path = backing.path.len() - 1;
        let honest_data = backing.data.len() - 1;
        let (mut path, mut data) = (honest_path, honest_data);
        if self.pass == self.plan.pass && index == self.plan.entry {
            match self.plan.change {
                Change::LongerPath => path += 1,
                Change::ShorterPath => path = path.saturating_sub(1),
                Change::LongerData => data += 1,
                Change::ShorterData => data = data.saturating_sub(1),
            }
            if (path, data) != (honest_path, honest_data) {
                self.plan.changed.set(true);
            }
        }

        // The backing has one spare byte, which a longer pass may already have taken.
        let lie = match self.plan.lying {
            Some((entry, longer)) if entry == index => {
                if longer {
                    Some(data + 1)
                } else {
                    data.checked_sub(1)
                }
            }
            _ => None,
        };
        let payload = lie
            .and_then(|len| backing.data.get(..len))
            .unwrap_or(&backing.data[..data]);
        Some(Item {
            path: &backing.path[..path],
            size: data,
            payload,
            lying: payload.len() != data,
            plan: self.plan,
        })
    }
}

impl<'a> Passes<'a> {
    /// A buffered encoder only borrows slices, so its size is always its payload's.
    fn borrowed(self) -> impl Iterator<Item = ArchiveEntry<'a>> + Clone + 'a {
        self.map(|item| ArchiveEntry {
            path: item.path,
            data: item.payload,
        })
    }
}

fn main() {
    afl::fuzz!(|data: &[u8]| run(data));
}

fn run(data: &[u8]) {
    let [mode, pass, entry, how, rest @ ..] = data else {
        return;
    };
    // Capped, which keeps the archive far below what the writer refuses.
    let rest = &rest[..rest.len().min(4096)];
    // The byte after each half is the one a changed pass takes.
    let backing: Vec<Backing> = rest
        .chunks(11)
        .map(|chunk| {
            let half = chunk.len() / 2;
            Backing {
                path: &chunk[..=half],
                data: &chunk[half..],
            }
        })
        .collect();
    let engine = if mode & 1 == 0 { Engine::Older } else { Engine::Vxace };
    let api = mode >> 1 & 3;
    let plan = Plan {
        pass: usize::from(pass % 5),
        entry: usize::from(*entry) % backing.len().max(1),
        change: [
            Change::LongerPath,
            Change::ShorterPath,
            Change::LongerData,
            Change::ShorterData,
        ][usize::from(how & 3)],
        lying: (api >= 2 && how & 4 != 0).then_some((usize::from(how >> 4) % backing.len().max(1), how & 8 != 0)),
        passes: Cell::new(0),
        changed: Cell::new(false),
        lied: Cell::new(false),
    };
    let honest: Vec<ArchiveEntry> = backing
        .iter()
        .map(|backing| ArchiveEntry {
            path: &backing.path[..backing.path.len() - 1],
            data: &backing.data[..backing.data.len() - 1],
        })
        .collect();
    let expected = encrypt_to_vec(&honest, engine).expect("the encoder refused a small archive");

    let passes = Passes {
        backing: &backing,
        next: 0,
        pass: 0,
        plan: &plan,
    };

    let (name, archive) = match api {
        0 => ("encrypt_to_vec", encrypt_to_vec(passes.borrowed(), engine).ok()),
        1 => {
            let mut storage = vec![MaybeUninit::new(0xAA); expected.len() + 2];
            let archive = encrypt_uninit(passes.borrowed(), engine, &mut storage).ok();
            ("encrypt_uninit", archive.map(|archive| archive.to_vec()))
        }
        2 => {
            let mut out = Vec::new();
            ("encrypt", encrypt(passes, engine, &mut out).ok().map(|()| out))
        }
        _ => {
            let mut out = Cursor::new(Vec::new());
            (
                "encrypt_seek",
                encrypt_seek(passes, engine, &mut out).ok().map(|()| out.into_inner()),
            )
        }
    };

    let lied = plan.lied.get();
    match archive {
        Some(_) if lied => panic!("{name}: accepted a payload that doesn't end at its size"),
        Some(archive) if !plan.changed.get() => {
            assert!(archive == expected, "{name}: differs from encrypt_to_vec");
        }
        Some(mut archive) => assert!(
            decrypt_in_place(&mut archive).is_ok(),
            "{name}: wrote an invalid archive for changing entries"
        ),
        None => assert!(plan.changed.get() || lied, "{name}: refused honest entries"),
    }
}
