use rpgmad_lib::{ArchiveEntry, Engine, encrypt_to_vec};
use std::{
    fs::{create_dir_all, read, remove_dir_all, write},
    path::PathBuf,
    process::{Command, Output},
};

/// A fresh directory the executable runs in. Removed when the test passes, kept for inspection when it fails.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);

        if root.exists() {
            remove_dir_all(&root).unwrap();
        }
        create_dir_all(&root).unwrap();

        Self(root)
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    fn write(&self, relative: &str, data: &[u8]) {
        let path = self.path(relative);
        create_dir_all(path.parent().unwrap()).unwrap();
        write(path, data).unwrap();
    }

    fn read(&self, relative: &str) -> Vec<u8> {
        read(self.path(relative)).unwrap_or_else(|error| panic!("{relative}: {error}"))
    }

    fn exists(&self, relative: &str) -> bool {
        self.path(relative).exists()
    }

    /// Writes an archive holding `entries` of `(name, content)`.
    fn archive(&self, relative: &str, entries: &[(&str, &str)]) {
        let entries = entries.iter().map(|(path, data)| ArchiveEntry {
            path: path.as_bytes(),
            data: data.as_bytes(),
        });
        self.write(relative, &encrypt_to_vec(entries, Engine::Older).unwrap());
    }

    /// Runs `rpgmad` and returns its output.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rpgmad"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    /// Runs `rpgmad`, expecting success. Returns what it printed to stderr.
    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{args:?} failed: {stderr}");
        stderr
    }

    /// Runs `rpgmad`, expecting failure with `message` in stderr. Returns the whole stderr.
    fn fails(&self, args: &[&str], message: &str) -> String {
        let output = self.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success(), "{args:?} succeeded: {stderr}");
        assert!(stderr.contains(message), "{args:?}: no {message:?} in: {stderr}");
        stderr
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = remove_dir_all(&self.0);
        }
    }
}

#[test]
fn every_engine_round_trips_game_files() {
    // Larger than any buffer on the way, and not a whole number of words.
    let large: Vec<u8> = (0..=u8::MAX).cycle().take(200_003).collect();

    for (engine, name, engine_byte) in [
        ("xp", "Game.rgssad", 1),
        ("vx", "Game.rgss2a", 1),
        ("vxace", "Game.rgss3a", 3),
    ] {
        let workspace = Workspace::new(&format!("round_trip_{engine}"));
        // Standard folders are asked for in lowercase, and are capitalized on disk and in the archive.
        workspace.write("game/Data/Actors.rxdata", b"actors");
        workspace.write("game/Data/Empty.rxdata", b"");
        workspace.write("game/Graphics/Titles/Title.png", &large);
        workspace.write("game/Audio/skipped.ogg", b"not selected");

        workspace.ok(&["encrypt", "-i", "game", "-e", engine]);
        assert_eq!(workspace.read(&format!("game/{name}"))[7], engine_byte, "{engine}");

        workspace.ok(&["decrypt", "-i", "game", "-o", "new/out"]);
        assert_eq!(workspace.read("new/out/Data/Actors.rxdata"), b"actors");
        assert_eq!(workspace.read("new/out/Data/Empty.rxdata"), b"");
        assert!(workspace.read("new/out/Graphics/Titles/Title.png") == large, "{engine}");
        assert!(!workspace.exists("new/out/Audio"));
    }
}

#[test]
fn rejects_unsupported_encodings() {
    let workspace = Workspace::new("unsupported_encoding");
    for label in ["bogus", "utf-16le"] {
        workspace.fails(&["decrypt", "-i", "in", "--encoding", label], "unsupported encoding");
    }
}

#[test]
fn encrypt_packs_the_chosen_folders_once() {
    let workspace = Workspace::new("chosen_folders");
    workspace.write("Audio/a.ogg", b"audio");
    workspace.write("Data/d.rxdata", b"data");
    workspace.write("Graphics/Pictures/p.png", b"picture");
    workspace.write("Extra/Deep/e.txt", b"extra");

    // `data` is listed twice, and `Graphics/Pictures` is inside `graphics`, so both yield the same files.
    workspace.ok(&[
        "encrypt",
        "-e",
        "vxace",
        "-E",
        "audio,graphics,data",
        "--additional-encrypt-dirs",
        "data,./Extra,Graphics/Pictures",
        "-o",
        "made/for/it.rgss3a",
    ]);

    let stderr = workspace.ok(&["decrypt", "-i", "made/for/it.rgss3a", "-o", "out"]);
    assert!(!stderr.contains("Warning: skipped"), "stored twice: {stderr}");
    for file in [
        "Audio/a.ogg",
        "Data/d.rxdata",
        "Graphics/Pictures/p.png",
        "Extra/Deep/e.txt",
    ] {
        assert_eq!(workspace.read(&format!("out/{file}")), workspace.read(file));
    }

    // An existing directory gets the default archive name.
    create_dir_all(workspace.path("directory")).unwrap();
    workspace.ok(&["encrypt", "-e", "xp", "-o", "directory"]);
    assert!(workspace.exists("directory/Game.rgssad"));
}

#[test]
fn encrypt_rejects_folders_it_must_not_pack() {
    let workspace = Workspace::new("rejected_folders");
    workspace.write("game/Data/d.rxdata", b"data");
    workspace.write("outside/secret.txt", b"secret");
    let absolute = workspace.path("outside");

    for dir in [".", "..", "Data/..", "../outside", absolute.to_str().unwrap()] {
        workspace.fails(
            &["encrypt", "-i", "game", "-e", "xp", "--additional-encrypt-dirs", dir],
            "input directory",
        );
    }
    workspace.fails(
        &[
            "encrypt",
            "-i",
            "game",
            "-e",
            "xp",
            "--additional-encrypt-dirs",
            "Missing",
        ],
        "not a directory",
    );
    // A missing standard folder is only a warning, but there must be something to pack.
    workspace.fails(
        &["encrypt", "-i", "game", "-e", "xp", "-E", "audio"],
        "Nothing to encrypt",
    );
    assert!(!workspace.exists("game/Game.rgssad"));
}

#[test]
fn encrypt_rejects_names_that_cannot_be_extracted() {
    let workspace = Workspace::new("rejected_names");

    // Lowercasing joins the two, but they are different files, on Windows too.
    workspace.write("case/Data/ß.txt", b"one");
    workspace.write("case/Data/ẞ.txt", b"two");
    workspace.fails(&["encrypt", "-i", "case", "-e", "xp"], "only in case");

    // A file and a folder, in either walk order. Only a case-sensitive disk can hold both.
    #[cfg(target_os = "linux")]
    for (game, file, below) in [("file_first", "Sub", "sub/y"), ("folder_first", "sub", "Sub/y")] {
        workspace.write(&format!("{game}/Data/{file}"), b"file");
        workspace.write(&format!("{game}/Data/{below}"), b"below");
        workspace.fails(&["encrypt", "-i", game, "-e", "xp"], "differs from a file");
    }

    #[cfg(unix)]
    for (index, name) in ["what?", r"back\slash", "co:lon", "name."].into_iter().enumerate() {
        let game = format!("unix{index}");
        workspace.write(&format!("{game}/Data/{name}"), b"bad");
        workspace.fails(&["encrypt", "-i", &game, "-e", "xp"], "can't be extracted");
    }
}

#[test]
fn encoding_applies_to_names_in_both_directions() {
    let workspace = Workspace::new("encoding");
    workspace.write("game/Data/アクター.rxdata", b"actors");

    workspace.ok(&["encrypt", "-i", "game", "-e", "xp", "--encoding", "shift_jis"]);

    // A name that doesn't decode is skipped, never written mangled.
    workspace.fails(&["decrypt", "-i", "game", "-o", "wrong"], "--encoding");
    assert!(!workspace.exists("wrong"));

    workspace.ok(&["decrypt", "-i", "game", "-o", "right", "--encoding", "shift_jis"]);
    assert_eq!(workspace.read("right/Data/アクター.rxdata"), b"actors");

    // `¥` encodes to the byte of the `\` separator, and the emoji not at all.
    for (index, name) in ["¥.txt", "🙂.txt"].into_iter().enumerate() {
        let game = format!("unmappable{index}");
        workspace.write(&format!("{game}/Data/{name}"), b"bad");
        workspace.fails(
            &["encrypt", "-i", &game, "-e", "xp", "--encoding", "shift_jis"],
            "can't be represented",
        );
    }

    workspace.fails(&["decrypt", "--encoding", "utf-16le"], "unsupported encoding");
}

#[test]
fn existing_archive_is_replaced_only_with_overwrite() {
    let workspace = Workspace::new("existing_archive");
    workspace.write("Data/d.rxdata", b"data");
    workspace.ok(&["encrypt", "-e", "xp", "-o", "Game.rgssad"]);
    let first = workspace.read("Game.rgssad");

    workspace.write("Data/d.rxdata", b"changed");
    workspace.fails(&["encrypt", "-e", "vxace", "-o", "Game.rgssad"], "Pass --overwrite");
    assert!(workspace.read("Game.rgssad") == first);

    workspace.ok(&["encrypt", "-e", "xp", "-o", "Game.rgssad", "--overwrite"]);
    assert!(workspace.read("Game.rgssad") != first);
    workspace.ok(&["decrypt", "-i", "Game.rgssad", "-o", "out"]);
    assert_eq!(workspace.read("out/Data/d.rxdata"), b"changed");
    assert!(!workspace.exists("out/Game.rgssad"));

    // An old archive inside a packed folder isn't packed into its replacement.
    workspace.ok(&["encrypt", "-e", "xp", "-o", "Data/Game.rgssad"]);
    workspace.ok(&["encrypt", "-e", "xp", "-o", "Data/Game.rgssad", "--overwrite"]);
    workspace.ok(&["decrypt", "-i", "Data/Game.rgssad", "-o", "nested"]);
    assert!(!workspace.exists("nested/Data/Game.rgssad"));
}

/// A source that can't be read fails the run part way through writing.
#[cfg(windows)]
#[test]
fn failed_encrypt_keeps_the_old_archive() {
    use std::os::windows::fs::OpenOptionsExt;

    let workspace = Workspace::new("failed_encrypt");
    workspace.write("Data/d.rxdata", b"data");
    workspace.write("Game.rgssad", b"old");
    // Shares nothing, so the file is listed but can't be opened.
    let _locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(workspace.path("Data/d.rxdata"))
        .unwrap();

    workspace.fails(&["encrypt", "-e", "xp", "--overwrite"], "Failed to open");

    assert_eq!(workspace.read("Game.rgssad"), b"old");
    assert_eq!(std::fs::read_dir(workspace.path("")).unwrap().count(), 2);
}

#[cfg(unix)]
#[test]
fn failed_encrypt_keeps_the_old_archive() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = Workspace::new("failed_encrypt");
    workspace.write("Data/d.rxdata", b"data");
    workspace.write("Game.rgssad", b"old");
    std::fs::set_permissions(workspace.path("Data/d.rxdata"), std::fs::Permissions::from_mode(0o0)).unwrap();
    // Root reads it anyway.
    if std::fs::File::open(workspace.path("Data/d.rxdata")).is_ok() {
        return;
    }

    workspace.fails(&["encrypt", "-e", "xp", "--overwrite"], "Failed to open");

    assert_eq!(workspace.read("Game.rgssad"), b"old");
    assert_eq!(std::fs::read_dir(workspace.path("")).unwrap().count(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn encrypt_reports_failure_writing_a_small_archive() {
    let workspace = Workspace::new("full_disk");
    workspace.write("Data/file", b"small");
    std::os::unix::fs::symlink("/dev/full", workspace.path("full")).unwrap();
    workspace.fails(
        &["encrypt", "-e", "xp", "-o", "full", "--overwrite"],
        "Failed to encrypt",
    );
}

#[test]
fn decrypt_picks_the_archive_and_the_output_directory() {
    let workspace = Workspace::new("picks_archive");
    create_dir_all(workspace.path("many/0.rgssad")).unwrap();
    workspace.archive("many/b.rgssad", &[("which", "b")]);
    workspace.archive("many/a.rgssad", &[("which", "a")]);

    let stderr = workspace.ok(&["decrypt", "-i", "many"]);
    assert!(stderr.contains("multiple archives"), "{stderr}");
    assert_eq!(workspace.read("many/which"), b"a");

    // A game folder named like an archive.
    workspace.archive("folder.rgssad/Game.rgssad", &[("which", "folder")]);
    workspace.ok(&["decrypt", "-i", "folder.rgssad"]);
    assert_eq!(workspace.read("folder.rgssad/which"), b"folder");

    // A bare file name extracts beside itself, replacing what is there with nothing left over.
    workspace.archive("Game.rgssad", &[("which", "new")]);
    workspace.write("which", b"much longer old content");
    workspace.ok(&["decrypt", "-i", "Game.rgssad", "--overwrite"]);
    assert_eq!(workspace.read("which"), b"new");

    create_dir_all(workspace.path("empty")).unwrap();
    workspace.fails(&["decrypt", "-i", "empty"], "No .rgss archive");
    workspace.fails(&["decrypt", "-i", "missing"], "does not exist");

    workspace.write("broken.rgssad", b"not an archive");
    workspace.fails(&["decrypt", "-i", "broken.rgssad", "-o", "never"], "Failed to read");
    assert!(!workspace.exists("never"));
}

#[test]
fn decrypt_skips_bad_entries_and_extracts_the_rest() {
    let workspace = Workspace::new("bad_entries");
    workspace.archive(
        "in/Game.rgssad",
        &[
            (r"..\escaped", "bad"),
            (r"Data\co:lon", "bad"),
            ("file", "kept"),
            (r"file\below", "bad"),
            (r"folder\below", "kept"),
            ("folder", "bad"),
            ("Game.rgssad", "bad"),
            ("twice", "first"),
            ("twice", "second"),
            ("TWICE", "third"),
            ("last", "kept"),
        ],
    );
    let archive = workspace.read("in/Game.rgssad");

    let stderr = workspace.fails(
        &["decrypt", "-i", "in/../in/Game.rgssad", "-o", "in", "--overwrite"],
        "Some entries",
    );

    assert_eq!(stderr.matches("Warning: skipped").count(), 7, "{stderr}");
    assert!(stderr.contains("overwrite the archive"), "{stderr}");
    assert!(workspace.read("in/Game.rgssad") == archive);
    assert!(stderr.contains("earlier entry"), "{stderr}");
    assert!(!workspace.exists("escaped"));
    assert_eq!(workspace.read("in/file"), b"kept");
    assert_eq!(workspace.read("in/folder/below"), b"kept");
    assert_eq!(workspace.read("in/twice"), b"first");
    assert_eq!(workspace.read("in/last"), b"kept");
}

#[test]
fn decrypt_skips_existing_files_unless_overwrite_is_given() {
    let workspace = Workspace::new("existing_files");
    workspace.archive("Game.rgssad", &[(r"Data\a", "new")]);
    workspace.write("out/Data/a", b"old");

    let output = workspace.run(&["decrypt", "-o", "out"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Skipped 1 existing"));
    assert_eq!(workspace.read("out/Data/a"), b"old");

    workspace.ok(&["decrypt", "-o", "out", "--overwrite"]);
    assert_eq!(workspace.read("out/Data/a"), b"new");
}

/// Where case is ignored, a folder listed twice under different spellings yields one file by two names.
#[cfg(windows)]
#[test]
fn encrypt_reports_paths_differing_only_in_case() {
    let workspace = Workspace::new("folder_spellings");
    workspace.write("Graphics/Pictures/p.png", b"picture");

    workspace.fails(
        &["encrypt", "-e", "xp", "--additional-encrypt-dirs", "graphics/pictures"],
        "differ only in case",
    );
    assert!(!workspace.exists("Game.rgssad"));
}

#[cfg(windows)]
#[test]
fn decrypt_handles_names_windows_treats_specially() {
    let workspace = Workspace::new("windows_names");
    workspace.archive(
        "Game.rgssad",
        &[("NUL", "device"), ("dot.", "bad"), ("what?", "bad"), ("last", "kept")],
    );

    let stderr = workspace.fails(&["decrypt", "-o", "out"], "Some entries");

    assert_eq!(stderr.matches("Warning: skipped").count(), 3, "{stderr}");
    assert!(!workspace.exists("out/dot"));
    assert_eq!(workspace.read("out/last"), b"kept");
}

#[test]
fn decrypt_extracts_only_selected_files() {
    let workspace = Workspace::new("selection");
    workspace.archive(
        "Game.rgssad",
        &[
            (r"Data\Éclair", "one"),
            (r"Data\Other", "two"),
            (r"..\escaped", "bad"),
            (r"Data\ΟΔΟΣ", "sigma"),
        ],
    );

    // Case and separator are ignored, and entries nobody asked for don't matter.
    workspace.ok(&["decrypt", "-o", "out", "-d", r"data\éclair"]);
    assert_eq!(workspace.read("out/Data/Éclair"), b"one");
    assert!(!workspace.exists("out/Data/Other"));

    // A final `Σ` has its own lowercase form, which must not matter.
    workspace.ok(&["decrypt", "-o", "out", "-d", "data/οδοσ"]);
    assert_eq!(workspace.read("out/Data/ΟΔΟΣ"), b"sigma");

    workspace.fails(
        &["decrypt", "-o", "out", "-d", "Data/Other:Data/Missing"],
        "Data/Missing was not found",
    );
    assert_eq!(workspace.read("out/Data/Other"), b"two");

    workspace.fails(&["decrypt", "-o", "out", "-d", "../escaped"], "escaped");
    workspace.fails(&["decrypt", "-o", "never", "-d", "Data/Other:"], "a value is required");
    assert!(!workspace.exists("never"));
}

/// A file that grows while it is packed, so it holds more than the size it was listed with.
#[cfg(target_os = "linux")]
#[test]
fn encrypt_names_the_source_file_that_changed() {
    use std::{
        fs::OpenOptions,
        io::Write,
        sync::atomic::{AtomicBool, Ordering},
    };

    let workspace = Workspace::new("changed_source");
    // Packed first, so the file below has time to grow between being listed and being read.
    workspace.write("Data/a_large", &vec![0; 16 << 20]);
    workspace.write("Data/changing", b"");
    let path = workspace.path("Data/changing");
    let stop = AtomicBool::new(false);

    // Appends until the executable has finished, so the file is always longer than it was when it was listed.
    let output = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            while !stop.load(Ordering::Relaxed) {
                file.write_all(b"x").unwrap();
            }
        });
        let output = workspace.run(&["encrypt", "-e", "xp"]);
        stop.store(true, Ordering::Relaxed);
        output
    });

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("Data/changing changed size"), "{stderr}");
    assert!(!workspace.exists("Game.rgssad"));
}

/// Unix only: the file is sparse there, while Windows would allocate all of it.
#[cfg(unix)]
#[test]
fn exceeding_the_format_limit_keeps_the_old_archive() {
    let workspace = Workspace::new("too_large");
    create_dir_all(workspace.path("Data")).unwrap();
    std::fs::File::create(workspace.path("Data/huge"))
        .unwrap()
        .set_len(1 << 32)
        .unwrap();
    workspace.write("Game.rgssad", b"old");

    let output = workspace.run(&["encrypt", "-e", "xp", "--overwrite"]);

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("too large"));
    assert_eq!(workspace.read("Game.rgssad"), b"old");
}

#[test]
fn encrypt_refuses_a_missing_input_or_nothing_to_pack() {
    let workspace = Workspace::new("nothing_to_pack");
    workspace.fails(&["encrypt", "-i", "missing", "-e", "xp"], "does not exist");

    // Neither standard folder is there, so there is nothing to pack, and no archive is written.
    workspace.write("game/Audio/a.ogg", b"audio");
    workspace.fails(&["encrypt", "-i", "game", "-e", "xp"], "No valid directories");
    assert!(!workspace.exists("game/Game.rgssad"));
}

#[test]
fn encrypt_fails_when_the_archive_path_is_a_folder() {
    let workspace = Workspace::new("archive_is_folder");
    workspace.write("game/Data/d.rxdata", b"data");
    create_dir_all(workspace.path("out/Game.rgssad")).unwrap();

    // An existing folder given as output is packed into, so the archive path is `out/Game.rgssad`, which is a folder.
    workspace.fails(
        &["encrypt", "-i", "game", "-e", "xp", "-o", "out", "--overwrite"],
        "Failed to write",
    );
    // The folder is still there, and nothing was left in it.
    assert!(workspace.path("out/Game.rgssad").read_dir().unwrap().next().is_none());
}

#[test]
fn decrypt_refuses_a_file_that_is_not_an_archive() {
    let workspace = Workspace::new("not_archive");
    workspace.write("notes.txt", b"text");

    workspace.fails(&["decrypt", "-i", "notes.txt", "-o", "out"], "neither an .rgss archive");
    assert!(!workspace.exists("out"));
}

#[test]
fn decrypt_warns_per_entry_when_the_output_folder_is_blocked() {
    let workspace = Workspace::new("blocked_output");
    workspace.archive("Game.rgssad", &[("a", "one"), ("b", "two")]);
    // A file where the output folder should be: each entry fails on its own, and every one is still tried.
    workspace.write("blocked", b"file");

    let stderr = workspace.fails(&["decrypt", "-i", "Game.rgssad", "-o", "blocked"], "Some entries");
    assert_eq!(stderr.matches("as it can't be written").count(), 2, "{stderr}");
    assert_eq!(workspace.read("blocked"), b"file");
}

#[test]
fn decrypt_removes_a_file_cut_short_while_extracting() {
    let workspace = Workspace::new("cut_short");
    workspace.archive("Game.rgssad", &[("kept", "fine"), ("last", "truncated payload")]);
    let archive = workspace.read("Game.rgssad");
    workspace.write("Game.rgssad", &archive[..archive.len() - 2]);

    let stderr = workspace.fails(&["decrypt", "-i", "Game.rgssad", "-o", "out"], "Failed to read");
    assert!(stderr.contains("extracting it"), "{stderr}");
    assert!(!workspace.exists("out/last"));
    assert_eq!(workspace.read("out/kept"), b"fine");

    // With `--overwrite`, the file already there survives.
    workspace.write("out/last", b"old");
    workspace.fails(
        &["decrypt", "-i", "Game.rgssad", "-o", "out", "--overwrite"],
        "Failed to read",
    );
    assert_eq!(workspace.read("out/last"), b"old");
    assert_eq!(std::fs::read_dir(workspace.path("out")).unwrap().count(), 2);
}

#[cfg(unix)]
#[test]
fn encrypt_rejects_names_that_are_not_unicode() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let workspace = Workspace::new("not_unicode");
    create_dir_all(workspace.path("game/Data")).unwrap();
    let name = workspace.path("game/Data").join(OsStr::from_bytes(b"bad\xff.txt"));
    write(name, b"bad").unwrap();

    workspace.fails(&["encrypt", "-i", "game", "-e", "xp"], "not valid Unicode");
}

/// Two different files whose paths differ only in case can't both be stored, as Windows would extract only one.
#[cfg(unix)]
#[test]
fn encrypt_rejects_files_that_differ_only_in_case() {
    let workspace = Workspace::new("case_twins");
    workspace.write("game/Graphics/Pictures/a.png", b"one");
    workspace.write("game/Graphics/pictures/a.png", b"two");

    workspace.fails(&["encrypt", "-i", "game", "-e", "xp"], "only in case");
}
