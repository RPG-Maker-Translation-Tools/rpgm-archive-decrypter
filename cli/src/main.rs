use anyhow::{Context, Result, bail};
use clap::{
    Parser, Subcommand, ValueEnum,
    builder::{NonEmptyStringValueParser, PossibleValuesParser},
};
use encoding_rs::Encoding;
use rpgmad_lib::{ArchiveEntry, Engine, EntrySource, archive_size, decrypt_alloc, encrypt};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    ffi::OsStr,
    fs::{File, create_dir_all, read_dir, remove_file},
    io::{self, BufReader, BufWriter, ErrorKind, Read, copy},
    path::{Component, Path, PathBuf},
    time::Instant,
};
use walkdir::WalkDir;

const STANDARD_ENCRYPT_DIRS: &[&str] = &["audio", "data", "fonts", "graphics"];

#[derive(Debug, Parser)]
#[command(
    about = "A tool to extract encrypted .rgss RPG Maker archives and encrypt RPG Maker assets back to archives.",
    version
)]
struct Cli {
    /// Subcommand: encrypt or decrypt
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Decrypt an .rgss archive
    Decrypt {
        /// Path to the .rgss file or directory containing it.
        #[arg(
            short,
            long,
            value_name = "INPUT_PATH",
            default_value = "./",
            hide_default_value = true
        )]
        input_path: PathBuf,

        /// Output directory (created if missing). Defaults to the archive's directory.
        #[arg(short, long, value_name = "OUTPUT_PATH")]
        output_path: Option<PathBuf>,

        /// Files to decrypt, colon-delimited, e.g. "Data/Actors.rvdata2:Graphics/Animations/Animation1.png". Both `/` and `\` work.
        #[arg(
            short,
            long,
            value_name = "FILENAMES",
            value_delimiter = ':',
            value_parser = NonEmptyStringValueParser::new()
        )]
        decrypt_files: Vec<String>,

        /// File name encoding in the archive. Entries invalid in it are skipped with a warning; try `shift_jis` for non-ASCII names.
        #[arg(long, value_name = "ENCODING", default_value = "utf-8", value_parser = parse_encoding)]
        encoding: &'static Encoding,

        /// Replace files that already exist. Without it, existing files are skipped.
        #[arg(long, visible_alias = "force")]
        overwrite: bool,
    },

    /// Encrypt RPG Maker Data/Graphics assets to an archive
    Encrypt {
        /// Path to directory containing Data/Graphics directories
        #[arg(
            short,
            long,
            value_name = "INPUT_PATH",
            default_value = "./",
            hide_default_value = true
        )]
        input_path: PathBuf,

        /// Output .rgss file, or an existing directory to write `Game.<ext>` into. Defaults to `input_path`.
        #[arg(short, long, value_name = "OUTPUT_PATH")]
        output_path: Option<PathBuf>,

        /// Engine, which selects the archive format.
        #[arg(short, long, value_name = "ENGINE")]
        engine: EngineArg,

        /// Directories to encrypt, separated by comma.
        #[arg(short = 'E', long, value_name = "ENCRYPT_DIRS", value_parser = PossibleValuesParser::new(STANDARD_ENCRYPT_DIRS.iter().copied()), value_delimiter = ',', default_value = "data,graphics")]
        encrypt_dirs: Vec<String>,

        /// Extra directories to encrypt, beyond the standard `encrypt_dirs`. Comma-separated.
        // An empty name would pack the whole input folder, so it's rejected.
        #[arg(
            long,
            value_name = "ADDITIONAL_ENCRYPT_DIRS",
            value_delimiter = ',',
            value_parser = NonEmptyStringValueParser::new()
        )]
        additional_encrypt_dirs: Vec<String>,

        /// File name encoding in the archive, e.g. `shift_jis` for Japanese XP/VX games.
        #[arg(long, value_name = "ENCODING", default_value = "utf-8", value_parser = parse_encoding)]
        encoding: &'static Encoding,

        /// Replace the output archive if it already exists.
        #[arg(long, visible_alias = "force")]
        overwrite: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EngineArg {
    Xp,
    Vx,
    Vxace,
}

impl EngineArg {
    const fn archive_name(self) -> &'static str {
        match self {
            Self::Xp => "Game.rgssad",
            Self::Vx => "Game.rgss2a",
            Self::Vxace => "Game.rgss3a",
        }
    }

    const fn library_engine(self) -> Engine {
        match self {
            Self::Xp | Self::Vx => Engine::Older,
            Self::Vxace => Engine::Vxace,
        }
    }
}

/// Any WHATWG encoding label that `encoding_rs` can also encode to (not UTF-16).
fn parse_encoding(label: &str) -> Result<&'static Encoding, String> {
    Encoding::for_label(label.as_bytes())
        .filter(|encoding| encoding.output_encoding() == *encoding)
        .ok_or_else(|| format!("unsupported encoding `{label}`"))
}

/// Whether an entry named `path` can be extracted safely. Archives are untrusted: an absolute or `..` path would write
/// outside the output directory. The library also rejects names Windows can't store, on every platform.
fn is_safe_entry_path(path: &str) -> bool {
    let entry = ArchiveEntry {
        path: path.as_bytes(),
        data: &[],
    };

    entry.path_components().is_some()
}

/// On Windows, `dir` in its `\\?\` form, under which `CON`, `NUL` and the like name ordinary files, not devices.
fn literal_path(dir: &Path) -> Result<PathBuf> {
    if cfg!(windows) {
        dir.canonicalize()
            .with_context(|| format!("Failed to resolve {}", dir.display()))
    } else {
        Ok(dir.to_path_buf())
    }
}

/// `path` in lowercase, for matching without case. Unlike [`str::to_lowercase`], a `Σ` lowers the same wherever it is.
fn fold_case(path: &str) -> String {
    let mut folded = String::with_capacity(path.len());
    folded.extend(path.chars().flat_map(char::to_lowercase));
    folded
}

/// Whether two paths that differ at most in case lead to one file.
#[cfg(unix)]
fn is_same_file(first: &Path, second: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let (first, second) = (first.metadata()?, second.metadata()?);
    Ok(first.dev() == second.dev() && first.ino() == second.ino())
}

/// Windows usually ignores case, but not in case-sensitive directories, nor for every pair `to_lowercase` joins, such
/// as `ß` and `ẞ`. Resolving gives each file its name as stored on disk.
#[cfg(not(unix))]
fn is_same_file(first: &Path, second: &Path) -> io::Result<bool> {
    Ok(first.canonicalize()? == second.canonicalize()?)
}

/// Whether `path` has an RPG Maker archive extension (`rgssad`, `rgss2a`, `rgss3a`). Case is ignored, as on Windows.
fn is_archive(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| Engine::from_extension(ext).is_some())
}

/// Picks the archive in `dir`: the first by name. Warns when there are several.
fn find_archive(dir: &Path) -> Result<PathBuf> {
    let mut archives: Vec<PathBuf> = read_dir(dir)
        .with_context(|| format!("{} is neither an .rgss archive nor a directory.", dir.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| is_archive(path) && path.is_file())
        .collect();

    // read_dir order is unspecified; sort so the same directory always picks the same archive.
    archives.sort();

    if archives.len() > 1 {
        let names: Vec<_> = archives
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| name.to_string_lossy())
            .collect();

        eprintln!(
            "Warning: found multiple archives ({}). To pick another one, pass it to --input-path.",
            names.join(", ")
        );
    }

    archives
        .into_iter()
        .next()
        .context("No .rgss archive found in the directory.")
}

/// Opens the file an entry is extracted to, creating its folder. `last_dir` is the folder created last. Returns `None`
/// if the file already exists and `overwrite` is off.
fn create_output(
    file_path: &Path,
    input_archive: &Path,
    last_dir: &mut Option<PathBuf>,
    overwrite: bool,
) -> io::Result<Option<File>> {
    // Entries come folder by folder, so creating each parent once is enough.
    if let Some(parent) = file_path.parent()
        && last_dir.as_deref() != Some(parent)
    {
        create_dir_all(parent)?;
        *last_dir = Some(parent.to_path_buf());
    }

    match File::create_new(file_path) {
        Ok(file) => Ok(Some(file)),
        // Creating over a file truncates it, which would destroy the archive being read. Only an existing file can be
        // the archive, so new ones skip the costly resolving.
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            if file_path.canonicalize().is_ok_and(|target| target == input_archive) {
                return Err(io::Error::other("it would overwrite the archive itself"));
            }
            if !overwrite && file_path.is_file() {
                return Ok(None);
            }

            File::create(file_path).map(Some)
        }
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_lines)]
fn execute_decrypt(
    mut input_path: PathBuf,
    output_path: Option<PathBuf>,
    wanted_files: Vec<String>,
    encoding: &'static Encoding,
    overwrite: bool,
) -> Result<()> {
    if !input_path.exists() {
        bail!("Input path does not exist.");
    }

    #[allow(clippy::or_fun_call)]
    // Path::new is free, so the eager unwrap_or costs nothing.
    let output_path = output_path.unwrap_or_else(|| {
        if input_path.is_file() {
            // A bare file name has an empty parent, not a usable directory.
            input_path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf()
        } else {
            input_path.clone()
        }
    });

    // A folder may be named like an archive.
    if input_path.is_dir() || !is_archive(&input_path) {
        input_path = find_archive(&input_path)?;
        println!("Using archive: {}", input_path.display());
    }

    let read_error = || format!("Failed to read {}", input_path.display());
    let mut archive_file = File::open(&input_path).with_context(read_error)?;
    // Resolved, so that an entry pointing back at the archive is recognized however its path is spelled.
    let input_archive = input_path.canonicalize().with_context(read_error)?;

    // Names match without case, as on Windows, and `\` works as a separator.
    // The value is whether any entry matched: several can, as archive names may differ only in case.
    let mut wanted_files: HashMap<String, bool> = wanted_files
        .into_iter()
        .map(|file| (fold_case(&file.replace('\\', "/")), false))
        .collect();
    let selecting = !wanted_files.is_empty();
    let mut written_paths: HashSet<String> = HashSet::new();
    let mut skipped: usize = 0;
    let mut unwritable: usize = 0;
    let mut existing: usize = 0;
    let mut last_dir: Option<PathBuf> = None;
    let mut resolved_output: Option<PathBuf> = None;

    decrypt_alloc(&mut archive_file, |entry_path, _size, payload| {
        // Never write a mangled name: it could collide with another entry and overwrite it.
        let Some(decoded) = encoding.decode_without_bom_handling_and_without_replacement(entry_path) else {
            eprintln!(
                "Warning: skipped an entry, its name isn't valid {}: {:?}",
                encoding.name(),
                String::from_utf8_lossy(entry_path)
            );
            skipped += 1;
            return Ok::<(), std::convert::Infallible>(());
        };

        // Archives store backslash paths; forward slashes work on every platform, Windows included.
        let path = decoded.replace('\\', "/");

        if selecting {
            let Some(found) = wanted_files.get_mut(&fold_case(&path)) else {
                return Ok(());
            };
            *found = true;
        }

        if !is_safe_entry_path(&path) {
            eprintln!("Warning: skipped {path:?}, as it has an unsafe path.");
            unwritable += 1;
            return Ok(());
        }

        // Names match without case on every platform, so an entry differing only in case is the same file.
        if !written_paths.insert(fold_case(&path)) {
            eprintln!("Warning: skipped {path:?}, as an earlier entry already has the same name.");
            unwritable += 1;
            return Ok(());
        }

        let resolved = if let Some(dir) = &resolved_output {
            dir
        } else {
            if let Err(error) = create_dir_all(&output_path) {
                eprintln!("Warning: skipped {path:?}, as it can't be written: {error}");
                unwritable += 1;
                return Ok(());
            }
            match literal_path(&output_path) {
                Ok(dir) => resolved_output.insert(dir),
                Err(error) => {
                    eprintln!("Warning: skipped {path:?}, as it can't be written: {error}");
                    unwritable += 1;
                    return Ok(());
                }
            }
        };
        let output_file_path = resolved.join(&path);

        // The entry name comes from the archive, so it's escaped to keep control characters off the terminal.
        let mut output = match create_output(&output_file_path, &input_archive, &mut last_dir, overwrite) {
            Ok(Some(output)) => output,
            Ok(None) => {
                existing += 1;
                return Ok(());
            }
            // One entry that can't be created, e.g. a file where another entry needs a folder, mustn't cost the rest.
            Err(error) => {
                eprintln!("Warning: skipped {path:?}, as it can't be written: {error}");
                unwritable += 1;
                return Ok(());
            }
        };

        // Copy straight from the archive: only one buffer is in memory at a time.
        // `copy` moves 8 KiB at a time on its own, which is much slower for large files.
        let copied = copy(&mut BufReader::with_capacity(1 << 16, payload), &mut output);
        if let Err(error) = copied {
            drop(output);
            let _ = remove_file(&output_file_path);
            eprintln!("Warning: skipped {path:?}, as extracting it failed: {error}");
            unwritable += 1;
        }

        Ok(())
    })
    .with_context(read_error)?;

    for (missing, _) in wanted_files.iter().filter(|(_, found)| !**found) {
        eprintln!("{missing} was not found in the archive.");
    }

    if skipped > 0 {
        eprintln!(
            "Warning: {skipped} entries were skipped because their names aren't valid {}. Run again with a different \
             `--encoding`, e.g. `--encoding shift_jis`.",
            encoding.name()
        );
    }

    if existing > 0 {
        println!("Skipped {existing} existing file(s). Use --overwrite to replace them.");
    }

    if wanted_files.values().any(|found| !found) {
        bail!("Some requested files were not extracted.");
    }

    // With a selection, an undecodable name only matters if it was requested, which is checked above.
    if unwritable > 0 || (!selecting && skipped > 0) {
        bail!("Some entries were not extracted.");
    }

    Ok(())
}

/// A file to store. Its content is read as the archive is written, not up front.
struct ArchiveFile {
    /// Path as stored in the archive, already encoded.
    archive_path: Vec<u8>,
    disk_path: PathBuf,
    size: usize,
}

impl EntrySource for ArchiveFile {
    fn path(&self) -> &[u8] {
        &self.archive_path
    }

    fn size(&self) -> usize {
        self.size
    }

    fn open(&self) -> io::Result<impl rpgmad_lib::io::Read> {
        let file = File::open(&self.disk_path).map_err(|error| name_error("open", &self.disk_path, &error))?;

        Ok(SourceReader {
            file,
            path: &self.disk_path,
            remaining: self.size,
        })
    }
}

/// Puts the file's name into an error, which would otherwise only name the archive.
fn name_error(action: &str, path: &Path, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("Failed to {action} {}: {error}", path.display()))
}

/// Content of a file being stored. The library only knows it as a stream, so failures are named here.
struct SourceReader<'a, R = File> {
    file: R,
    path: &'a Path,
    /// Bytes left of the size the file was listed with.
    remaining: usize,
}

impl<R: Read> Read for SourceReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self
            .file
            .read(buffer)
            .map_err(|error| name_error("read", self.path, &error))?;
        let ended_early = count == 0 && self.remaining != 0 && !buffer.is_empty();

        match self.remaining.checked_sub(count) {
            Some(remaining) if !ended_early => {
                self.remaining = remaining;
                Ok(count)
            }
            _ => Err(io::Error::other(format!(
                "{} changed size while it was being packed.",
                self.path.display()
            ))),
        }
    }
}

/// Lists files in `encrypt_dirs` (under `input_path`) to store in the archive at `output_file`. Each directory comes
/// with whether it must exist.
fn collect_files<'a>(
    input_path: &Path,
    output_file: &Path,
    encrypt_dirs: impl Iterator<Item = (&'a String, bool)>,
    encoding: &'static Encoding,
) -> Result<Vec<ArchiveFile>> {
    let mut files: Vec<ArchiveFile> = Vec::with_capacity(128);
    let mut walked_dirs: HashSet<PathBuf> = HashSet::new();
    // Lowercased archive path to its index in `files`.
    let mut added_paths: HashMap<String, usize> = HashMap::new();
    // Resolved, so that the old archive is recognized however its path is spelled.
    let old_archive = output_file.canonicalize().ok();
    // Walked in this form, so that files named like devices are read as files.
    let literal_input = literal_path(input_path)?;

    for (dir, required) in encrypt_dirs {
        // Standard dir names are capitalized; others are used as typed.
        let mut dir_name = dir.clone();
        if STANDARD_ENCRYPT_DIRS.contains(&dir.as_str()) {
            dir_name[..1].make_ascii_uppercase();
        }

        // `components` drops repeated separators and inner `.`; the filter drops a leading `.`.
        let folder: PathBuf = Path::new(&dir_name)
            .components()
            .filter(|part| *part != Component::CurDir)
            .collect();
        // Empty would pack the whole input directory; `..` or an absolute path would reach outside it.
        if !folder.to_str().is_some_and(is_safe_entry_path) {
            bail!("Directory {dir_name:?} must name a folder inside the input directory.");
        }

        let subdir = input_path.join(&folder);

        if !subdir.is_dir() {
            if required {
                bail!("{} is not a directory.", subdir.display());
            }

            eprintln!("{} is not a directory. It won't be encrypted.", subdir.display());
            continue;
        }

        // Listed twice (e.g. `-E data` and `--additional-encrypt-dirs data`): no need to walk it again.
        if !walked_dirs.insert(folder.clone()) {
            continue;
        }

        // Follow symlinks; otherwise linked assets are skipped silently.
        for entry in WalkDir::new(literal_input.join(&folder))
            .follow_links(true)
            .sort_by_file_name()
        {
            let entry = entry?;

            if !entry.file_type().is_file() {
                continue;
            }

            let path = entry.path();

            // The old archive must not be packed into the new one.
            // Resolving costs system calls per file, so only a symlink or a namesake is resolved.
            if let Some(old_archive) = &old_archive
                && (entry.path_is_symlink() || path.file_name() == old_archive.file_name())
                && path.canonicalize()? == *old_archive
            {
                continue;
            }

            let relative_path = path.strip_prefix(&literal_input)?;

            let relative_path = relative_path
                .to_str()
                .with_context(|| format!("{} is not valid Unicode.", path.display()))?;

            // Outside Windows, `\` can be part of a file name, but in an archive it separates folders. Decryption would
            // also refuse an unsafe path, so don't store one.
            if (!cfg!(windows) && relative_path.contains('\\')) || !is_safe_entry_path(relative_path) {
                bail!(
                    "{} has a name that can't be extracted from an archive. Rename it.",
                    path.display()
                );
            }

            // RPG Maker archives use backslashes.
            let archive_path = relative_path.replace('/', "\\");

            // The same file can be reached through two listed folders, e.g. `graphics` and `Graphics/Pictures`, spelled
            // in different case where the disk ignores it. Two files differing only in case can't both be stored:
            // Windows, where games run, can hold just one of them.
            match added_paths.entry(fold_case(&archive_path)) {
                Entry::Occupied(added) => {
                    if !is_same_file(&files[*added.get()].disk_path, path)? {
                        bail!("{} differs from another file only in case. Rename one.", path.display());
                    }

                    continue;
                }
                Entry::Vacant(slot) => {
                    slot.insert(files.len());
                }
            }

            let (encoded_path, _, unmappable) = encoding.encode(&archive_path);

            // Some characters encode as another one's bytes, e.g. Shift JIS turns `¥` into the `\` separator.
            if unmappable
                || encoding
                    .decode_without_bom_handling_and_without_replacement(&encoded_path)
                    .as_deref()
                    != Some(archive_path.as_str())
            {
                bail!(
                    "{} can't be represented in {}. Pick another `--encoding`.",
                    path.display(),
                    encoding.name()
                );
            }

            // Only the size is needed now; content streams in later.
            let size = usize::try_from(
                entry
                    .metadata()
                    .with_context(|| format!("Failed to read {}", path.display()))?
                    .len(),
            )?;
            files.push(ArchiveFile {
                archive_path: encoded_path.into_owned(),
                disk_path: path.to_path_buf(),
                size,
            });
        }
    }

    reject_file_folder_clashes(&files, &added_paths)?;

    Ok(files)
}

/// A file and a folder can differ only in case too. Checked once all are listed, as either can be walked first.
/// `added_paths` maps each lowercased archive path to its index in `files`.
fn reject_file_folder_clashes(files: &[ArchiveFile], added_paths: &HashMap<String, usize>) -> Result<()> {
    for (key, &index) in added_paths {
        if key
            .match_indices('\\')
            .any(|(end, _)| added_paths.contains_key(&key[..end]))
        {
            bail!(
                "{} is in a folder that differs from a file only in case. Rename one.",
                files[index].disk_path.display()
            );
        }
    }

    Ok(())
}

fn execute_encrypt<'a>(
    input_path: &Path,
    output_path: Option<&Path>,
    engine: EngineArg,
    encrypt_dirs: impl Iterator<Item = (&'a String, bool)>,
    encoding: &'static Encoding,
    overwrite: bool,
) -> Result<()> {
    if !input_path.exists() {
        bail!("Input path does not exist.");
    }

    let archive_name = engine.archive_name();

    let output_file = match output_path {
        Some(path) if !path.is_dir() => path.to_path_buf(),
        Some(path) => path.join(archive_name),
        None => input_path.join(archive_name),
    };

    if output_file.exists() && !overwrite {
        bail!(
            "{} already exists. Pass --overwrite to replace it.",
            output_file.display()
        );
    }

    let files = collect_files(input_path, &output_file, encrypt_dirs, encoding)?;

    if files.is_empty() {
        bail!("No valid directories found (Data, Graphics). Nothing to encrypt.");
    }

    let encrypt_error = || format!("Failed to encrypt into {}", output_file.display());

    // Creating the output empties an existing archive, so check the format's limits first.
    archive_size(
        engine.library_engine(),
        files.iter().map(|file| (file.archive_path.len(), file.size)),
    )
    .with_context(encrypt_error)?;

    if let Some(parent) = output_file.parent() {
        create_dir_all(parent).with_context(|| format!("Failed to create {}", parent.display()))?;
    }

    // shortcut: no temp file. A failed run removes its partial archive, but a killed one can leave it, and then only
    // `--overwrite` replaces it. Upgrade: write to a temp file and rename it into place.
    let write_error = || format!("Failed to write {}", output_file.display());
    let mut writer = BufWriter::new(File::create(&output_file).with_context(write_error)?);
    // Reading a source file can fail here too, so this isn't only a write error. The writer is flushed by the library.
    let result = encrypt(&files, engine.library_engine(), &mut writer).with_context(encrypt_error);
    if result.is_err() {
        drop(writer);
        let _ = remove_file(&output_file);
    }
    result
}

fn main() -> Result<()> {
    let start_time = Instant::now();
    let cli = Cli::parse();

    match cli.command {
        Command::Decrypt {
            input_path,
            output_path,
            decrypt_files,
            encoding,
            overwrite,
        } => execute_decrypt(input_path, output_path, decrypt_files, encoding, overwrite)?,

        Command::Encrypt {
            input_path,
            output_path,
            engine,
            encrypt_dirs,
            additional_encrypt_dirs,
            encoding,
            overwrite,
        } => execute_encrypt(
            &input_path,
            output_path.as_deref(),
            engine,
            // Only the additional directories must exist.
            encrypt_dirs
                .iter()
                .map(|dir| (dir, false))
                .chain(additional_encrypt_dirs.iter().map(|dir| (dir, true))),
            encoding,
            overwrite,
        )?,
    }

    println!("Elapsed: {:.2}s", start_time.elapsed().as_secs_f32());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingRead;

    impl Read for FailingRead {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        }
    }

    #[test]
    fn source_reader_detects_size_changes_and_names_read_errors() {
        let mut buf = [0u8; 4];

        let mut shorter = SourceReader {
            file: b"ab".as_slice(),
            path: Path::new("data.bin"),
            remaining: 3,
        };
        assert_eq!(shorter.read(&mut buf).unwrap(), 2);
        let err = shorter.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        let msg = err.to_string();
        assert!(msg.contains("data.bin"));
        assert!(msg.contains("changed size"));

        let mut longer = SourceReader {
            file: b"abcd".as_slice(),
            path: Path::new("data.bin"),
            remaining: 2,
        };
        let err = longer.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        let msg = err.to_string();
        assert!(msg.contains("data.bin"));
        assert!(msg.contains("changed size"));

        let mut failing = SourceReader {
            file: FailingRead,
            path: Path::new("data.bin"),
            remaining: 4,
        };
        let err = failing.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let msg = err.to_string();
        assert!(msg.contains("data.bin"));
        assert!(msg.contains("denied"));
    }

    #[test]
    fn archive_file_open_names_missing_file() {
        let entry = ArchiveFile {
            archive_path: Vec::new(),
            disk_path: PathBuf::from("nonexistent-rpgmad-test-file.bin"),
            size: 0,
        };
        let err = entry.open().err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            err.to_string()
                .contains("Failed to open nonexistent-rpgmad-test-file.bin:")
        );
    }

    #[test]
    fn reject_file_folder_clashes_detects_case_clash() {
        let files = [
            ArchiveFile {
                archive_path: b"Data\\Sub".to_vec(),
                disk_path: PathBuf::from("Data/Sub"),
                size: 0,
            },
            ArchiveFile {
                archive_path: b"Data\\sub\\file.png".to_vec(),
                disk_path: PathBuf::from("Data/sub/file.png"),
                size: 0,
            },
        ];
        let added_paths = HashMap::from([(String::from("data\\sub"), 0), (String::from("data\\sub\\file.png"), 1)]);
        let err = reject_file_folder_clashes(&files, &added_paths).unwrap_err();
        assert!(
            err.to_string()
                .contains("is in a folder that differs from a file only in case")
        );

        let clean = HashMap::from([(String::from("data\\sub\\file.png"), 1)]);
        reject_file_folder_clashes(&files, &clean).unwrap();
    }
}
