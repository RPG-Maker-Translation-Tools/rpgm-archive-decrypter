use anyhow::{Context, Result, bail};
use clap::{
    Parser, Subcommand, ValueEnum,
    builder::{NonEmptyStringValueParser, PossibleValuesParser},
};
use encoding_rs::Encoding;
use rpgmad_lib::{ArchiveEntry, Engine, EntrySource, archive_size, decrypt_seek_alloc, encrypt};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    ffi::OsStr,
    fs::{File, OpenOptions, create_dir_all, read_dir, remove_file, rename},
    io::{self, ErrorKind, Read, Write},
    path::{Component, Path, PathBuf, absolute},
    process,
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

/// `path` in lowercase, for matching without case. Unlike [`str::to_lowercase`], a `Σ` lowers the same wherever it is.
fn fold_case(path: &str) -> String {
    let mut folded = String::with_capacity(path.len());
    folded.extend(path.chars().flat_map(char::to_lowercase));
    folded
}

/// `path` made absolute, without `..`, and in lowercase. Equal results are taken for one file, which guards the archive
/// from being overwritten by its own entry, and the old one from being packed into the new one.
fn archive_spelling(path: &Path) -> io::Result<String> {
    let mut clean = PathBuf::new();
    for part in absolute(path)?.components() {
        if part == Component::ParentDir {
            clean.pop();
        } else {
            clean.push(part);
        }
    }

    Ok(fold_case(&clean.to_string_lossy()))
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

/// A file being written. One that replaces a file is built beside it, so that a failure leaves the old one untouched.
struct Output {
    file: File,
    path: PathBuf,
    /// What `path` is renamed to once complete.
    target: Option<PathBuf>,
}

impl Output {
    fn create(file_path: &Path) -> io::Result<Self> {
        // Anything but a regular file, such as a device, can only be written directly.
        if !file_path.is_file() {
            return Ok(Self {
                file: File::create(file_path)?,
                path: file_path.to_path_buf(),
                target: None,
            });
        }

        // Renaming would replace even a read-only file, so ask for write access first.
        let permissions = OpenOptions::new()
            .write(true)
            .open(file_path)?
            .metadata()?
            .permissions();
        // Short, as a suffix on the target's own name could exceed the length limit.
        let path = file_path.with_file_name(format!(".rpgmad-{}.tmp", process::id()));
        let file = File::create_new(&path)?;
        let output = Self {
            file,
            path,
            target: Some(file_path.to_path_buf()),
        };
        output.file.set_permissions(permissions)?;

        Ok(output)
    }

    /// Puts the file in place if it was `written` in full, and removes it otherwise.
    fn finish<E: From<io::Error>>(self, written: Result<(), E>) -> Result<(), E> {
        drop(self.file);
        let result = written.and_then(|()| match &self.target {
            Some(target) => Ok(rename(&self.path, target)?),
            None => Ok(()),
        });

        if result.is_err() {
            let _ = remove_file(&self.path);
        }

        result
    }
}

/// Opens the file an entry is extracted to, creating its folder. `last_dir` is the folder created last. Returns `None`
/// if the file already exists and `overwrite` is off.
fn create_output(
    file_path: &Path,
    input_archive: &str,
    last_dir: &mut Option<PathBuf>,
    overwrite: bool,
) -> io::Result<Option<Output>> {
    // Entries come folder by folder, so creating each parent once is enough.
    if let Some(parent) = file_path.parent()
        && last_dir.as_deref() != Some(parent)
    {
        create_dir_all(parent)?;
        *last_dir = Some(parent.to_path_buf());
    }

    // Intentionally not handled:
    // - No atomic replaces. A run takes seconds.
    // - A broken link at `file_path` is written through without `overwrite`, because why the fuck would there be a link at all
    match File::create_new(file_path) {
        Ok(file) => Ok(Some(Output {
            file,
            path: file_path.to_path_buf(),
            target: None,
        })),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            // Only an existing file can be the archive.
            if archive_spelling(file_path)? == input_archive {
                return Err(io::Error::other("it would overwrite the archive itself"));
            }
            if !overwrite && file_path.is_file() {
                return Ok(None);
            }

            Output::create(file_path).map(Some)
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

    // Path::new is free, so the eager unwrap_or costs nothing.
    let output_path = output_path.unwrap_or_else(|| {
        if input_path.is_file() {
            // A bare file name has an empty parent, not a usable directory.
            input_path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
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
    let input_spelling = archive_spelling(&input_path).with_context(read_error)?;
    // Names match without case, as on Windows, and `\` works as a separator.
    // The value is the name as typed, and whether any entry matched: several can, as archive names may differ only in
    // case.
    let mut wanted_files: HashMap<String, (String, bool)> = wanted_files
        .into_iter()
        .map(|file| (fold_case(&file.replace('\\', "/")), (file, false)))
        .collect();
    let selecting = !wanted_files.is_empty();
    let mut written_paths: HashSet<String> = HashSet::new();
    let mut skipped: usize = 0;
    let mut unwritable: usize = 0;
    let mut existing: usize = 0;
    let mut last_dir: Option<PathBuf> = None;
    let mut copy_buf = vec![0u8; 1 << 16];

    decrypt_seek_alloc(&mut archive_file, |entry_path, _size, payload| {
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
            found.1 = true;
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

        let output_file_path = output_path.join(&path);

        // The entry name comes from the archive, so it's escaped to keep control characters off the terminal.
        let mut output = match create_output(&output_file_path, &input_spelling, &mut last_dir, overwrite) {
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

        // Copy straight from the archive: one reused buffer avoids allocating per entry.
        let copied = (|| -> io::Result<()> {
            loop {
                let count = payload.read(&mut copy_buf)?;
                if count == 0 {
                    return Ok(());
                }
                output.file.write_all(&copy_buf[..count])?;
            }
        })();
        if let Err(error) = output.finish(copied) {
            eprintln!("Warning: skipped {path:?}, as extracting it failed: {error}");
            unwritable += 1;
        }

        Ok(())
    })
    .with_context(read_error)?;

    for (missing, _) in wanted_files.values().filter(|(_, found)| !found) {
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

    if wanted_files.values().any(|(_, found)| !found) {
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

/// Lists files in `encrypt_dirs` (under `input_path`) to store in an archive. Each directory comes with whether it
/// must exist.
fn collect_files<'a>(
    input_path: &Path,
    encrypt_dirs: impl Iterator<Item = (&'a String, bool)>,
    encoding: &'static Encoding,
) -> Result<Vec<ArchiveFile>> {
    let mut files: Vec<ArchiveFile> = Vec::with_capacity(128);
    // Lowercased archive path to its index in `files`.
    let mut added_paths: HashMap<String, usize> = HashMap::new();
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

        // Links are intentionally not followed, because why the fuck would they be here
        for entry in WalkDir::new(&subdir).sort_by_file_name() {
            let entry = entry?;

            if !entry.file_type().is_file() {
                continue;
            }

            let path = entry.path();

            let relative_path = path.strip_prefix(input_path)?;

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

            // The same file can be reached through two listed folders, e.g. `graphics` and `Graphics/Pictures`. Two files
            // differing only in case can't both be stored: Windows, where games run, can hold just one of them.
            match added_paths.entry(fold_case(&archive_path)) {
                Entry::Occupied(added) => {
                    let first = &files[*added.get()].disk_path;
                    if first != path {
                        bail!(
                            "{} and {} differ only in case. Rename one, or spell the listed folders alike.",
                            first.display(),
                            path.display()
                        );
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

    let mut files = collect_files(input_path, encrypt_dirs, encoding)?;

    // The old archive must not be packed into the new one. Only namesakes are compared in full.
    let old_archive =
        archive_spelling(&output_file).with_context(|| format!("Failed to write {}", output_file.display()))?;
    let old_name = output_file.file_name().map(|name| fold_case(&name.to_string_lossy()));
    files.retain(|file| {
        file.disk_path
            .file_name()
            .map(|name| fold_case(&name.to_string_lossy()))
            != old_name
            || !archive_spelling(&file.disk_path).is_ok_and(|path| path == old_archive)
    });

    if files.is_empty() {
        bail!("No valid directories found (Data, Graphics). Nothing to encrypt.");
    }

    let encrypt_error = || format!("Failed to encrypt into {}", output_file.display());

    // Fail on the format's limits before touching the disk.
    archive_size(
        engine.library_engine(),
        files.iter().map(|file| (file.archive_path.len(), file.size)),
    )
    .with_context(encrypt_error)?;

    if let Some(parent) = output_file.parent() {
        create_dir_all(parent).with_context(|| format!("Failed to create {}", parent.display()))?;
    }

    let write_error = || format!("Failed to write {}", output_file.display());
    let mut output = Output::create(&output_file).with_context(write_error)?;
    let written = encrypt(&files, engine.library_engine(), &mut output.file).with_context(encrypt_error);
    output.finish(written).with_context(write_error)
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
mod tests;
