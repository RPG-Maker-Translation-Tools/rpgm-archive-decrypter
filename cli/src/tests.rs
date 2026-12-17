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
