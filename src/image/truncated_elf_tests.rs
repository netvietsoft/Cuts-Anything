use super::*;

/// An AArch64 ELF64 shared object whose R+X LOAD at 0 declares 0x1000 bytes
/// and whose second (R+W) LOAD sits at file offset 0x2000, while the file
/// itself holds only `present` bytes. The section table is past the end of
/// the file as well.
fn elf_of_length(present: usize, name: &str) -> Image {
    let mut bytes = vec![0_u8; present];
    let mut put = |at: usize, value: &[u8]| {
        if at + value.len() <= bytes.len() {
            bytes[at..at + value.len()].copy_from_slice(value);
        }
    };
    put(0, b"\x7fELF\x02\x01\x01");
    put(16, &3_u16.to_le_bytes()); // ET_DYN
    put(18, &183_u16.to_le_bytes()); // EM_AARCH64
    put(20, &1_u32.to_le_bytes());
    put(24, &0x100_u64.to_le_bytes());
    put(32, &64_u64.to_le_bytes());
    put(40, &0x5000_u64.to_le_bytes()); // e_shoff, beyond a short file
    put(52, &64_u16.to_le_bytes());
    put(54, &56_u16.to_le_bytes());
    put(56, &2_u16.to_le_bytes());
    put(58, &64_u16.to_le_bytes());
    put(60, &3_u16.to_le_bytes());
    put(62, &2_u16.to_le_bytes());
    for (index, (flags, offset, address, file_size, memory_size)) in [
        (5_u32, 0_u64, 0_u64, 0x1000_u64, 0x1000_u64),
        (6, 0x2000, 0x3000, 0x100, 0x200),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 64 + index * 56;
        put(at, &1_u32.to_le_bytes());
        put(at + 4, &flags.to_le_bytes());
        for (field, value) in [offset, address, address, file_size, memory_size, 0x1000]
            .into_iter()
            .enumerate()
        {
            put(at + 8 + field * 8, &value.to_le_bytes());
        }
    }
    // Code the first segment would map: a RET at 0x100.
    put(0x100, &0xd65f_03c0_u32.to_le_bytes());
    let path = std::env::temp_dir().join(format!(
        "cuts-truncated-elf-{}-{name}.so",
        std::process::id()
    ));
    std::fs::write(&path, &bytes).unwrap();
    let image = Image::open(&path);
    let _ = std::fs::remove_file(&path);
    image.unwrap_or_else(|error| panic!("{name}: {error:#}"))
}

#[test]
fn a_truncated_elf_keeps_the_bytes_it_has_and_says_so() {
    let image = elf_of_length(0x400, "short");
    // The first LOAD is cut to the 0x400 bytes present and maps nothing
    // beyond them; the second starts past the end of the file and is dropped.
    let [segment] = image.info.segments.as_slice() else {
        panic!("{:?}", image.info.segments);
    };
    assert_eq!(
        (segment.address, segment.file_size, segment.memory_size),
        (0, 0x400, 0x400)
    );
    assert!(segment.executable);
    let notes: Vec<_> = image
        .open_warnings
        .iter()
        .filter(|warning| warning.contains("looks truncated"))
        .collect();
    assert_eq!(notes.len(), 2, "{:?}", image.open_warnings);
    assert!(notes[0].contains("LOAD segment 0") && notes[0].contains("1024 of 4096"));
    assert!(notes[1].contains("LOAD segment 1") && notes[1].contains("0 of 256"));
    // The code that is there can be read, and nothing past the cut.
    let code = image.read_code(0x100, 4).unwrap();
    assert_eq!(
        u32::from_le_bytes(code[..4].try_into().unwrap()),
        0xd65f_03c0
    );
    assert!(
        image
            .read_code(0x400, 4)
            .map_or(true, |bytes| bytes.is_empty())
    );
}

#[test]
fn an_intact_elf_reports_no_truncation() {
    // Enough bytes for both segments: 0x2000 + 0x100.
    let image = elf_of_length(0x2100, "whole");
    assert_eq!(image.info.segments.len(), 2);
    assert!(
        image
            .open_warnings
            .iter()
            .all(|warning| !warning.contains("truncated")),
        "{:?}",
        image.open_warnings
    );
}
