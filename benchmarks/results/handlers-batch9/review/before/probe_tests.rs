//! Scratch only: the review's byte patterns and table shapes run on the code
//! as it was at int8 43a847d, before the fixes. Prints one line per probe.

use std::collections::BTreeMap;

use super::{
    handler_fixtures::{self as fixtures, Fixture},
    handler_flow::{Value, explore},
    handler_kind::{Lookup, identify},
};
use crate::{
    analysis::{Limits, analyze_function},
    image::Image,
    pe_metadata::{PeExport, PeImportIndex, PeImportTable, PeImportTarget, PeString},
};

fn run(code: &[u8]) -> String {
    let code = code.to_vec();
    let result = std::panic::catch_unwind(move || {
        explore(0x1000, Some(0x1000 + code.len() as u64), |rva, length| {
            let at = rva.checked_sub(0x1000)? as usize;
            Some((0x400 + at as u64, code.get(at..at + length as usize)?))
        })
        .map(|explored| {
            explored
                .paths
                .iter()
                .map(|path| {
                    format!(
                        "{:?} after {} transfers, last arguments {:?}",
                        path.exit,
                        path.transfers.len(),
                        path.transfers.last().map(|t| t.arguments[3] == Value::Arg(3))
                    )
                })
                .collect::<Vec<_>>()
        })
    });
    match result {
        Ok(Ok(paths)) => format!("accepted: {paths:?}"),
        Ok(Err(reason)) => format!("refused: {reason}"),
        Err(_) => "PANICKED".to_owned(),
    }
}

struct Loaded {
    base: u64,
    code: Vec<(u64, u64, Vec<u8>)>,
    data: Vec<(u64, u64, Vec<u8>)>,
    strings: BTreeMap<u64, Vec<u8>>,
    rows: BTreeMap<u64, u64>,
    writable: Vec<(u64, u64)>,
    imports: PeImportIndex,
    exports: BTreeMap<u64, PeExport>,
    module: Option<PeString>,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn load(fixture: &Fixture) -> Loaded {
    let chunks = |rows: &[fixtures::Bytes]| {
        rows.iter()
            .map(|row| (row.rva, row.file_offset, unhex(row.hex)))
            .collect()
    };
    let mut strings = BTreeMap::new();
    let mut imports = PeImportIndex::new();
    for row in fixture.imports {
        strings.insert(row.name_file_offset, row.name.as_bytes().to_vec());
        strings.insert(row.library_file_offset, row.library.as_bytes().to_vec());
        let slot = fixture.image_base + row.slot_rva;
        imports.insert(
            slot,
            PeImportTarget {
                slot_address: slot,
                iat_file_offset: row.slot_file_offset,
                descriptor_file_offset: row.descriptor_file_offset,
                lookup_file_offset: row.lookup_file_offset,
                library: PeString {
                    text: row.library.to_owned(),
                    file_offset: row.library_file_offset,
                },
                name: Some(PeString {
                    text: row.name.to_owned(),
                    file_offset: row.name_file_offset,
                }),
                ordinal: None,
                table: PeImportTable::Ordinary,
            },
        );
    }
    let mut exports = BTreeMap::new();
    for row in fixture.exports {
        strings.insert(row.name_file_offset, row.name.as_bytes().to_vec());
        exports.insert(
            row.rva,
            PeExport {
                directory_file_offset: row.directory_file_offset,
                ordinal: row.ordinal,
                address_table_file_offset: row.address_table_file_offset,
                name_pointer_file_offset: Some(row.name_pointer_file_offset),
                name_ordinal_file_offset: Some(row.name_ordinal_file_offset),
                name: Some(PeString {
                    text: row.name.to_owned(),
                    file_offset: row.name_file_offset,
                }),
                target_rva: row.rva as u32,
                target_file_offset: Some(row.target_file_offset),
                forwarder: None,
            },
        );
    }
    let module = fixture.module.map(|(text, file_offset)| {
        strings.insert(file_offset, text.as_bytes().to_vec());
        PeString {
            text: text.to_owned(),
            file_offset,
        }
    });
    Loaded {
        base: fixture.image_base,
        code: chunks(fixture.code),
        data: chunks(fixture.data),
        strings,
        rows: fixture.unwind_rows.iter().copied().collect(),
        writable: fixture.writable.to_vec(),
        imports,
        exports,
        module,
    }
}

fn written(code: &[(u64, &[u8])]) -> Loaded {
    let mut bytes = vec![0xcc_u8; 0x400];
    for (rva, body) in code {
        let at = (*rva - 0x1000) as usize;
        bytes[at..at + body.len()].copy_from_slice(body);
    }
    Loaded {
        base: 0x1_4000_0000,
        code: vec![(0x1000, 0x400, bytes)],
        data: Vec::new(),
        strings: BTreeMap::new(),
        rows: BTreeMap::new(),
        writable: vec![(0x3000, 0x1000)],
        imports: PeImportIndex::new(),
        exports: BTreeMap::new(),
        module: None,
    }
}

fn slice(chunks: &[(u64, u64, Vec<u8>)], rva: u64, length: u64) -> Option<(u64, &[u8])> {
    chunks.iter().find_map(|(start, offset, bytes)| {
        let from = rva.checked_sub(*start)?;
        let to = from.checked_add(length)?;
        Some((offset + from, bytes.get(from as usize..to as usize)?))
    })
}

fn identify_in(image: &Loaded, rva: u64) -> String {
    let read_code = |rva, length| slice(&image.code, rva, length);
    let read_data = |rva, length| slice(&image.data, rva, length);
    let read_file = |offset: u64, length: u64| {
        let bytes = image.strings.get(&offset)?;
        Some((0, bytes.get(..length as usize)?))
    };
    let unwind_end = |rva: u64| image.rows.get(&rva).copied();
    let writable = |rva: u64, size: u64| {
        image
            .writable
            .iter()
            .any(|(start, length)| rva >= *start && rva + size <= start + length)
    };
    match identify(
        rva,
        &Lookup {
            base: image.base,
            read_code: &read_code,
            read_data: &read_data,
            read_file: &read_file,
            unwind_end: &unwind_end,
            writable: &writable,
            imports: &image.imports,
            exports: &image.exports,
            module: image.module.as_ref(),
        },
    ) {
        Ok(found) => format!(
            "accepted as {} {:?} {:?}",
            found.kind.as_str(),
            found.cookie,
            found
                .name
                .as_ref()
                .map(|name| format!("{} {}!{}", name.source, name.library, name.name))
        ),
        Err(reason) => format!("refused: {reason}"),
    }
}

fn patch(image: &mut Loaded, rva: u64, bytes: &[u8]) {
    let (start, _, code) = image
        .code
        .iter_mut()
        .find(|(start, _, code)| (*start..*start + code.len() as u64).contains(&rva))
        .unwrap();
    let at = (rva - *start) as usize;
    code[at..at + bytes.len()].copy_from_slice(bytes);
}

#[test]
#[ignore = "scratch probe of the code before the review fixes"]
fn review_patterns_before_the_fixes() {
    // Finding 2.
    println!(
        "F2 frame displacement i64::MIN: {}",
        run(&[
            0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x48, 0x01, 0xe0, 0x48, 0x89, 0x08, 0xc3
        ])
    );
    // The same with a tracked frame slot in the way: mov [rsp+8],rcx first.
    println!(
        "F2 frame displacement i64::MIN after a store to a home slot: {}",
        run(&[
            0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x48, 0x01,
            0xe0, 0x48, 0x89, 0x08, 0xc3
        ])
    );
    // Finding 5.
    println!(
        "F5 push ax: {}",
        run(&[
            0x49, 0x89, 0xe2, 0x66, 0x50, 0x49, 0x89, 0x42, 0x08, 0xb8, 1, 0, 0, 0, 0x48, 0x83,
            0xc4, 0x08, 0xc3
        ])
    );
    // Finding 10.
    println!(
        "F10 mov ds,ax: {}",
        run(&[0x8e, 0xd8, 0xb8, 1, 0, 0, 0, 0xc3])
    );
    println!(
        "F10 mov cr0,rax: {}",
        run(&[0x0f, 0x22, 0xc0, 0xb8, 1, 0, 0, 0, 0xc3])
    );
    // Finding 6, the explorer's part: a slot below the stack pointer read
    // back after a call. `Some(true)`: the model still says it is R9.
    println!(
        "F6 slot below the stack pointer across a call: {}",
        run(&[
            0x48, 0x83, 0xec, 0x28, 0x4c, 0x89, 0x4c, 0x24, 0xf0, 0xe8, 0xf2, 0x0f, 0x00, 0x00,
            0x4c, 0x8b, 0x4c, 0x24, 0xf0, 0x48, 0x83, 0xc4, 0x28, 0xe9, 0xe4, 0x1f, 0x00, 0x00,
        ])
    );
    println!(
        "F6 call with no home space: {}",
        run(&[0xe8, 0, 0x10, 0, 0, 0xc3])
    );
    // Finding 3.
    let handler: &[u8] = &[
        0x48, 0x83, 0xec, 0x28, 0xe8, 0x17, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x48,
        0x83, 0xc4, 0x28, 0xc3,
    ];
    let check: &[u8] = &[
        0x48, 0x3b, 0x0d, 0xd9, 0x1f, 0x00, 0x00, 0x75, 0x01, 0xc3, 0xe9, 0x11, 0x00, 0x00, 0x00,
    ];
    let image = written(&[(0x1000, handler), (0x1020, check), (0x1040, &[0x33, 0xc0, 0xc3])]);
    println!(
        "F3 cookie check whose failure arm returns: {}",
        identify_in(&image, 0x1000)
    );
    // Finding 6: __GSHandlerCheckCommon changed to overwrite RDI.
    let mut image = load(&fixtures::SHELL32);
    patch(&mut image, 0x1f3267, &[0x48, 0x8b, 0xf9]);
    println!(
        "F6 common routine that overwrites RDI, under __GSHandlerCheck_SEH: {}",
        identify_in(&image, 0x5d62a4)
    );
    // Finding 4: the image names itself msvcrt.dll and exports a routine as
    // __CxxFrameHandler3.
    let mut image = load(&fixtures::NTDLL);
    image.module.as_mut().unwrap().text = "msvcrt.dll".to_owned();
    image.strings.insert(
        image.module.as_ref().unwrap().file_offset,
        b"msvcrt.dll".to_vec(),
    );
    let export = image.exports.get_mut(&0x124b00).unwrap();
    export.name.as_mut().unwrap().text = "__CxxFrameHandler3".to_owned();
    let offset = export.name.as_ref().unwrap().file_offset;
    image.strings.insert(offset, b"__CxxFrameHandler3".to_vec());
    println!(
        "F4 self-named msvcrt.dll exporting __CxxFrameHandler3: {}",
        identify_in(&image, 0x124b00)
    );

    // Findings 7, 8, 9: the fixture images of the fixed tree.
    let directory = std::path::PathBuf::from(std::env::var("ZWORD_EH_FIXTURE_DIR").unwrap());
    let limits = Limits {
        max_instructions: 64,
        max_blocks: 16,
    };
    for (file, entries) in [
        (
            "base.pe",
            &[
                (0x1f2060_u64, "F7 unwind RVA zero"),
                (0x1f2068, "F7 unwind RVA unaligned"),
                (0x1f2070, "F7 unwind record in writable data"),
                (0x1f2001, "F7 entry inside a cookie-check owner"),
                (0x1f2011, "F7 entry inside an owner with an __except row"),
                (0x1f2080, "F7 chained fragment of a cookie-check owner"),
                (0x1f2078, "F7 chained fragment of an owner with an __except row"),
                (0x1f2088, "F7 continue-search handler"),
                (0x1f20b0, "F8 __finally callback inside its owner"),
                (0x1f20e8, "F8 __finally callback that is a chained fragment of its owner"),
                (0x1f20d0, "F9 handler in writable code"),
                (0x1f20e0, "F9 relocation over the handler"),
                (0x1f20d8, "F9 relocation over the C scope table"),
            ][..],
        ),
        ("destructor.pe", &[(0x350be0, "F8 FH4 destructor record inside its owner")]),
        ("veneer.pe", &[(0x350be0, "F8 veneer that jumps into its owner")]),
    ] {
        let image = Image::open(&directory.join(file)).unwrap();
        for (entry, what) in entries {
            let graph = analyze_function(&image, 0x1_8000_0000 + entry, limits).unwrap();
            println!("{what}: {:?} {:?}", graph.status, graph.warnings);
        }
    }

    // Finding 1, last: it does not come back.
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut code = [0x48, 0x01, 0xc0].repeat(60);
        code.push(0xc3);
        let _ = send.send(run(&code));
    });
    match receive.recv_timeout(std::time::Duration::from_secs(60)) {
        Ok(result) => println!("F1 sixty add rax,rax: {result}"),
        Err(_) => println!("F1 sixty add rax,rax: NO RESULT AFTER 60 SECONDS"),
    }
}
