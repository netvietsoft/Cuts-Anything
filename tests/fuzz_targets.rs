//! Keeps the cargo-fuzz targets under `fuzz/` buildable and meaningful on
//! platforms where libFuzzer is unavailable.
//!
//! `fuzz/src/lib.rs` is compiled here as a module. Each fuzz target is a
//! one-line call into it, so running the entry point over the seed corpus
//! exercises everything a target does except libFuzzer's own driver.

#[path = "../fuzz/src/lib.rs"]
mod cuts_fuzz;

use std::{fs, path::Path};

#[test]
fn fuzz_entry_points_accept_their_seed_corpus() {
    for name in cuts_fuzz::target_names() {
        let family = cuts_fuzz::common::checks::family_named(name);
        for seed in (family.seeds)() {
            // `run` panics on an invariant violation, as it does for libFuzzer.
            cuts_fuzz::run(name, &seed.bytes);
            // Inputs a fuzzer starts from: empty, one byte, and a truncation.
            cuts_fuzz::run(name, &[]);
            cuts_fuzz::run(name, &seed.bytes[..1.min(seed.bytes.len())]);
            cuts_fuzz::run(name, &seed.bytes[..seed.bytes.len() / 2]);
        }
    }
}

#[test]
fn boundary_entry_points_accept_their_seed_corpus() {
    for name in cuts_fuzz::boundary_target_names() {
        for (index, seed) in cuts_fuzz::boundary_seeds(name).into_iter().enumerate() {
            eprintln!("{name} seed {index}");
            cuts_fuzz::run_boundary(name, &seed);
        }
    }
}

#[test]
fn every_parser_family_has_a_fuzz_target() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    // Compare with normalized line endings: a checkout may use CRLF.
    let manifest = fs::read_to_string(fuzz.join("Cargo.toml"))
        .unwrap()
        .replace("\r\n", "\n");
    // The fuzz crate must stay out of the root workspace.
    assert!(manifest.contains("\n[workspace]\n"));
    let root =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(
        !root.contains("fuzz"),
        "the root manifest must not build fuzz/"
    );
    let names = cuts_fuzz::target_names();
    let boundary_names = cuts_fuzz::boundary_target_names();
    for name in boundary_names {
        let source = fs::read_to_string(fuzz.join("fuzz_targets").join(format!("{name}.rs")))
            .unwrap_or_else(|error| panic!("fuzz target {name} is missing: {error}"));
        assert!(
            source.contains(&format!("cuts_fuzz::run_boundary(\"{name}\", data)")),
            "fuzz target {name} does not call its boundary entry point"
        );
        assert!(
            manifest.contains(&format!(
                "name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\""
            )),
            "fuzz/Cargo.toml has no [[bin]] for {name}"
        );
    }
    for name in &names {
        let source = fs::read_to_string(fuzz.join("fuzz_targets").join(format!("{name}.rs")))
            .unwrap_or_else(|error| panic!("fuzz target {name} is missing: {error}"));
        assert!(
            source.contains(&format!("cuts_fuzz::run(\"{name}\", data)")),
            "fuzz target {name} does not call its family"
        );
        assert!(
            manifest.contains(&format!(
                "name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\""
            )),
            "fuzz/Cargo.toml has no [[bin]] for {name}"
        );
    }
    // `deep_*` entries run the targets of the std-only fuzzer in
    // `fuzz-local/` under libFuzzer; every other entry is a family here.
    let mut targets = 0;
    for entry in fs::read_dir(fuzz.join("fuzz_targets")).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let name = file.strip_suffix(".rs").expect("a Rust fuzz target");
        if name.starts_with("deep_") {
            let source = fs::read_to_string(fuzz.join("fuzz_targets").join(&file)).unwrap();
            assert!(
                source.contains("fuzz-local/src/targets.rs") || boundary_names.contains(&name),
                "{name} does not run a fuzz-local or boundary target"
            );
            assert!(
                manifest.contains(&format!(
                    "name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\""
                )),
                "fuzz/Cargo.toml has no [[bin]] for {name}"
            );
        } else {
            targets += 1;
        }
    }
    assert_eq!(targets, names.len(), "a fuzz target has no parser family");
}

/// Seeds `fuzz/corpus/<target>/` for cargo-fuzz. Does nothing unless
/// `CUTS_FUZZ_CORPUS_DIR` names the corpus directory.
#[test]
fn write_seed_corpus() {
    let Some(directory) = std::env::var_os("CUTS_FUZZ_CORPUS_DIR") else {
        return;
    };
    for name in cuts_fuzz::target_names() {
        let written = cuts_fuzz::write_seed_corpus(name, &Path::new(&directory).join(name))
            .unwrap_or_else(|error| panic!("writing the {name} corpus: {error}"));
        assert!(written > 0, "{name} has an empty corpus");
        eprintln!("{name}: {written} seed(s)");
    }
    for name in cuts_fuzz::boundary_target_names() {
        let written =
            cuts_fuzz::write_boundary_seed_corpus(name, &Path::new(&directory).join(name))
                .unwrap_or_else(|error| panic!("writing the {name} corpus: {error}"));
        assert!(written > 0, "{name} has an empty corpus");
        eprintln!("{name}: {written} seed(s)");
    }
}

#[test]
fn fuzz_il2cpp_metadata_reg() {
    let inputs: &[&[u8]] = &[
        &[],
        &[0xaf, 0x1b, 0xb1, 0xfa],
        &[0xaf, 0x1b, 0xb1, 0xfa, 31, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        &[0x00; 512],
        &[0xff; 256],
    ];
    for sample in inputs {
        let _ = cuts::il2cpp::try_deobfuscate_metadata_bytes(sample);
        let _ = cuts::il2cpp::parse_metadata(sample);
        let _ = cuts::il2cpp::inspect_metadata(sample, 0, 8);
    }
}

#[test]
fn fuzz_desktop_installer() {
    let inputs: &[&[u8]] = &[
        &[],
        b"MZ\x90\x00\x03\x00",
        b"7z\xbc\xaf\x27\x1c\x00\x04\xff\xff\xff\xff",
        b"NullsoftInst\x00\x00\x00\x00",
        b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2\x00PAYLOAD_POSITION",
        b"\n---- Bun! ----\n",
        b"d3n0l4nd\x00\x00\x00\x00",
        &[0xaa; 1024],
    ];
    for sample in inputs {
        cuts::desktop_installer::fuzz_probe_installer_bytes(sample);
        cuts::node_sea_pkg::fuzz_probe_node_bytes(sample);
    }
}

#[test]
fn fuzz_v8_jsc() {
    let mut hdr = vec![0u8; 64];
    hdr[0..4].copy_from_slice(&0xc0de_0591u32.to_le_bytes());
    let inputs: &[&[u8]] = &[
        &[],
        &[0xc0, 0xde, 0x00, 0x00],
        &hdr,
        &[
            0xbb, 0xbc, 0xbd, 0xbe, 0x5f, 0x60, 0x7e, 0x80, 0x81, 0x82, 0xaa,
        ],
        &[0xff; 256],
    ];
    for sample in inputs {
        let _ = cuts::js_vm::has_v8_jsc_magic(sample);
        let _ = cuts::js_vm::decompile_js_vm_bytes(sample);
    }
}

#[test]
fn fuzz_aab_and_xamarin_blob() {
    let inputs: &[&[u8]] = &[
        &[],
        &[0x0a, 0x04, 0x1a, 0x02, b'a', b'b'],
        &[0x12, 0xff, 0xff, 0xff, 0x7f],
        b"XABA\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00",
        b"XALZ\x00\x00\x00\x00\xff\xff\xff\xff\x00\x00",
        &[0x0a; 128],
    ];
    for sample in inputs {
        cuts::aab_proto::fuzz_probe_aab_bytes(sample);
        cuts::xamarin_blob::fuzz_probe_xamarin_bytes(sample);
    }
}
