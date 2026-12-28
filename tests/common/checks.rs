//! One invariant check per parser family. Each check takes the raw input
//! bytes, drives every public entry point that accepts them, and returns
//! whether the input was accepted or explicitly rejected. `Err` is an
//! invariant violation.
//!
//! The in-tree mutation harness (`tests/hostile_inputs.rs`) and the
//! cargo-fuzz targets (`fuzz/`) run exactly these functions.

use std::{fs, io::Cursor, io::Write, path::Path};

use cuts::{
    analysis::{self, Limits},
    apfs,
    artifact::{self, ArtifactKind},
    clr, dex,
    discovery::{self, DiscoveryLimits},
    dmg, dyld_cache, dyld_view, fileset_view, hfs,
    image::Image,
    img4, img4_decode, ipsw, jvm, jvm_store, jvm_sweep, macho_fileset, macho_slice_view,
    pe_metadata, pyc, pyinstaller, slb2, store, wasm,
};

use super::{Outcome, Scratch, Seed, Verdict, bounded, classify, corpus, merge, remove_tree};

/// A named parser family with its corpus and invariant check.
pub struct Family {
    pub name: &'static str,
    pub seeds: fn() -> Vec<Seed>,
    pub check: fn(&Scratch, &[u8]) -> Verdict,
    /// Random iterations of the in-tree harness at scale 1.
    pub iterations: u64,
    /// Integrity fix-up and the percentage of mutated inputs it applies to.
    pub fixup: Option<(fn(&mut Vec<u8>), u32)>,
    /// Whether every unmutated corpus entry must be accepted.
    pub seeds_must_be_accepted: bool,
}

const fn family(
    name: &'static str,
    seeds: fn() -> Vec<Seed>,
    check: fn(&Scratch, &[u8]) -> Verdict,
    iterations: u64,
) -> Family {
    Family {
        name,
        seeds,
        check,
        iterations,
        fixup: None,
        seeds_must_be_accepted: true,
    }
}

/// Every parser family, in the order the documentation lists them.
pub fn families() -> Vec<Family> {
    vec![
        family("elf", corpus::elf_seeds, check_native, 1_400),
        family("go_pclntab", corpus::go_seeds, check_native, 1_000),
        family("pe", corpus::pe_seeds, check_pe, 1_000),
        family("managed_pe", corpus::managed_seeds, check_managed_pe, 1_000),
        family("macho", corpus::macho_seeds, check_native, 1_200),
        family("fat_macho", corpus::fat_seeds, check_fat_macho, 1_000),
        family("macho_fileset", corpus::fileset_seeds, check_fileset, 1_200),
        family("dyld_cache", corpus::dyld_seeds, check_dyld_cache, 1_200),
        family(
            "dyld_split",
            corpus::dyld_split_seeds,
            check_dyld_split,
            1_000,
        ),
        family("zip", corpus::zip_seeds, check_zip, 800),
        Family {
            seeds_must_be_accepted: true,
            ..family("jvm_archive", jvm_archive_seeds, check_jvm_archive, 200)
        },
        family("img4", corpus::img4_seeds, check_img4, 20_000),
        family("dmg", corpus::dmg_seeds, check_dmg, 8_000),
        family(
            "dmg_block_map",
            dmg_block_map_seeds,
            check_dmg_block_map,
            8_000,
        ),
        family("hfs", corpus::hfs_seeds, check_hfs, 6_000),
        Family {
            // Most mutations break the per-block Fletcher-64 checksum and
            // are rejected early. Resealing most inputs sends the rest into
            // the object map, B-tree and catalog readers.
            fixup: Some((corpus::apfs_reseal, 85)),
            ..family("apfs", corpus::apfs_seeds, check_apfs, 4_000)
        },
        family("slb2", corpus::slb2_seeds, check_slb2, 20_000),
        family("dex", corpus::dex_seeds, check_dex, 20_000),
        family("jvm_class", corpus::jvm_seeds, check_jvm_class, 20_000),
        family("wasm", corpus::wasm_seeds, check_wasm, 1_500),
        family("pyc", corpus::pyc_seeds, check_pyc, 4_000),
        family(
            "pyinstaller",
            corpus::pyinstaller_seeds,
            check_pyinstaller,
            1_500,
        ),
        family(
            "lua_bytecode",
            corpus::lua_bytecode_seeds,
            check_lua_bytecode,
            8_000,
        ),
        family("asar", corpus::asar_seeds, check_asar, 4_000),
        family("hermes", corpus::hermes_seeds, check_hermes, 8_000),
        family(
            "il2cpp_metadata",
            corpus::il2cpp_metadata_seeds,
            check_il2cpp_metadata,
            8_000,
        ),
        family(
            "unreal_pak",
            corpus::unreal_pak_seeds,
            check_unreal_pak,
            4_000,
        ),
        family("spirv", corpus::spirv_seeds, check_spirv, 8_000),
        family("v8_quickjs", v8_quickjs_seeds, check_v8_quickjs, 2_000),
        family("ue5_utoc", ue5_utoc_seeds, check_ue5_utoc, 2_000),
        family("rgss_yarv", rgss_yarv_seeds, check_rgss_yarv, 2_000),
        family(
            "luau_squirrel",
            luau_squirrel_seeds,
            check_luau_squirrel,
            2_000,
        ),
        family(
            "dxbc_metallib",
            dxbc_metallib_seeds,
            check_dxbc_metallib,
            2_000,
        ),
        family("autoit_a3x", autoit_a3x_seeds, check_autoit_a3x, 2_000),
        family(
            "beam_opcache",
            beam_opcache_seeds,
            check_beam_opcache,
            2_000,
        ),
        family(
            "move_bytecode",
            move_bytecode_seeds,
            check_move_bytecode,
            2_000,
        ),
        family(
            "dotnet_nativeaot",
            dotnet_nativeaot_seeds,
            check_dotnet_nativeaot,
            2_000,
        ),
        family(
            "llvm_bitcode",
            llvm_bitcode_seeds,
            check_llvm_bitcode,
            2_000,
        ),
        family(
            "fuzz_quarantine_zip",
            fuzz_quarantine_zip_seeds,
            check_fuzz_quarantine_zip,
            2_000,
        ),
        family(
            "fuzz_dropper_triage",
            fuzz_dropper_triage_seeds,
            check_fuzz_dropper_triage,
            2_000,
        ),
        family(
            "fuzz_mem_triage",
            fuzz_mem_triage_seeds,
            check_fuzz_mem_triage,
            2_000,
        ),
        family(
            "fuzz_uefi_triage",
            fuzz_uefi_triage_seeds,
            check_fuzz_uefi_triage,
            2_000,
        ),
        family(
            "fuzz_pe_builder",
            fuzz_pe_builder_seeds,
            check_fuzz_pe_builder,
            2_000,
        ),
        family(
            "fuzz_authenticode",
            fuzz_authenticode_seeds,
            check_fuzz_authenticode,
            2_000,
        ),
        family(
            "fuzz_win_driver_audit",
            fuzz_win_driver_audit_seeds,
            check_fuzz_win_driver_audit,
            2_000,
        ),
        family(
            "fuzz_flatbuffers_recover",
            fuzz_flatbuffers_recover_seeds,
            check_fuzz_flatbuffers_recover,
            2_000,
        ),
        family(
            "fuzz_desktop_installer",
            fuzz_desktop_installer_seeds,
            check_fuzz_desktop_installer,
            1_500,
        ),
        family(
            "fuzz_aab_and_xamarin_blob",
            fuzz_aab_and_xamarin_blob_seeds,
            check_fuzz_aab_and_xamarin_blob,
            2_000,
        ),
        Family {
            seeds_must_be_accepted: false,
            ..family(
                "fuzz_wwise_bank",
                fuzz_wwise_bank_seeds,
                check_fuzz_wwise_bank,
                2_000,
            )
        },
        Family {
            seeds_must_be_accepted: false,
            ..family(
                "fuzz_cocos_jsc",
                fuzz_cocos_jsc_seeds,
                check_fuzz_cocos_jsc,
                2_000,
            )
        },
        Family {
            seeds_must_be_accepted: false,
            ..family(
                "fuzz_spine_v37",
                fuzz_spine_v37_seeds,
                check_fuzz_spine_v37,
                2_000,
            )
        },
        Family {
            seeds_must_be_accepted: false,
            ..family(
                "fuzz_fsb5_adpcm_vorbis",
                fuzz_fsb5_adpcm_vorbis_seeds,
                check_fuzz_fsb5_adpcm_vorbis,
                2_000,
            )
        },
        Family {
            // The magic strings of the two derived descriptor kinds are not
            // part of the public interface, so only the dyld descriptor is
            // known to be a valid seed.
            seeds_must_be_accepted: false,
            ..family("descriptor_views", view_seeds, check_views, 1_500)
        },
        Family {
            // Truncated container prefixes are intentionally not all valid.
            seeds_must_be_accepted: false,
            ..family("artifact_dispatch", dispatch_seeds, check_dispatch, 1_500)
        },
    ]
}

pub fn family_named(name: &str) -> Family {
    families()
        .into_iter()
        .find(|family| family.name == name)
        .unwrap_or_else(|| panic!("unknown parser family {name}"))
}

/// A writer that records when a parser emits more than its declared output
/// bound, and that never holds any of the output.
pub struct BoundedSink {
    pub written: u64,
    limit: u64,
    exceeded: bool,
}

impl BoundedSink {
    pub fn new(limit: u64) -> Self {
        Self {
            written: 0,
            limit,
            exceeded: false,
        }
    }

    pub fn check(&self, what: &str) -> Result<(), String> {
        if self.exceeded {
            return Err(format!(
                "{what} wrote more than its {} byte output bound",
                self.limit
            ));
        }
        Ok(())
    }
}

impl Write for BoundedSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.written += bytes.len() as u64;
        if self.written > self.limit {
            self.exceeded = true;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Classify a serialized report by its explicit `status` field.
fn by_status<T: serde::Serialize, E>(result: &Result<T, E>) -> Verdict {
    let Ok(value) = result else {
        return Ok(Outcome::Rejected);
    };
    bounded(value)?;
    let json = serde_json::to_value(value).map_err(|error| error.to_string())?;
    Ok(
        match json.get("status").and_then(|status| status.as_str()) {
            Some("failed" | "unsupported") => Outcome::Rejected,
            _ => Outcome::Accepted,
        },
    )
}

/// Classify a probe that answers `None` for an unrecognized input.
fn optional<T, E>(result: Result<Option<T>, E>) -> Verdict {
    Ok(match result {
        Ok(Some(_)) => Outcome::Accepted,
        _ => Outcome::Rejected,
    })
}

/// Classify a whole-artifact inspection: an unknown kind, or a recognized
/// container whose report is failed or unsupported, counts as a rejection.
fn inspected(result: &anyhow::Result<artifact::ArtifactInfo>) -> Verdict {
    let Ok(info) = result else {
        return Ok(Outcome::Rejected);
    };
    bounded(info)?;
    let json = serde_json::to_value(info).map_err(|error| error.to_string())?;
    let rejected = info.kind == ArtifactKind::Unknown
        || json.as_object().is_some_and(|fields| {
            fields.values().any(|value| {
                matches!(
                    value.get("status").and_then(|status| status.as_str()),
                    Some("failed" | "unsupported")
                )
            })
        });
    Ok(if rejected {
        Outcome::Rejected
    } else {
        Outcome::Accepted
    })
}

pub const DISCOVERY: DiscoveryLimits = DiscoveryLimits {
    max_candidates: 64,
    max_instructions: 2_000,
    max_scan_bytes: 4_096,
};

/// Invariants for an opened native image, whatever the container.
fn check_image(image: &Image, file_len: u64) -> Verdict {
    for segment in &image.info.segments {
        if segment.file_size != 0 && image.dyld_warnings().is_empty() {
            let end = segment
                .file_offset
                .checked_add(segment.file_size)
                .ok_or("segment file range overflows")?;
            if end > file_len {
                return Err(format!(
                    "segment claims file bytes {:#x}..{end:#x} beyond the {file_len} byte file",
                    segment.file_offset
                ));
            }
        }
        if let Ok(page) = image.read_mapped_prefix(segment.address, 64)
            && (page.bytes.is_empty() || page.bytes.len() > 64)
        {
            return Err("mapped prefix read ignored its limit".into());
        }
        let _ = image.read_mapped_bytes(segment.address.wrapping_add(segment.memory_size), 16);
        let _ = image.is_executable_address(segment.address);
    }
    if let Some(entry) = image.info.entry {
        if let Ok(code) = image.read_code(entry, 64)
            && code.len() > 64
        {
            return Err("code read ignored its limit".into());
        }
        if image.is_encrypted_address(entry) && image.read_code(entry, 16).is_ok() {
            return Err("encrypted bytes were returned as code".into());
        }
        if image.is_executable_address(entry) && analysis::supports(image) {
            let graph = analysis::analyze_function(
                image,
                entry,
                Limits {
                    max_instructions: 256,
                    max_blocks: 64,
                },
            );
            classify(&graph)?;
        }
    }
    if let Some(encryption) = &image.info.encryption {
        // A code read that starts in clear bytes must stop before the first
        // ciphertext byte, wherever the range begins inside a segment.
        for segment in &image.info.segments {
            let Some(delta) = encryption.file_offset.checked_sub(segment.file_offset) else {
                continue;
            };
            let Some(boundary) = segment.address.checked_add(delta) else {
                continue;
            };
            for back in [1_u64, 4, 16, 63] {
                let start = boundary.wrapping_sub(back);
                if let Ok(code) = image.read_code(start, 64)
                    && (0..code.len() as u64)
                        .any(|index| image.is_encrypted_address(start.wrapping_add(index)))
                {
                    return Err(format!(
                        "a code read at {start:#x} returned encrypted bytes past {boundary:#x}"
                    ));
                }
            }
        }
    }
    let found = discovery::discover(image, DISCOVERY);
    bounded(&found)?;
    if found.candidates.len() > DISCOVERY.max_candidates {
        return Err("discovery ignored its candidate limit".into());
    }
    if image.info.encryption.is_some() && found.status == discovery::DiscoveryStatus::Complete {
        return Err("an encrypted image was reported as completely discovered".into());
    }
    Ok(Outcome::Accepted)
}

/// `inspect` must classify a file with a native magic without a hard error:
/// either an image layout, a universal table, a fileset or cache report, or
/// an explicit unsupported state.
fn check_native_inspect(path: &Path) -> Verdict {
    let Ok(kind) = artifact::kind(path) else {
        return Ok(Outcome::Rejected);
    };
    let info = artifact::inspect_page(path, 0, 16);
    if matches!(
        kind,
        ArtifactKind::Elf
            | ArtifactKind::Pe
            | ArtifactKind::MachO
            | ArtifactKind::MachOFileset
            | ArtifactKind::DyldCache
    ) {
        let info = info.map_err(|error| {
            format!("inspect returned a hard error for a recognized native image: {error:#}")
        })?;
        bounded(&info)?;
        let container = info.macho_fileset.is_some() || info.dyld_cache.is_some();
        let described = info.image.is_some() || info.fat.is_some() || container;
        if !described && info.image_status.is_none() {
            return Err("inspect reported neither an image nor an explicit state".into());
        }
        if let Some(status) = &info.image_status
            && (status.status != "unsupported" || status.reason.is_empty())
        {
            return Err("inspect reported an unexplained image state".into());
        }
        if container {
            // Fileset and cache reports carry their own explicit status.
            return inspected(&Ok(info));
        }
        return Ok(if described {
            Outcome::Accepted
        } else {
            Outcome::Rejected
        });
    }
    inspected(&info)
}

fn native(path: &Path, len: u64) -> Verdict {
    let inspected = check_native_inspect(path);
    let opened = match Image::open(path) {
        Ok(image) => check_image(&image, len),
        Err(_) => Ok(Outcome::Rejected),
    };
    merge([inspected, opened])
}

pub fn check_native(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    native(&path, bytes.len() as u64)
}

pub fn check_pe(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    merge([
        native(&path, bytes.len() as u64),
        by_status(&pe_metadata::read_imports(&path, 0, 64)),
        by_status(&pe_metadata::read_exports(&path, 0, 64)),
        by_status(&pe_metadata::delay_imports(&path, 0, 64)),
        by_status(&pe_metadata::read_exports(&path, 1, 1)),
    ])
}

pub fn check_managed_pe(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let mut verdicts = vec![by_status(&clr::inspect(bytes, 0, 64))];
    for token in [0x0600_0001_u32, 0x0600_0002, 0x0600_0003, 0, 0x0600_0000] {
        verdicts.push(by_status(&clr::instructions(bytes, token, 0, 64)));
        verdicts.push(by_status(&clr::control_flow(bytes, token, 0, 64)));
    }
    let _ = clr::is_managed_pe(bytes);
    let path = scratch.file("input.bin", bytes);
    verdicts.push(check_native_inspect(&path));
    verdicts.push(by_status(&artifact::read_cil_instructions(
        &path,
        0x0600_0002,
        0,
        16,
    )));
    merge(verdicts)
}

pub fn check_fat_macho(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let mut verdicts = vec![check_native_inspect(&path)];
    for index in 0..3 {
        verdicts.push(match Image::open_macho_slice(&path, index) {
            Ok((image, slice)) => {
                if slice
                    .offset
                    .checked_add(slice.size)
                    .is_none_or(|end| end > bytes.len() as u64)
                {
                    return Err("selected slice extends beyond the file".into());
                }
                check_image(&image, bytes.len() as u64)
            }
            Err(_) => Ok(Outcome::Rejected),
        });
        verdicts.push(classify(&macho_slice_view::read_bytes(
            &path, index, 0, 256,
        )));
    }
    merge(verdicts)
}

pub fn check_fileset(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let mut verdicts = vec![
        check_native_inspect(&path),
        by_status(&macho_fileset::inspect(&path, 0, 16)),
    ];
    for ordinal in 0..3 {
        verdicts.push(by_status(&macho_fileset::inspect_image(&path, ordinal)));
        verdicts.push(by_status(&macho_fileset::read_image_bytes(
            &path, ordinal, 0, 0, 256,
        )));
        verdicts.push(match Image::open_fileset_image(&path, ordinal) {
            Ok(image) => check_image(&image, bytes.len() as u64),
            Err(_) => Ok(Outcome::Rejected),
        });
    }
    merge(verdicts)
}

pub fn check_dyld_cache(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let mut verdicts = vec![
        check_native_inspect(&path),
        by_status(&dyld_cache::inspect(&path, 0, 16)),
        by_status(&dyld_cache::inspect(&path, 1, 64)),
    ];
    for index in 0..3 {
        verdicts.push(by_status(&dyld_cache::inspect_image(&path, index)));
        verdicts.push(match Image::open_dyld_image(&path, index, &[]) {
            Ok(image) => check_image(&image, bytes.len() as u64),
            Err(_) => Ok(Outcome::Rejected),
        });
    }
    merge(verdicts)
}

/// A cache split over a primary file and two companions. The input is the
/// three files back to back. Companions are passed in the opposite order of
/// their references, because roles must come from the cache metadata.
pub fn check_dyld_split(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let part = |index: usize| {
        let start = (index * corpus::DYLD_FILE_BYTES).min(bytes.len());
        let end = ((index + 1) * corpus::DYLD_FILE_BYTES).min(bytes.len());
        // A trailing remainder belongs to the last file.
        if index == 2 {
            &bytes[start..]
        } else {
            &bytes[start..end]
        }
    };
    let primary = scratch.file("primary.bin", part(0));
    let text = scratch.file("text.bin", part(1));
    let data = scratch.file("data.bin", part(2));
    let companions = [data, text];
    let mut verdicts = vec![by_status(&dyld_cache::inspect(&primary, 0, 16))];
    for index in 0..2 {
        verdicts.push(by_status(&dyld_cache::inspect_image_with_subcaches(
            &primary,
            index,
            &companions,
        )));
        verdicts.push(match Image::open_dyld_image(&primary, index, &companions) {
            Ok(image) => check_image(&image, bytes.len() as u64),
            Err(_) => Ok(Outcome::Rejected),
        });
    }
    // A companion offered twice, or the primary offered as its own
    // companion, must be refused or ignored without looping.
    let twice = [companions[1].clone(), companions[1].clone()];
    let _ = dyld_cache::inspect_image_with_subcaches(&primary, 0, &twice);
    let own = [primary.clone(), companions[0].clone()];
    let _ = dyld_cache::inspect_image_with_subcaches(&primary, 0, &own);
    merge(verdicts)
}

pub fn check_zip(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.zip", bytes);
    let saved = scratch.path().join("saved");
    let mut verdicts = vec![
        inspected(&artifact::inspect_page(&path, 0, 16)),
        inspected(&artifact::inspect_page(&path, 1, 2)),
        classify(&ipsw::inventory(&path, 0, 16)),
    ];
    for index in [0, 1, 3] {
        let entry = artifact::materialize_zip_entry(&path, index, &saved, 4_096);
        if let Ok(entry) = &entry
            && entry.size > 4_096
        {
            return Err("materialized ZIP member exceeds its byte limit".into());
        }
        verdicts.push(classify(&entry));
    }
    let _ = fs::remove_dir_all(&saved);
    merge(verdicts)
}

fn jvm_archive_seeds() -> Vec<Seed> {
    let mut seeds: Vec<Seed> = corpus::zip_seeds()
        .into_iter()
        .filter(|seed| seed.name == "jar")
        .collect();
    seeds.extend(corpus::jvm_seeds().into_iter().take(2));
    seeds
}

/// The JAR and class inventory behind JVM sweeps reads ZIP directories,
/// member headers and every class prefix. It is reachable only through sweep
/// preparation, which needs a store snapshot of each input.
pub fn check_jvm_archive(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    static NEXT_STORE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let source = scratch.file("input.jar", bytes);
    let root = scratch.path().join(format!(
        "jvm-store-{}",
        NEXT_STORE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let prepared = (|| -> anyhow::Result<(Result<(), String>, bool)> {
        let snapshot = store::snapshot_input(&source, &root, 1 << 20)?;
        let cache = jvm_store::JvmInputCache::default();
        let progress =
            jvm_sweep::prepare_with_snapshot(&cache, &root, &snapshot.binary_id, &snapshot.path)?;
        Ok((
            bounded(&progress),
            progress.failed_classes != 0 || progress.unsupported_classes != 0,
        ))
    })();
    remove_tree(&root).map_err(|error| format!("removing the store: {error}"))?;
    match prepared {
        Ok((size, incomplete)) => size.map(|()| {
            if incomplete {
                Outcome::Rejected
            } else {
                Outcome::Accepted
            }
        }),
        Err(_) => Ok(Outcome::Rejected),
    }
}

pub fn check_img4(_: &Scratch, bytes: &[u8]) -> Verdict {
    let len = bytes.len() as u64;
    let mut source = Cursor::new(bytes);
    let probed = img4::probe(&mut source, 0, len);
    let inspected = img4::inspect_range(&mut source, 0, len, 64);
    const LIMIT: u64 = 1 << 20;
    let mut sink = BoundedSink::new(LIMIT);
    let decoded = img4_decode::decode_range(&mut source, 0, len, LIMIT, &mut sink);
    if decoded.is_ok() {
        sink.check("IMG4 payload decode")?;
    }
    // A nonzero offset must never read before it or past the range.
    let mut shifted = vec![0xa5_u8; 7];
    shifted.extend_from_slice(bytes);
    let mut shifted_source = Cursor::new(shifted.as_slice());
    let offset = img4::inspect_range(&mut shifted_source, 7, len, 8);
    if let (Ok(direct), Ok(moved)) = (&inspected, &offset)
        && moved.payload.offset != direct.payload.offset + 7
    {
        return Err("IMG4 payload offset does not follow the source offset".into());
    }
    merge([
        optional(probed),
        classify(&inspected),
        by_status(&decoded),
        classify(&offset),
    ])
}

pub fn check_dmg(_: &Scratch, bytes: &[u8]) -> Verdict {
    let mut source = Cursor::new(bytes);
    let probed = Ok(match dmg::probe(&mut source) {
        Ok(true) => Outcome::Accepted,
        _ => Outcome::Rejected,
    });
    let inspected = dmg::inspect(&mut source);
    let mut verdicts = vec![probed, by_status(&inspected)];
    for index in 0..2 {
        const LIMIT: u64 = 1 << 20;
        let mut sink = BoundedSink::new(LIMIT);
        let volume = dmg::materialize_volume(&mut source, &mut sink, index, LIMIT);
        if let Ok(volume) = &volume {
            sink.check("UDIF volume materialization")?;
            if volume.bytes_written != sink.written {
                return Err("UDIF volume reported a byte count it did not write".into());
            }
        }
        verdicts.push(classify(&volume));
    }
    merge(verdicts)
}

fn dmg_block_map_seeds() -> Vec<Seed> {
    let mut map = Vec::new();
    let _ = corpus::dmg_with_map(|decoded| map.clone_from(decoded));
    let len = map.len();
    vec![
        Seed::new("mish", map)
            .words(4..40, 4, true)
            .words(8..40, 8, true)
            .words(200..len, 4, true)
            .words(204 + 8..len, 8, true)
            .cuts(&[4, 8, 40, 200, 204, 244, 284, len - 40]),
    ]
}

/// The block map is base64 inside XML, so byte mutations of the container
/// rarely reach the run table. This family mutates the decoded map and
/// re-encodes it into the image.
pub fn check_dmg_block_map(scratch: &Scratch, map: &[u8]) -> Verdict {
    let image = corpus::dmg_with_map(|decoded| {
        decoded.clear();
        decoded.extend_from_slice(map);
    });
    check_dmg(scratch, &image)
}

pub fn check_hfs(_: &Scratch, bytes: &[u8]) -> Verdict {
    let len = bytes.len() as u64;
    let mut source = Cursor::new(bytes);
    let offset = corpus::HFS_VOLUME_OFFSET as u64;
    let Ok(Some(volume)) = hfs::probe(&mut source, offset, len.saturating_sub(offset)) else {
        return Ok(Outcome::Rejected);
    };
    bounded(&volume)?;
    let mut outcome = Outcome::Rejected;
    let mut cursor = None;
    // A cyclic leaf chain must end through the page budget, not by looping.
    for _ in 0..64 {
        let Ok(page) = hfs::inventory(&mut source, &volume, cursor, 8) else {
            break;
        };
        bounded(&page)?;
        if page.entries.len() > 8 {
            return Err("HFS inventory ignored its page limit".into());
        }
        outcome = Outcome::Accepted;
        for entry in &page.entries {
            const LIMIT: u64 = 64 * 1024;
            let mut sink = BoundedSink::new(LIMIT);
            let copied = hfs::copy_data_fork(&mut source, &volume, entry.locator, &mut sink, LIMIT);
            if let Ok(copied) = copied {
                sink.check("HFS data fork copy")?;
                if copied != sink.written {
                    return Err("HFS copy reported a byte count it did not write".into());
                }
            }
        }
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    Ok(outcome)
}

pub fn check_apfs(_: &Scratch, bytes: &[u8]) -> Verdict {
    let mut source = Cursor::new(bytes);
    let mut verdicts = vec![by_status(&apfs::inspect(&mut source))];
    for (volume, inode) in [(1026_u64, apfs::APFS_ROOT_INODE), (1026, 1028), (1, 2)] {
        let listing = apfs::list_directory(&mut source, volume, inode, 0, 16);
        if let Ok(listing) = &listing
            && listing.entries.len() > 16
        {
            return Err("APFS directory listing ignored its page limit".into());
        }
        verdicts.push(by_status(&listing));
    }
    const LIMIT: u64 = 64 * 1024;
    let mut sink = BoundedSink::new(LIMIT);
    let extracted = apfs::extract_file(&mut source, 1026, 1027, LIMIT, &mut sink);
    if extracted.is_ok() {
        sink.check("APFS file extraction")?;
    }
    verdicts.push(by_status(&extracted));
    verdicts.push(by_status(&apfs::file_extents(
        &mut source,
        1026,
        1027,
        0,
        16,
    )));
    merge(verdicts)
}

pub fn check_slb2(_: &Scratch, bytes: &[u8]) -> Verdict {
    let len = bytes.len() as u64;
    let first = slb2::inspect(&mut Cursor::new(bytes), len, 0, 16);
    let paged = slb2::inspect(&mut Cursor::new(bytes), len, 1, 1);
    // The caller supplies the length. A lie must not cause a read past it.
    let lied = slb2::inspect(&mut Cursor::new(bytes), len.wrapping_mul(3) + 512, 0, 16);
    merge([by_status(&first), by_status(&paged), by_status(&lied)])
}

pub fn check_dex(_: &Scratch, bytes: &[u8]) -> Verdict {
    let _ = dex::recognizes(bytes);
    let mut verdicts = vec![by_status(&Ok::<_, ()>(dex::inspect(bytes, 0, 16, 0, 16)))];
    for class in 0..2 {
        verdicts.push(by_status(&Ok::<_, ()>(dex::class_methods(
            bytes, class, 0, 16,
        ))));
        for method in 0..3 {
            let code = dex::method_code(bytes, class, method, 0, 64);
            if code
                .units
                .as_ref()
                .is_some_and(|page| page.items.len() > 64)
            {
                return Err("DEX code page ignored its limit".into());
            }
            verdicts.push(by_status(&Ok::<_, ()>(code)));
        }
    }
    merge(verdicts)
}

pub fn check_jvm_class(_: &Scratch, bytes: &[u8]) -> Verdict {
    let class = jvm::inspect_jvm(bytes, 0, 16);
    let mut verdicts = vec![classify(&class)];
    if let Ok(class) = &class {
        for method in &class.methods {
            if let Some(code) = &method.code {
                let page = jvm::decode_jvm(bytes, code, 0, 64);
                if let Ok(page) = &page
                    && page.instructions.len() > 64
                {
                    return Err("JVM instruction page ignored its limit".into());
                }
                verdicts.push(classify(&page));
            }
        }
    }
    for method in 0..2 {
        verdicts.push(classify(&jvm::method_jvm(bytes, method, 0, 64)));
    }
    merge(verdicts)
}

pub fn check_wasm(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.wasm", bytes);
    let mut verdicts = vec![by_status(&wasm::inspect(&path, 0, 16))];
    for index in 0..4 {
        verdicts.push(by_status(&wasm::function(&path, index, 0, 64)));
    }
    verdicts.push(inspected(&artifact::inspect_page(&path, 0, 16)));
    merge(verdicts)
}

pub fn check_pyc(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let _ = pyc::has_magic(bytes);
    let mut verdicts = vec![by_status(&Ok::<_, ()>(pyc::inspect_pyc(bytes, 0, 16)))];
    for code_index in 0..3 {
        let res = pyc::code_instructions(bytes, code_index, 0, 64);
        if let Ok(page) = &res
            && page.instructions.len() > 64
        {
            return Err("Python instruction page ignored its limit".into());
        }
        verdicts.push(by_status(&res));
    }
    let path = scratch.file("input.pyc", bytes);
    verdicts.push(inspected(&artifact::inspect_page(&path, 0, 16)));
    merge(verdicts)
}

pub fn check_pyinstaller(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.pyi", bytes);
    let saved = scratch.path().join("pyi-saved");
    let mut verdicts = vec![inspected(&artifact::inspect_page(&path, 0, 16))];
    if let Ok(mut file) = fs::File::open(&path) {
        let len = bytes.len() as u64;
        if let Ok(Some(report)) = pyinstaller::inspect_embedded(&mut file, len, 0, 16) {
            verdicts.push(by_status(&Ok::<_, ()>(report)));
        }
    }
    for index in 0..2 {
        let entry = artifact::materialize_entry(&path, index, &saved, 64 * 1024);
        if let Ok(entry) = &entry
            && entry.size > 64 * 1024
        {
            return Err("PyInstaller materialized member exceeds its byte limit".into());
        }
        verdicts.push(classify(&entry));
    }
    let _ = fs::remove_dir_all(&saved);
    merge(verdicts)
}

fn view_seeds() -> Vec<Seed> {
    let mut seeds = corpus::view_seeds();
    // The other descriptor kinds share the layout: magic, digest, index.
    for (name, magic) in [("fileset-view", b"ZWFSV001"), ("slice-view", b"ZWMSV001")] {
        let mut bytes = magic.to_vec();
        bytes.extend([b'c'; 64]);
        bytes.extend(1_u64.to_le_bytes());
        seeds.push(Seed::new(name, bytes).le(8, &[72]).cuts(&[8, 72, 79]));
    }
    seeds
}

pub fn check_views(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.view", bytes);
    merge([
        optional(dyld_view::read(&path)),
        optional(fileset_view::read(&path)),
        optional(macho_slice_view::read(&path)),
        inspected(&artifact::inspect_page(&path, 0, 4)),
    ])
}

pub fn check_lua_bytecode(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.luac", bytes);
    let rep = cuts::lua_bc::inspect(bytes, &cuts::lua_bc::LuaOptions::default());
    let _ = cuts::lua_bc::decompile(bytes, None, &cuts::lua_bc::LuaOptions::default());
    merge([
        by_status(&Ok::<_, ()>(rep)),
        inspected(&artifact::inspect_page(&path, 0, 16)),
    ])
}

pub fn check_asar(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("app.asar", bytes);
    let saved = scratch.path().join("asar-saved");
    let mut verdicts = vec![inspected(&artifact::inspect_page(&path, 0, 16))];
    let entry = artifact::materialize_entry(&path, 0, &saved, 64 * 1024);
    if let Ok(e) = &entry
        && e.size > 64 * 1024
    {
        return Err("ASAR materialized member exceeds its byte limit".into());
    }
    verdicts.push(classify(&entry));
    let _ = fs::remove_dir_all(&saved);
    merge(verdicts)
}

pub fn check_hermes(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("index.hbc", bytes);
    let rep = cuts::hermes::inspect(bytes, 0, 16);
    let _ = cuts::hermes::decompile(bytes, None);
    merge([
        by_status(&Ok::<_, ()>(rep)),
        inspected(&artifact::inspect_page(&path, 0, 16)),
    ])
}

pub fn check_il2cpp_metadata(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("global-metadata.dat", bytes);
    let rep = cuts::il2cpp::inspect_metadata(bytes, 0, 16);
    merge([
        by_status(&Ok::<_, ()>(rep)),
        inspected(&artifact::inspect_page(&path, 0, 16)),
    ])
}

pub fn check_unreal_pak(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("pakchunk0.pak", bytes);
    let saved = scratch.path().join("pak-saved");
    let mut verdicts = vec![inspected(&artifact::inspect_page(&path, 0, 16))];
    let entry = artifact::materialize_entry(&path, 0, &saved, 64 * 1024);
    if let Ok(e) = &entry
        && e.size > 64 * 1024
    {
        return Err("Unreal .pak materialized member exceeds its byte limit".into());
    }
    verdicts.push(classify(&entry));
    let _ = fs::remove_dir_all(&saved);
    merge(verdicts)
}

pub fn check_spirv(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("shader.spv", bytes);
    let rep = cuts::spirv::inspect(bytes);
    let _ = cuts::spirv::decompile(bytes);
    merge([
        by_status(&Ok::<_, ()>(rep)),
        inspected(&artifact::inspect_page(&path, 0, 16)),
    ])
}

/// Every corpus entry, cut to its dispatch prefix, so mutations splice
/// structure across format families.
fn dispatch_seeds() -> Vec<Seed> {
    let mut seeds = Vec::new();
    for family in [
        corpus::elf_seeds(),
        corpus::pe_seeds(),
        corpus::managed_seeds(),
        corpus::macho_seeds(),
        corpus::fat_seeds(),
        corpus::fileset_seeds(),
        corpus::dyld_seeds(),
        corpus::zip_seeds(),
        corpus::img4_seeds(),
        corpus::dmg_seeds(),
        corpus::slb2_seeds(),
        corpus::dex_seeds(),
        corpus::jvm_seeds(),
        corpus::wasm_seeds(),
        corpus::pyc_seeds(),
        corpus::pyinstaller_seeds(),
        corpus::lua_bytecode_seeds(),
        corpus::asar_seeds(),
        corpus::hermes_seeds(),
        corpus::il2cpp_metadata_seeds(),
        corpus::unreal_pak_seeds(),
        corpus::spirv_seeds(),
        corpus::view_seeds(),
        corpus::hfs_seeds(),
        corpus::apfs_seeds(),
    ] {
        seeds.extend(family);
    }
    // Only the dispatch prefix matters here. Drop the per-format annotations
    // so the deterministic phase stays proportional to the corpus size.
    for seed in &mut seeds {
        seed.fields.retain(|field| field.offset < 64);
        seed.cuts.retain(|&cut| cut < 64);
        seed.bytes.truncate(8 * 1024);
    }
    seeds
}

pub fn check_dispatch(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    check_native_inspect(&path)
}

/// Every check that applies to a real file of the given kind. Used for
/// mutation runs over real artifacts, whose structure is not annotated.
pub fn check_real(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let kind = artifact::kind(&path).map_err(|error| format!("kind failed: {error:#}"))?;
    match kind {
        ArtifactKind::Elf | ArtifactKind::MachO => merge([
            check_native(scratch, bytes),
            check_fat_macho(scratch, bytes),
        ]),
        ArtifactKind::Pe => merge([check_pe(scratch, bytes), check_managed_pe(scratch, bytes)]),
        ArtifactKind::Zip => merge([check_zip(scratch, bytes), check_jvm_archive(scratch, bytes)]),
        ArtifactKind::JavaClass => check_jvm_class(scratch, bytes),
        ArtifactKind::Dex => check_dex(scratch, bytes),
        ArtifactKind::Wasm => check_wasm(scratch, bytes),
        ArtifactKind::Pyc => check_pyc(scratch, bytes),
        ArtifactKind::Pyz | ArtifactKind::PyInstallerPkg => check_pyinstaller(scratch, bytes),
        ArtifactKind::Img4 => check_img4(scratch, bytes),
        ArtifactKind::Dmg => check_dmg(scratch, bytes),
        ArtifactKind::Slb2 => check_slb2(scratch, bytes),
        ArtifactKind::Apfs => check_apfs(scratch, bytes),
        ArtifactKind::MachOFileset => check_fileset(scratch, bytes),
        ArtifactKind::DyldCache => check_dyld_cache(scratch, bytes),
        ArtifactKind::LuaBytecode | ArtifactKind::LuaJit => check_lua_bytecode(scratch, bytes),
        ArtifactKind::Asar => check_asar(scratch, bytes),
        ArtifactKind::Hermes => check_hermes(scratch, bytes),
        ArtifactKind::Il2CppMetadata => check_il2cpp_metadata(scratch, bytes),
        ArtifactKind::UnrealPak => check_unreal_pak(scratch, bytes),
        ArtifactKind::Spirv => check_spirv(scratch, bytes),
        ArtifactKind::V8Bytecode => check_v8_quickjs(scratch, bytes),
        ArtifactKind::Ue5IoStoreToc => check_ue5_utoc(scratch, bytes),
        ArtifactKind::RgssArchive | ArtifactKind::RubyYarv => check_rgss_yarv(scratch, bytes),
        ArtifactKind::SquirrelBytecode => check_luau_squirrel(scratch, bytes),
        ArtifactKind::AppleMetallib => check_dxbc_metallib(scratch, bytes),
        ArtifactKind::AutoItA3x => check_autoit_a3x(scratch, bytes),
        ArtifactKind::BeamModule | ArtifactKind::PhpOpcache | ArtifactKind::PerlBytecode => {
            check_beam_opcache(scratch, bytes)
        }
        ArtifactKind::MoveBytecode => check_move_bytecode(scratch, bytes),
        _ => check_dispatch(scratch, bytes),
    }
}

fn v8_quickjs_seeds() -> Vec<Seed> {
    let mut v8 = Vec::new();
    v8.extend_from_slice(&0xC0DE_0542u32.to_le_bytes());
    v8.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    v8.extend_from_slice(&0x20u32.to_le_bytes());
    v8.extend_from_slice(&[0u8; 20]);
    v8.extend_from_slice(b"verifyDemo\0V8BC\x01\x02\x04\x00\x00\x00\x0c\x2a\x28\x00\xa9");
    vec![Seed::new("v8_jsc", v8)]
}

fn check_v8_quickjs(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::js_vm::decompile_js_vm_bytes(bytes))
}

fn ue5_utoc_seeds() -> Vec<Seed> {
    let mut utoc = vec![0u8; 144];
    utoc[..16].copy_from_slice(&cuts::ue5_zen::UTOC_MAGIC);
    utoc[16] = 3;
    utoc[20..24].copy_from_slice(&144u32.to_le_bytes());
    utoc[24..28].copy_from_slice(&0u32.to_le_bytes());
    utoc[28..32].copy_from_slice(&0u32.to_le_bytes());
    utoc[32..36].copy_from_slice(&12u32.to_le_bytes());
    utoc[36..40].copy_from_slice(&0u32.to_le_bytes());
    utoc[40..44].copy_from_slice(&32u32.to_le_bytes());
    utoc[44..48].copy_from_slice(&65536u32.to_le_bytes());
    utoc[52..56].copy_from_slice(&1u32.to_le_bytes());
    vec![Seed::new("ue5_utoc", utoc)]
}

fn check_ue5_utoc(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::ue5_zen::inspect_utoc_bytes(bytes, None, 0, 16))
}

fn rgss_yarv_seeds() -> Vec<Seed> {
    let mut yarb = b"YARB".to_vec();
    yarb.extend_from_slice(&1u32.to_le_bytes());
    yarb.extend_from_slice(&0u32.to_le_bytes());
    yarb.extend_from_slice(&[0u8; 12]);
    yarb.extend_from_slice(b"demo\0YBC\0\x00\x01\x0e");
    vec![Seed::new("ruby_yarb", yarb)]
}

fn check_rgss_yarv(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::game_vm_extra::decompile_rgss_or_ruby_bytes(bytes))
}

fn luau_squirrel_seeds() -> Vec<Seed> {
    let mut sq = vec![0xFA, 0xFA];
    sq.extend_from_slice(b"RIQS");
    sq.extend_from_slice(&1u32.to_le_bytes());
    sq.extend_from_slice(b"SQOP\x01\x00\x00\x00\x00\x00\x00\x00\x17\xff\x00\x00");
    vec![Seed::new("squirrel_cnut", sq)]
}

fn check_luau_squirrel(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    if cuts::game_vm_extra::has_squirrel_magic(bytes) {
        by_status(&cuts::game_vm_extra::decompile_squirrel_cnut(bytes))
    } else {
        by_status(&cuts::game_vm_extra::decompile_luau_bytecode(bytes))
    }
}

fn dxbc_metallib_seeds() -> Vec<Seed> {
    let mut mtlb = vec![0u8; 88];
    mtlb[..4].copy_from_slice(cuts::shader_ast::MTLB_MAGIC);
    mtlb[6..8].copy_from_slice(&2u16.to_le_bytes());
    mtlb[24..32].copy_from_slice(&88u64.to_le_bytes());
    let mut entry = b"NAME\x05\x00main\0TYPE\x01\x00\x01ENDT".to_vec();
    let rec_sz = (entry.len() + 4) as u32;
    let mut fl = 1u32.to_le_bytes().to_vec();
    fl.extend_from_slice(&rec_sz.to_le_bytes());
    fl.append(&mut entry);
    mtlb[32..40].copy_from_slice(&(fl.len() as u64).to_le_bytes());
    mtlb.extend_from_slice(&fl);
    vec![Seed::new("metallib", mtlb)]
}

fn check_dxbc_metallib(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    if cuts::shader_ast::has_metallib_magic(bytes) {
        by_status(&cuts::shader_ast::decompile_metallib_to_metal(bytes))
    } else {
        by_status(&cuts::shader_ast::decompile_directx_to_hlsl(bytes))
    }
}

fn autoit_a3x_seeds() -> Vec<Seed> {
    let mut a3x = cuts::win_script::AU3_MAGIC.to_vec();
    a3x.extend_from_slice(b"AU3!EA06");
    a3x.extend_from_slice(&1u32.to_le_bytes());
    a3x.extend_from_slice(&[0x05, 1, 0, 0, 0, 0x7F]);
    vec![Seed::new("autoit_a3x", a3x)]
}

fn check_autoit_a3x(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::win_script::decompile_winscript_bytes(bytes))
}

fn beam_opcache_seeds() -> Vec<Seed> {
    let mut atu8 = vec![0, 0, 0, 1, 4, b'd', b'e', b'm', b'o'];
    let mut beam = b"FOR1".to_vec();
    beam.extend_from_slice(&((12 + atu8.len()) as u32).to_be_bytes());
    beam.extend_from_slice(b"BEAMAtU8");
    beam.extend_from_slice(&(atu8.len() as u32).to_be_bytes());
    beam.append(&mut atu8);
    beam.extend_from_slice(&[0, 0, 0]); // pad to 4
    vec![Seed::new("beam_mod", beam)]
}

fn check_beam_opcache(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    if cuts::backend_vm::has_beam_magic(bytes) {
        by_status(&cuts::backend_vm::decompile_beam_module(bytes))
    } else if cuts::backend_vm::has_php_opcache_magic(bytes) {
        by_status(&cuts::backend_vm::decompile_php_opcache(bytes))
    } else {
        by_status(&cuts::backend_vm::decompile_perl_or_tcl(bytes))
    }
}

fn move_bytecode_seeds() -> Vec<Seed> {
    let mut mv = cuts::web3_vm::MOVE_MAGIC.to_vec();
    mv.extend_from_slice(&6u32.to_le_bytes());
    mv.push(1);
    mv.extend_from_slice(&[0x07, 0, 6, 5, b'a', b's', b's', b'e', b't']);
    vec![Seed::new("move_mod", mv)]
}

fn check_move_bytecode(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::web3_vm::decompile_move_module(bytes))
}

fn dotnet_nativeaot_seeds() -> Vec<Seed> {
    let mut buf = b"NMT1".to_vec();
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(b"DemoApp.Program\0");
    vec![Seed::new("dotnet_nativeaot", buf)]
}

fn check_dotnet_nativeaot(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::dotnet_aot::decompile_nativeaot_bytes(
        bytes,
        "fuzz.exe",
        cuts::oss_resolver::OssPolicy::Auto,
    ))
}

fn llvm_bitcode_seeds() -> Vec<Seed> {
    // Minimal LLVM bitcode wrapper header (`0x0B17_C0DE`) + `BC\xC0\xDE`.
    let mut bc = vec![0u8; 24];
    bc[0..4].copy_from_slice(&0x0B17_C0DEu32.to_le_bytes());
    bc[8..12].copy_from_slice(&20u32.to_le_bytes());
    bc[12..16].copy_from_slice(&4u32.to_le_bytes());
    bc[20..24].copy_from_slice(&[b'B', b'C', 0xC0, 0xDE]);
    vec![Seed::new("llvm_bitcode", bc)]
}

fn check_llvm_bitcode(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    match cuts::llvm_bitcode::parse_module(bytes) {
        Ok(m) => {
            bounded(&m)?;
            Ok(Outcome::Accepted)
        }
        Err(_) => Ok(Outcome::Rejected),
    }
}

fn fuzz_quarantine_zip_seeds() -> Vec<Seed> {
    use std::io::Write as _;
    let cursor = std::io::Cursor::new(Vec::new());
    let mut zw = zip::ZipWriter::new(cursor);
    let opts = zip::write::SimpleFileOptions::default();
    let _ = zw.start_file("seed.bin", opts);
    let _ = zw.write_all(b"CUTS_SEED");
    let out = zw.finish().map(|c| c.into_inner()).unwrap_or_default();
    vec![Seed::new("quarantine_zip", out)]
}

fn check_fuzz_quarantine_zip(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.path().join("cuts_fuzz_qzip.zip");
    if std::fs::write(&path, bytes).is_err() {
        return Ok(Outcome::Rejected);
    }
    let res = cuts::quarantine_zip::load_input_bytes_maybe_zip(&path, Some("infected"), None);
    let _ = std::fs::remove_file(&path);
    match res {
        Ok(_) => Ok(Outcome::Accepted),
        Err(_) => Ok(Outcome::Rejected),
    }
}

fn fuzz_dropper_triage_seeds() -> Vec<Seed> {
    vec![Seed::new(
        "pdf_dropper",
        b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj\n".to_vec(),
    )]
}

fn check_fuzz_dropper_triage(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::dropper_triage::triage_bytes("fuzz.bin", bytes))
}

fn fuzz_mem_triage_seeds() -> Vec<Seed> {
    let mut dmp = vec![0u8; 64];
    dmp[0..4].copy_from_slice(b"MDMP");
    dmp[12..16].copy_from_slice(&32u32.to_le_bytes());
    vec![Seed::new("mdmp_seed", dmp)]
}

fn check_fuzz_mem_triage(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::mem_triage::triage_memory_bytes("fuzz.dmp", bytes))
}

fn fuzz_uefi_triage_seeds() -> Vec<Seed> {
    let mut rom = vec![0xFFu8; 128];
    rom[0x20..0x28].copy_from_slice(&128u64.to_le_bytes());
    rom[0x28..0x2C].copy_from_slice(b"_FVH");
    rom[0x30..0x32].copy_from_slice(&0x0048u16.to_le_bytes());
    vec![Seed::new("uefi_seed", rom)]
}

fn check_fuzz_uefi_triage(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::uefi_triage::triage_uefi_bytes("fuzz.rom", bytes))
}

fn minimal_fuzz_pe64() -> Vec<u8> {
    let mut pe = vec![0u8; 0x600];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    let opt = 0x98usize;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sec = opt + 0xF0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[0x400] = 0xC3;
    pe
}

fn fuzz_pe_builder_seeds() -> Vec<Seed> {
    vec![Seed::new("pe64_builder_seed", minimal_fuzz_pe64())]
}

fn check_fuzz_pe_builder(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let res = cuts::pe_builder::pe_add_section(
        bytes,
        &cuts::pe_builder::AddSectionOpts {
            name: ".cuts".to_owned(),
            data: b"SEED".to_vec(),
            perms: cuts::pe_builder::SectionPerms::Rx,
            shift_headers: true,
        },
    );
    match res {
        Ok((_, rep)) => {
            bounded(&rep)?;
            Ok(Outcome::Accepted)
        }
        Err(_) => Ok(Outcome::Rejected),
    }
}

fn fuzz_authenticode_seeds() -> Vec<Seed> {
    let unsigned = minimal_fuzz_pe64();
    let mut seeds = vec![Seed::new("pe64_auth_seed", unsigned.clone())];
    if let Ok((cert_pem, key_pem)) =
        cuts::authenticode::generate_ephemeral_dev_p256_cert_pem("Fuzz Seed")
        && let Ok((signed, _)) = cuts::authenticode::authenticode_sign(
            &unsigned,
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
        )
    {
        seeds.push(Seed::new("pe64_auth_signed_seed", signed));
    }
    seeds
}

fn check_fuzz_authenticode(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::authenticode::authenticode_inspect(bytes))
}

fn fuzz_win_driver_audit_seeds() -> Vec<Seed> {
    let mut sys = minimal_fuzz_pe64();
    // Set IMAGE_SUBSYSTEM_NATIVE (1) and insert a synthetic CMP EAX, CTL_CODE.
    sys[0x98 + 68..0x98 + 70].copy_from_slice(&1u16.to_le_bytes());
    sys[0x400] = 0x3D;
    sys[0x401..0x405].copy_from_slice(&0x0022_2007u32.to_le_bytes());
    sys[0x405] = 0xC3;
    vec![Seed::new("win_driver_sys_seed", sys)]
}

fn check_fuzz_win_driver_audit(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(&cuts::win_driver_audit::audit_win_driver_bytes(
        "fuzz_demo.sys",
        bytes,
    ))
}

fn fuzz_flatbuffers_recover_seeds() -> Vec<Seed> {
    let mut b = vec![0u8; 0x28];
    b[0..4].copy_from_slice(&0x10u32.to_le_bytes());
    b[4..6].copy_from_slice(&10u16.to_le_bytes());
    b[6..8].copy_from_slice(&12u16.to_le_bytes());
    b[8..10].copy_from_slice(&4u16.to_le_bytes());
    b[10..12].copy_from_slice(&8u16.to_le_bytes());
    b[12..14].copy_from_slice(&0u16.to_le_bytes());
    b[0x10..0x14].copy_from_slice(&12i32.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&42i32.to_le_bytes());
    b[0x18..0x1C].copy_from_slice(&4u32.to_le_bytes());
    b[0x1C..0x20].copy_from_slice(&5u32.to_le_bytes());
    b[0x20..0x26].copy_from_slice(b"level\0");
    vec![Seed::new("flatbuffer_seed", b)]
}

fn check_fuzz_flatbuffers_recover(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    by_status(
        &cuts::flatbuffers_recover::decode_flatbuffer_bytes("fuzz.bytes", bytes).map(|(_, v, _)| v),
    )
}

fn fuzz_desktop_installer_seeds() -> Vec<Seed> {
    let mut crc = flate2::Crc::new();
    // 1. Minimal valid 7z BCJ2 archive seed
    let packed_data: [u8; 12] = [
        0x90, 0xE8, 0xC3, // main
        0x00, 0x00, 0x04, 0x06, // call BE
        0x00, 0xFF, 0xFF, 0xFF, 0xFF, // rc
    ];
    let mut name_body = vec![0u8];
    for ch in "seed.exe".encode_utf16() {
        name_body.extend_from_slice(&ch.to_le_bytes());
    }
    name_body.extend_from_slice(&[0, 0]);
    let mut hdr = vec![
        0x01,
        0x04,
        0x06,
        0x00,
        0x04,
        0x09,
        3,
        4,
        0,
        5,
        0x00,
        0x07,
        0x0b,
        0x01,
        0x00,
        0x01,
        0x14,
        0x03,
        0x03,
        0x01,
        0x1b,
        0x04,
        0x01,
        0x00,
        0x01,
        0x02,
        0x03,
        0x0c,
        0x07,
        0x00,
        0x00,
        0x05,
        0x01,
        0x11,
        name_body.len() as u8,
    ];
    hdr.extend_from_slice(&name_body);
    hdr.extend_from_slice(&[0x00, 0x00]);
    crc.update(&hdr);
    let next_hdr_crc = crc.sum();
    let mut start_tail = [0u8; 20];
    start_tail[0..8].copy_from_slice(&(packed_data.len() as u64).to_le_bytes());
    start_tail[8..16].copy_from_slice(&(hdr.len() as u64).to_le_bytes());
    start_tail[16..20].copy_from_slice(&next_hdr_crc.to_le_bytes());
    let mut scrc = flate2::Crc::new();
    scrc.update(&start_tail);
    let mut sz = Vec::new();
    sz.extend_from_slice(b"7z\xbc\xaf\x27\x1c\x00\x04");
    sz.extend_from_slice(&scrc.sum().to_le_bytes());
    sz.extend_from_slice(&start_tail);
    sz.extend_from_slice(&packed_data);
    sz.extend_from_slice(&hdr);

    // 2. Inno Setup unencrypted stream seed
    let mut inno = vec![0u8; 64];
    inno[..29].copy_from_slice(b"Inno Setup Setup Data (6.2.2)");
    inno.extend_from_slice(b"{app}\\app.js\0raw\x1a");
    inno.extend_from_slice(&4u32.to_le_bytes());
    inno.extend_from_slice(&4u32.to_le_bytes());
    inno.extend_from_slice(b"test");

    // 3. Bun single-exe trailer seed
    let mut bun = minimal_fuzz_pe64();
    bun.extend_from_slice(b"console.log(1);\n---- Bun! ----\n");

    vec![
        Seed::new("seven_z_bcj2_seed", sz),
        Seed::new("inno_stream_seed", inno),
        Seed::new("bun_single_exe_seed", bun),
    ]
}

fn check_fuzz_desktop_installer(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    cuts::desktop_installer::fuzz_probe_installer_bytes(bytes);
    cuts::node_sea_pkg::fuzz_probe_node_bytes(bytes);
    if bytes.len() > 2 * 1024 * 1024 {
        return Ok(Outcome::Rejected);
    }
    let path = scratch.path().join("cuts_fuzz_installer.bin");
    if std::fs::write(&path, bytes).is_err() {
        return Ok(Outcome::Rejected);
    }
    let mut accepted = false;
    if let Ok(rep) = cuts::desktop_installer::inspect_or_unpack_installer(&path, None, true) {
        bounded(&rep)?;
        accepted = true;
    }
    if let Ok(nrep) = cuts::node_sea_pkg::inspect_or_unpack_node_exe(&path, None, true) {
        bounded(&nrep)?;
        accepted = true;
    }
    let _ = std::fs::remove_file(&path);
    if accepted {
        Ok(Outcome::Accepted)
    } else {
        Ok(Outcome::Rejected)
    }
}

fn fuzz_aab_and_xamarin_blob_seeds() -> Vec<Seed> {
    // 1. `.aab` XmlNode protobuf manifest seed (`element = 1 { name = 3: "manifest" }`)
    let pb_xml = vec![
        0x0a, 0x0a, // field 1 (element), len 10
        0x1a, 0x08, b'm', b'a', b'n', b'i', b'f', b'e', b's', b't',
    ];

    // 2. Xamarin `XABA` + `XALZ` LZ4 seed
    let dll = b"MZ\x90\x00SEED";
    let mut xalz = Vec::new();
    xalz.extend_from_slice(cuts::xamarin_blob::XALZ_MAGIC);
    xalz.extend_from_slice(&0u32.to_le_bytes());
    xalz.extend_from_slice(&(dll.len() as u32).to_le_bytes());
    xalz.push((dll.len() as u8) << 4);
    xalz.extend_from_slice(dll);
    let name = b"Seed.dll\0";
    let data_off = (20 + 24 + name.len()) as u32;
    let mut xaba = Vec::new();
    xaba.extend_from_slice(cuts::xamarin_blob::XABA_MAGIC);
    xaba.extend_from_slice(&1u32.to_le_bytes());
    xaba.extend_from_slice(&1u32.to_le_bytes());
    xaba.extend_from_slice(&1u32.to_le_bytes());
    xaba.extend_from_slice(&0u32.to_le_bytes());
    xaba.extend_from_slice(&data_off.to_le_bytes());
    xaba.extend_from_slice(&(xalz.len() as u32).to_le_bytes());
    xaba.extend_from_slice(&[0u8; 16]);
    xaba.extend_from_slice(name);
    xaba.extend_from_slice(&xalz);

    // 3. Dart 3.x FullAOT Clustered Snapshot seed
    let mut dart = Vec::new();
    dart.extend_from_slice(&cuts::dart_aot::DART_SNAPSHOT_MAGIC);
    dart.extend_from_slice(&256u64.to_le_bytes());
    dart.extend_from_slice(&3u64.to_le_bytes());
    dart.extend_from_slice(b"0123456789abcdef0123456789abcdef");
    dart.extend_from_slice(b"product arm64-sysv null-safety compressed-pointers\0");
    // num_base=0 (128), num_objects=1 (129), num_clusters=1 (129), insn_table=0 (128), OneByteString (184->56,129), count=1 (129), len=4 (132), "main"
    dart.extend_from_slice(&[
        128, 129, 129, 128, 56, 129, 129, 132, b'm', b'a', b'i', b'n',
    ]);

    vec![
        Seed::new("aab_pb_xml_seed", pb_xml),
        Seed::new("xamarin_xaba_xalz_seed", xaba),
        Seed::new("dart_clustered_aot_seed", dart),
    ]
}

fn check_fuzz_aab_and_xamarin_blob(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    cuts::aab_proto::fuzz_probe_aab_bytes(bytes);
    cuts::xamarin_blob::fuzz_probe_xamarin_bytes(bytes);
    if cuts::dart_aot::has_snapshot_magic(bytes) {
        let rep = cuts::dart_aot::inspect_standalone_snapshot(bytes);
        bounded(&rep)?;
        if rep.status == "complete" {
            return Ok(Outcome::Accepted);
        }
    }
    if let Ok(dlls) = cuts::xamarin_blob::unpack_xaba_bytes(bytes)
        && !dlls.is_empty()
    {
        return Ok(Outcome::Accepted);
    }
    if cuts::aab_proto::looks_like_pb_xml(bytes)
        && let Ok(summary) = cuts::aab_proto::decode_pb_xml(bytes)
        && !summary.xml_text.is_empty()
    {
        return Ok(Outcome::Accepted);
    }
    Ok(Outcome::Rejected)
}

fn fuzz_wwise_bank_seeds() -> Vec<Seed> {
    let mut b = Vec::new();
    b.extend_from_slice(b"BKHD");
    b.extend_from_slice(&8u32.to_le_bytes());
    b.extend_from_slice(&150u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    vec![Seed::new("wwise_bkhd_seed", b)]
}

fn check_fuzz_wwise_bank(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let _ = cuts::wwise::parse_bnk_bytes("fuzz.bnk", bytes);
    let _ = cuts::wwise::parse_pck_bytes("fuzz.pck", bytes);
    Ok(Outcome::Rejected)
}

fn fuzz_cocos_jsc_seeds() -> Vec<Seed> {
    vec![Seed::new("cocos_plain_js", b"console.log('hi');".to_vec())]
}

fn check_fuzz_cocos_jsc(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let _ = cuts::cocos_jsc::unwrap_cocos_jsc_bytes(bytes, Some(b"demokey123456789"), None);
    Ok(Outcome::Rejected)
}

fn fuzz_spine_v37_seeds() -> Vec<Seed> {
    vec![Seed::new("spine_37_stub", b"\x05hash1\x063.7.94".to_vec())]
}

fn check_fuzz_spine_v37(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let _ = cuts::game_formats::convert_spine_skel_to_json(bytes);
    Ok(Outcome::Rejected)
}

fn fuzz_fsb5_adpcm_vorbis_seeds() -> Vec<Seed> {
    vec![Seed::new("fsb5_seed", vec![0u8; 64])]
}

fn check_fuzz_fsb5_adpcm_vorbis(_scratch: &Scratch, bytes: &[u8]) -> Verdict {
    cuts::unity_media::fuzz_probe_fsb5_adpcm_vorbis(bytes);
    Ok(Outcome::Rejected)
}
