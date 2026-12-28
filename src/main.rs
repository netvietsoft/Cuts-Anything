use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::Result;
#[cfg(cuts_linux)]
use clap::builder::{PathBufValueParser, TypedValueParser};
use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand};
#[cfg(cuts_linux)]
use cuts::capsule::bootstrap;
use cuts::{
    analysis, apfs, artifact, cil_pseudocode_store, cil_store, cil_sweep, decomp_store, decompile,
    dex, dex_pseudocode_store, dex_store, dex_sweep, discovery, dyld_cache, dyld_view,
    fileset_view, img4, ipsw, jvm_store, jvm_sweep, macho_fileset, macho_slice_view,
    native_preview, native_view, pe_metadata, pyc_store, pyc_sweep, references, source_index,
    source_symbols, store, sweep, wasm, wasm_store, wasm_sweep,
};
use cuts::{capsule, catalog, function_index, lookup, onecall, strings, symbols};

/// Package version, the source commit recorded by `build.rs`, and the target.
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("CUTS_BUILD_COMMIT"),
    ", ",
    env!("CUTS_BUILD_TARGET"),
    ")"
);

#[derive(Parser)]
#[command(
    name = "cuts",
    version = VERSION,
    about = "Cuts Anything — fast, low-resource reverse engineering for agents: inspect, find, decompile and cross-reference binaries",
    after_help = "Start here (a path is imported on first use; no sweep needed):\n  cuts inspect <file>\n  cuts find-function <file> <name> [--contains]\n  cuts decompile <file> <name-or-0xaddress> --text\n  cuts callers <file> <name-or-0xaddress>\n  cuts find-string <file> <text>\n\nResults are JSON on stdout. Inferred fields are labelled; partial, unsupported and failed states are explicit.\nThe store defaults to ./.cuts. For agents, run cuts-mcp (see docs/quickstart-agents.md).\nWindows: --strict-path-trust (or CUTS_STRICT_PATH_TRUST=1), given with any command, refuses a store or\noutput folder whose parent folders another account can change (docs/install.md)."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct InspectArgs {
    path: PathBuf,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 100)]
    limit: usize,
    /// Print every PE header field (TLS, load configuration, debug entries,
    /// certificate entries, rich header, sections) instead of the summary.
    #[arg(long)]
    pe_detail: bool,
}

#[derive(Args)]
struct SweepExportArgs {
    /// A binary ID, or a file path, which is imported on first use.
    binary_id: String,
    /// New TSV file. An existing destination is preserved.
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
    /// Worker threads, from 1 to 64.
    #[arg(long)]
    workers: Option<usize>,
    #[arg(long, default_value_t = discovery::DiscoveryLimits::default().max_candidates)]
    max_candidates: usize,
    #[arg(long, default_value_t = discovery::DiscoveryLimits::default().max_instructions)]
    max_instructions: usize,
    #[arg(long, default_value_t = discovery::DiscoveryLimits::default().max_scan_bytes)]
    max_scan_bytes: usize,
    /// Mark a candidate failed after this many milliseconds. Defaults to 120000.
    #[arg(long)]
    candidate_deadline_ms: Option<u64>,
    /// Export formatting threads (0 = auto, up to 8). Output stays byte-for-byte deterministic.
    #[arg(long, default_value_t = 0)]
    export_threads: usize,
}

#[derive(Args)]
struct DyldInput {
    binary_id: String,
    image_index: u64,
    /// SHA-256 of an imported companion. Repeat for each supplied file.
    #[arg(long = "subcache", value_name = "BINARY_ID")]
    subcache_ids: Vec<String>,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

impl DyldInput {
    fn resolve(&self) -> Result<(PathBuf, Vec<(String, PathBuf)>)> {
        anyhow::ensure!(
            self.subcache_ids.len() <= dyld_cache::MAX_IMAGE_COMPANIONS,
            "at most {} dyld companions can be inspected at once",
            dyld_cache::MAX_IMAGE_COMPANIONS
        );
        let path = store::open_snapshot(&self.store, &self.binary_id)?;
        let companions = self
            .subcache_ids
            .iter()
            .map(|id| Ok((id.to_owned(), store::open_snapshot(&self.store, id)?)))
            .collect::<Result<_>>()?;
        Ok((path, companions))
    }
}

#[derive(Args)]
struct CilMethodInput {
    binary_id: String,
    /// MethodDef token in hexadecimal.
    #[arg(value_parser = parse_address)]
    token: u64,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

#[derive(Args)]
struct CilDecompilationPageInput {
    #[command(flatten)]
    method: CilMethodInput,
    artifact_id: String,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 32)]
    limit: usize,
}

#[derive(Args)]
struct DexMethodInput {
    binary_id: String,
    class_index: usize,
    method_index: u32,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

#[derive(Args)]
struct DexDecompilationPageInput {
    #[command(flatten)]
    method: DexMethodInput,
    artifact_id: String,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 32)]
    limit: usize,
}

#[derive(Args)]
struct JvmPseudocodeInput {
    binary_id: String,
    method_index: usize,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

#[derive(Args)]
struct PycPseudocodeInput {
    binary_id: String,
    code_index: usize,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

#[derive(Args)]
struct PycPseudocodePageInput {
    #[command(flatten)]
    code: PycPseudocodeInput,
    artifact_id: String,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 64)]
    limit: usize,
}

#[derive(Args)]
struct JvmPseudocodePageInput {
    #[command(flatten)]
    method: JvmPseudocodeInput,
    artifact_id: String,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 32)]
    limit: usize,
}

#[derive(Args)]
struct WasmPseudocodeInput {
    binary_id: String,
    index: u32,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

#[derive(Args)]
struct WasmPseudocodePageInput {
    #[command(flatten)]
    function: WasmPseudocodeInput,
    artifact_id: String,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 32)]
    limit: usize,
}

#[derive(Args)]
struct BytecodeSweepPrepareInput {
    binary_id: String,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

#[derive(Args)]
struct BytecodeSweepInput {
    #[command(flatten)]
    binary: BytecodeSweepPrepareInput,
    sweep_id: String,
}

#[derive(Args)]
struct WasmSweepRunInput {
    #[command(flatten)]
    sweep: BytecodeSweepInput,
    #[arg(long, default_value_t = 8)]
    max_functions: usize,
}

#[derive(Args)]
struct MethodSweepRunInput {
    #[command(flatten)]
    sweep: BytecodeSweepInput,
    #[arg(long, default_value_t = 8)]
    max_methods: usize,
}

#[derive(Args)]
struct DexSweepRunInput {
    #[command(flatten)]
    slice: MethodSweepRunInput,
    #[arg(
        long,
        conflicts_with = "max_methods",
        help = "Run until no unclaimed methods remain"
    )]
    all: bool,
    #[arg(
        long,
        requires = "all",
        default_value_t = 1,
        help = "Maximum concurrent workers for a full sweep"
    )]
    workers: usize,
    #[arg(
        long,
        requires = "all",
        help = "Stream progress and result pages as JSON lines"
    )]
    result_pages: bool,
}

#[derive(Args)]
struct BytecodeSweepPageInput {
    #[command(flatten)]
    sweep: BytecodeSweepInput,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 32)]
    limit: usize,
}

#[derive(Args)]
struct SourceBuildSymbolsInput {
    snapshot_id: String,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
    /// Rust edition, one of 2015, 2018, 2021, or 2024.
    #[arg(long, default_value = "2024")]
    edition: source_symbols::RustEdition,
}

#[derive(Args)]
struct SourceSymbolsInput {
    snapshot_id: String,
    index_id: String,
    name: String,
    /// Limit results to definition or reference.
    #[arg(long)]
    role: Option<source_symbols::Role>,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 32)]
    limit: usize,
}

/// Filters shared by the string listing and string reference commands.
#[derive(Args)]
struct StringFilterInput {
    /// Binary ID, or a path to a local file, which is imported on first use.
    binary_id: String,
    /// Pinned string index ID. Defaults to the index for the current profile.
    #[arg(long)]
    index_id: Option<String>,
    /// Substring that the string must contain.
    #[arg(long)]
    query: Option<String>,
    /// Compare the substring without regard to case.
    #[arg(long)]
    ignore_case: bool,
    /// Minimum number of decoded characters.
    #[arg(long, default_value_t = strings::MIN_INDEXED_CHARS)]
    min_length: usize,
    /// One of ascii, utf8, or utf16le.
    #[arg(long)]
    encoding: Option<strings::Encoding>,
    /// Exact section or segment name.
    #[arg(long)]
    section: Option<String>,
    /// Hexadecimal virtual address inside the string.
    #[arg(long, value_parser = parse_address)]
    address: Option<u64>,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
}

impl StringFilterInput {
    fn query(&self) -> strings::StringQuery {
        strings::StringQuery {
            contains: self.query.clone(),
            ignore_case: self.ignore_case,
            min_chars: self.min_length,
            encoding: self.encoding,
            section: self.section.clone(),
            address: self.address,
        }
    }

    /// Resolve the index to read, building it when the store has none.
    /// Prints the unsupported state and returns `None` for a non-native input.
    fn index_id(&self) -> Result<Option<String>> {
        if let Some(index_id) = &self.index_id {
            return Ok(Some(index_id.clone()));
        }
        if let Some(index) = strings::find_index(&self.store, &self.binary_id)? {
            return Ok(Some(index.index_id));
        }
        match strings::build(&self.store, &self.binary_id)? {
            strings::StringBuild::Built(index) => Ok(Some(index.index_id)),
            unsupported => {
                println!("{}", serde_json::to_string(&unsupported)?);
                Ok(None)
            }
        }
    }
}

/// A binary named by ID or by file path, with the preparation budget.
#[derive(Args)]
struct OneCallTarget {
    /// 64-digit binary ID, or a path to a supported local executable. A
    /// path is imported on first use and its ID is returned.
    target: String,
    /// Milliseconds of index preparation this call may spend before it
    /// returns status preparing. Defaults to 2000.
    #[arg(long)]
    budget_ms: Option<u64>,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
    #[arg(long, default_value_t = store::default_max_input_bytes())]
    max_input_bytes: u64,
    /// Kernelcache only: the bundle identifier of the kext (or
    /// com.apple.kernel) to analyze. The target path may be an IM4P
    /// kernelcache, a raw kernelcache, or a kernel collection.
    #[arg(long, conflicts_with = "image")]
    kext: Option<String>,
    /// When the target is a dyld shared cache path: the image to analyze, by
    /// index, install name, basename, or unique substring. Subcaches and the
    /// .symbols file beside the cache are imported with it.
    #[arg(long)]
    image: Option<String>,
    /// Print the answer without the binary's saved annotations (names and
    /// comments set with `cuts annotate`).
    #[arg(long)]
    no_annotations: bool,
    /// Print a decompilation without the saved types (`cuts types-apply`,
    /// `cuts types-load`); annotated names are still shown.
    #[arg(long)]
    no_types: bool,
    /// Print decompile, callers and callees without the C++ class facts
    /// (resolved virtual calls, Class::slot_N names) added at read time.
    #[arg(long)]
    no_classes: bool,
    /// Local directories searched for a PE's PDB before decompile, separated
    /// by semicolons: plain directories or symbol stores
    /// (ROOT\NAME\GUIDAGE\NAME). srv* entries add their local cache only;
    /// nothing is downloaded. Defaults to CUTS_SYMBOL_PATH.
    #[arg(long)]
    symbol_path: Option<String>,
    /// Decompile without searching for or loading a PE's PDB (by default
    /// one matching the image's GUID and age is loaded from the symbol path
    /// or the input's directory).
    #[arg(long)]
    no_pdb: bool,
    /// Decompile without loading debug info automatically: neither the
    /// DWARF an ELF carries in its own sections nor a PE's matching PDB.
    /// Debug info imported before (`cuts types-load`) still applies;
    /// `--no-types` hides it.
    #[arg(long)]
    no_debug_info: bool,
    /// The pseudocode budget of a decompile answer, for annotated lines.
    #[arg(skip)]
    annotated_bytes: Option<usize>,
}

impl OneCallTarget {
    /// The `pdb` block of a decompile: find, match and load the PE's PDB
    /// from the symbol path or the directory of `input` (the resolved path).
    fn auto_pdb(
        &self,
        session: &onecall::Session<'_>,
        input: Option<&str>,
    ) -> Option<serde_json::Value> {
        use cuts::types::symbols;
        if self.no_debug_info {
            return Some(cuts::types::embedded::disabled(
                "--no-debug-info: no PDB was searched for or loaded",
            ));
        }
        if self.no_pdb {
            return Some(symbols::disabled());
        }
        let symbol_path = symbols::SymbolPath::from_option_or_env(self.symbol_path.as_deref());
        let input_dir = input_directory(input);
        let search = symbols::Search {
            symbols: Some(&symbol_path),
            input_dir: input_dir
                .as_ref()
                .map(|anchor| (anchor.path().to_owned(), anchor)),
            import_roots: Vec::new(),
        };
        symbols::auto_load(session, &search, &self.store)
    }

    /// The `debug_info` block of a decompile: load the DWARF an ELF carries
    /// in its own sections, once. `None` for a binary without any.
    fn auto_debug_info(&self, session: &onecall::Session<'_>) -> Option<serde_json::Value> {
        if self.no_debug_info {
            return Some(cuts::types::embedded::disabled(
                "--no-debug-info: the binary's own DWARF was not loaded",
            ));
        }
        cuts::types::embedded::auto_load(session)
    }

    /// Resolve the target, run one task, and print its JSON result with the
    /// input record of a path target.
    fn run(
        &self,
        task: impl FnOnce(&onecall::Session<'_>) -> Result<serde_json::Value>,
    ) -> Result<()> {
        self.run_with(None, task, |_| true)
    }

    /// As `run`, printing the answer of `tool` in the requested detail.
    fn run_shaped(
        &self,
        tool: onecall::Tool,
        detail: &DetailArgument,
        task: impl FnOnce(&onecall::Session<'_>) -> Result<serde_json::Value>,
    ) -> Result<()> {
        self.run_with(Some((tool, detail.detail()?)), task, |_| true)
    }

    /// As `run`. `print` sees the result and says whether to print it.
    fn run_with(
        &self,
        shape: Option<(onecall::Tool, onecall::Detail)>,
        task: impl FnOnce(&onecall::Session<'_>) -> Result<serde_json::Value>,
        print: impl FnOnce(&serde_json::Value) -> bool,
    ) -> Result<()> {
        // Kernelcache member selection: see kernel_query::kext_binary_id.
        // Dyld cache image selection: see dyld_inplace::open_cache_image. The
        // two selectors are exclusive (clap rejects both together).
        let mut kext_view = None;
        let mut dyld_image = None;
        let target = match (&self.kext, &self.image) {
            (Some(kext), _) => {
                let (binary_id, view) = cuts::kernel_query::kext_binary_id(
                    &self.store,
                    std::path::Path::new(&self.target),
                    kext,
                    self.max_input_bytes,
                )?;
                kext_view = Some(view);
                onecall::resolve_cli_target(&self.store, &binary_id, self.max_input_bytes)?
            }
            (None, Some(selector)) => {
                // In place: the cache files are hashed, not copied.
                let opened = cuts::dyld_inplace::open_cache_image(
                    &self.store,
                    Path::new(&self.target),
                    selector,
                    self.max_input_bytes,
                )?;
                let target = onecall::Target {
                    binary_id: opened.binary_id.clone(),
                    path: Some(self.target.clone()),
                    imported: false,
                    path_check: None,
                    snapshot: Some(opened.snapshot.clone()),
                };
                dyld_image = Some(opened);
                target
            }
            (None, None) => {
                onecall::resolve_cli_target(&self.store, &self.target, self.max_input_bytes)?
            }
        };
        let binary_id = target.binary_id.clone();
        let known_snapshot = target.snapshot.clone();
        let open = || {
            let snapshot = match &known_snapshot {
                Some(snapshot) => snapshot.clone(),
                None => store::open_snapshot(&self.store, &binary_id)?,
            };
            let image = lookup::open_image(&snapshot, |path| {
                native_view::ImageSource::resolve_in_store(&self.store, path)
            })?;
            Ok((snapshot, image))
        };
        let mut session = onecall::Session::new(&self.store, &binary_id, &open);
        session.budget = onecall::Budget::new(self.budget_ms);
        // The same command line continues an unfinished preparation.
        session.retry = serde_json::json!({
            "command": std::env::args().collect::<Vec<_>>(),
            "note": "Run the same command again. Passing binary_id instead of a path skips the path check.",
        });
        let (pdb, debug_info) = match shape {
            Some((onecall::Tool::Decompile, _)) => (
                self.auto_pdb(&session, target.path.as_deref()),
                self.auto_debug_info(&session),
            ),
            _ => (None, None),
        };
        let mut result = task(&session)?;
        if target.path.is_some() {
            result["input"] = serde_json::to_value(&target)?;
        }
        if let Some(view) = kext_view {
            result["kernelcache"] = view;
        }
        if let Some(opened) = dyld_image {
            result["dyld_image"] = serde_json::to_value(&opened)?;
        }
        if let Some((tool, detail)) = shape {
            let by_path = target.path.is_some();
            let classes = !self.no_classes;
            let shape = |answer| {
                cuts::classes::present::finish(&session, tool, classes, answer, |answer| {
                    onecall::shaped(tool, detail, answer, by_path)
                })
            };
            result = if self.no_annotations {
                shape(result)
            } else {
                cuts::annotations::present::finish_in(
                    &session,
                    result,
                    self.annotated_bytes,
                    !self.no_types,
                    shape,
                )
            };
            if let Some(pdb) = pdb {
                result["pdb"] = cuts::types::symbols::shown(pdb, detail == onecall::Detail::Brief);
            }
            if let Some(block) = debug_info {
                result["debug_info"] =
                    cuts::types::embedded::shown(block, detail == onecall::Detail::Brief);
            }
        }
        if print(&result) {
            println!("{result}");
        }
        Ok(())
    }

    /// As `run`, printing only the pseudocode of a finished decompilation.
    /// Any other outcome is printed as its JSON result in `detail`.
    fn run_text(
        &self,
        detail: &DetailArgument,
        task: impl FnOnce(&onecall::Session<'_>) -> Result<serde_json::Value>,
    ) -> Result<()> {
        let mut text = None;
        let shape = Some((onecall::Tool::Decompile, detail.detail()?));
        self.run_with(shape, task, |result| {
            text = result["pseudocode"].as_str().map(str::to_owned);
            text.is_none()
        })?;
        if let Some(text) = text {
            print!("{text}");
        }
        Ok(())
    }
}

/// A held handle of the directory of an input path, through which a PDB
/// beside it is opened (cuts::types::symbols).
fn input_directory(input: Option<&str>) -> Option<store::ImportRootAnchor> {
    let directory = Path::new(input?).parent()?.canonicalize().ok()?;
    store::ImportRootAnchor::new(&directory).ok()
}

/// A function named by address or by name.
#[derive(Args)]
struct FunctionArgument {
    /// A name, or an address written with 0x. An address may be anywhere
    /// inside the function.
    function: String,
}

/// How much of a one-call answer to print.
#[derive(Args)]
struct DetailArgument {
    /// brief (default): the answer, status, which sources are partial, what
    /// is inferred, and the binary_id of a call made by path. full: adds the
    /// index summaries and IDs, artifact pins, coverage, extents, evidence,
    /// every call or string site, and the explanatory notes. A brief answer
    /// is the full answer with keys left out.
    #[arg(long, default_value = "brief", value_parser = ["brief", "full"])]
    detail: String,
}

impl DetailArgument {
    fn detail(&self) -> Result<onecall::Detail> {
        self.detail.parse()
    }
}

#[derive(Args)]
struct PageArguments {
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = onecall::DEFAULT_PAGE)]
    limit: usize,
}

/// Paging of a search command.
#[derive(Args)]
struct SearchPaging {
    /// next_cursor of the previous page.
    #[arg(long)]
    cursor: Option<String>,
    /// Hits per page, from 1 to 256.
    #[arg(long, default_value_t = cuts::search::DEFAULT_LIMIT)]
    limit: usize,
    /// Build the function index in this call when the store has none, so
    /// hits name their function.
    #[arg(long)]
    build_functions: bool,
    /// Instruction and constant searches: auto (use the saved search index;
    /// build it in the call when the code is at most 16 MiB, across calls
    /// answering preparing up to 1 GiB of code), build (build
    /// it within the budget, resumable; answers preparing until done), or
    /// off (scan).
    #[arg(long, default_value = "auto")]
    index: String,
}

impl SearchPaging {
    fn paging(&self, detail: &DetailArgument) -> Result<cuts::search::Paging> {
        Ok(cuts::search::Paging {
            cursor: self.cursor.clone(),
            limit: self.limit,
            detail: detail.detail()?,
            build_functions: self.build_functions,
            index: self.index.parse()?,
        })
    }
}

#[derive(Subcommand)]
enum Command {
    /// Inspect an artifact or list archive members without extracting them.
    Inspect(InspectArgs),
    /// Inspect Mach-O metadata at one dyld cache image index.
    DyldImage(DyldInput),
    /// Pin a dyld cache image and its verified companions for native analysis.
    DyldSelect(DyldInput),
    /// Ask about a dyld shared cache by path: images, names, exports,
    /// pointers, stubs, callers, callees, strings, ObjC; `select` pins an
    /// image for decompile, xrefs, and sweeps.
    DyldCache {
        /// The main cache file; subcaches and `.symbols` are found beside it.
        cache: PathBuf,
        #[arg(value_enum)]
        action: cuts::dyld_cli::DyldAction,
        #[command(flatten)]
        query: cuts::dyld_cli::DyldQuery,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = store::default_max_input_bytes())]
        max_input_bytes: u64,
    },
    /// Pin a universal Mach-O slice for native analysis.
    MachoSliceSelect {
        binary_id: String,
        index: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read a page of original bytes through a universal Mach-O slice view.
    MachoSliceBytes {
        binary_id: String,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = 4096)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Inspect an embedded Mach-O image in an imported fileset.
    FilesetImage {
        binary_id: String,
        ordinal: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Pin an embedded Mach-O image for analysis without copying its parent.
    FilesetSelect {
        binary_id: String,
        ordinal: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read original file-backed bytes from one embedded fileset segment.
    FilesetBytes {
        binary_id: String,
        ordinal: usize,
        segment_index: usize,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = 4096)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page the ordinary import records of an imported PE.
    PeImports {
        binary_id: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page the delay-load import records of an imported PE.
    PeDelayImports {
        binary_id: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page named, ordinal-only, and forwarded PE export records.
    PeExports {
        binary_id: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page the resources of a PE file (.exe, .dll, .sys, .mui, ...): the
    /// type/name/language tree, decoded string and message tables, version
    /// info, manifests, dialogs, menus, the MUI configuration, and string or
    /// message IDs resolved across a base image and its .mui files.
    Resources {
        path: PathBuf,
        /// Resource type: a number, a predefined name (string, RT_DIALOG) or
        /// a type name (MUI, TYPELIB).
        #[arg(long = "type")]
        type_filter: Option<String>,
        /// Resource name or ID (for RT_STRING, the block number).
        #[arg(long)]
        id: Option<String>,
        /// Language ID (1033 or 0x409).
        #[arg(long)]
        lang: Option<String>,
        /// A .mui file to link with (repeatable); by default same-named .mui
        /// files under language folders beside the input are used.
        #[arg(long)]
        mui: Vec<PathBuf>,
        /// Do not look for .mui files beside the input.
        #[arg(long)]
        no_auto_mui: bool,
        /// Resolve a LoadString ID across the input and its .mui files.
        #[arg(long)]
        string: Option<String>,
        /// Resolve a FormatMessage ID across the input and its .mui files.
        #[arg(long)]
        message: Option<String>,
        /// Decode each listed entry.
        #[arg(long)]
        decode: bool,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        /// Decoded items (strings, messages, controls) per entry.
        #[arg(long, default_value_t = 64)]
        items: usize,
        /// Return raw bytes as hex: OFFSET:LENGTH (length at most 4096).
        #[arg(long)]
        hex: Option<String>,
    },
    /// Page structural CIL instructions for one managed PE MethodDef token.
    CilInstructions {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        token: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Page CIL transfer edges and verified instruction targets for a MethodDef.
    CilControlFlow {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        token: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Persist the validated CIL transfer rows for an imported method.
    CilPersist {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        token: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read saved CIL control-flow rows by pinned artifact ID.
    CilRead {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        token: u64,
        artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Decompile an imported CIL method and save the result by digest.
    CilDecompile(CilMethodInput),
    /// Read byte-backed pseudocode from a pinned CIL decompilation.
    CilReadDecompilation(CilDecompilationPageInput),
    /// Prepare a shared sweep of all MethodDef entries in a managed PE.
    CilSweepPrepare(BytecodeSweepPrepareInput),
    /// Decompile a bounded slice of managed methods and publish the results.
    CilSweepRun(MethodSweepRunInput),
    /// Read durable progress for a managed assembly sweep.
    CilSweepProgress(BytecodeSweepInput),
    /// Page MethodDef tokens and their pinned pseudocode IDs.
    CilSweepPage(BytecodeSweepPageInput),
    /// Page the methods defined in one class of an imported DEX.
    DexClassMethods {
        binary_id: String,
        class_index: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Read exact 16-bit code units from a method defined in an imported DEX.
    DexMethodCode {
        binary_id: String,
        class_index: usize,
        method_index: u32,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 128)]
        limit: usize,
    },
    /// Page Dalvik instruction and payload boundaries with encoded references.
    DexMethodInstructions {
        binary_id: String,
        class_index: usize,
        method_index: u32,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Persist the decoded instruction layout of a DEX method.
    DexPersist {
        binary_id: String,
        class_index: usize,
        method_index: u32,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read a pinned Dalvik instruction page. The offset is a row ordinal.
    DexRead {
        binary_id: String,
        class_index: usize,
        method_index: u32,
        artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Decompile a defined DEX method and save the result by digest.
    DexDecompile(DexMethodInput),
    /// Read verified pseudocode from a pinned Dalvik decompilation.
    DexReadDecompilation(DexDecompilationPageInput),
    /// Match a DEX native declaration to a named ELF export in the same APK.
    AndroidJniBinding {
        /// SHA-256 of the imported APK.
        binary_id: String,
        /// Index of the selected DEX in the original APK.
        dex_member_index: usize,
        /// Index of the selected ABI's ELF library in the original APK.
        elf_member_index: usize,
        /// Class definition index within the selected DEX.
        class_index: usize,
        /// Global method index within the selected DEX.
        method_index: u32,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read a saved Android JNI declaration and native export match.
    ReadAndroidJniBinding {
        binding_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Render saved native pseudocode using a verified Android JNI signature.
    AndroidJniRender {
        binding_id: String,
        /// Decompilation artifact ID for the binding's selected ELF export.
        native_artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Prepare a shared sweep of all methods defined in a DEX.
    DexSweepPrepare(BytecodeSweepPrepareInput),
    /// Decompile a bounded slice or run a full DEX sweep and publish the results.
    DexSweepRun(DexSweepRunInput),
    /// Read durable progress for a DEX sweep.
    DexSweepProgress(BytecodeSweepInput),
    /// Page DEX method selectors and pinned pseudocode IDs.
    DexSweepPage(BytecodeSweepPageInput),
    /// Page structural instructions in a Java method's Code array.
    JvmMethod {
        binary_id: String,
        method_index: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Decompile one JVM method and save the result by digest.
    JvmDecompile(JvmPseudocodeInput),
    /// Page a pinned JVM decompilation after restart.
    JvmReadDecompilation(JvmPseudocodePageInput),
    /// Prepare a resumable sweep of the methods in a JVM class or archive.
    JvmSweepPrepare(BytecodeSweepPrepareInput),
    /// Run one bounded slice of a JVM sweep.
    JvmSweepRun(MethodSweepRunInput),
    /// Read saved JVM sweep progress.
    JvmSweepProgress(BytecodeSweepInput),
    /// Page JVM sweep method results and artifact pins.
    JvmSweepPage(BytecodeSweepPageInput),
    /// Page class inputs and archive member evidence from a JVM sweep.
    JvmSweepClasses(BytecodeSweepPageInput),
    /// Page through validated operators and stack previews of a core WebAssembly function.
    WasmFunction {
        binary_id: String,
        index: u32,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Persist validated operator and stack state for a core WebAssembly function.
    WasmPersist {
        binary_id: String,
        index: u32,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read operators from an immutable WebAssembly function artifact.
    WasmRead {
        binary_id: String,
        index: u32,
        artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Validate and persist structured pseudocode for a WebAssembly function.
    WasmDecompile(WasmPseudocodeInput),
    /// Read a verified page of pinned WebAssembly pseudocode.
    WasmReadDecompilation(WasmPseudocodePageInput),
    /// Prepare a resumable pseudocode sweep of a core WebAssembly module.
    WasmSweepPrepare(BytecodeSweepPrepareInput),
    /// Process a bounded slice of a prepared WebAssembly sweep.
    WasmSweepRun(WasmSweepRunInput),
    /// Read durable WebAssembly sweep progress and coverage counts.
    WasmSweepProgress(BytecodeSweepInput),
    /// Page through WebAssembly function results and their pinned artifacts.
    WasmSweepPage(BytecodeSweepPageInput),
    /// Page decoded wordcode instructions in one Python `.pyc` code object.
    PycCode {
        binary_id: String,
        code_index: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 64)]
        limit: usize,
    },
    /// Decompile one Python `.pyc` code object and save the result by digest.
    PycDecompile(PycPseudocodeInput),
    /// Read a verified page of pinned Python `.pyc` pseudocode.
    PycReadDecompilation(PycPseudocodePageInput),
    /// Prepare a resumable sweep of a `.pyc`, `.pyz`, or PyInstaller executable.
    PycSweepPrepare(BytecodeSweepPrepareInput),
    /// Run one bounded slice of a Python bytecode sweep.
    PycSweepRun(MethodSweepRunInput),
    /// Read saved Python bytecode sweep progress.
    PycSweepProgress(BytecodeSweepInput),
    /// Page Python sweep code objects and saved pseudocode pins.
    PycSweepPage(BytecodeSweepPageInput),
    /// Page module inventory records of a Python bytecode sweep.
    PycSweepModules(BytecodeSweepPageInput),
    /// Decompile a `.pyc`, `.pyz`, or PyInstaller executable in one call.
    PycDump {
        /// File path or SHA-256 binary_id.
        target: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = store::default_max_input_bytes())]
        max_input_bytes: u64,
        /// Filter modules whose name contains this substring.
        #[arg(long)]
        module: Option<String>,
        /// Only decompile top-level PyInstaller entry scripts (`typecode == 's'`).
        #[arg(long)]
        scripts_only: bool,
        /// Filter to a single zero-based code_index inside each matched module.
        #[arg(long)]
        code_index: Option<usize>,
        /// Maximum number of matched modules to output.
        #[arg(long, default_value_t = 64)]
        max_modules: usize,
        /// Write reconstructed standalone `.py` files into this directory (Wave W4).
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        /// Print reconstructed Python pseudocode text instead of JSON.
        #[arg(long)]
        text: bool,
    },
    /// Capture an immutable snapshot of the regular files in a directory.
    SourceImport {
        path: PathBuf,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// List files and content digests in a captured source snapshot.
    SourceInventory {
        snapshot_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Find literal UTF-8 matches in a captured source snapshot.
    SourceSearch {
        snapshot_id: String,
        query: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Read an exact base64 byte range from a captured source file.
    SourceRead {
        snapshot_id: String,
        path: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 4096)]
        limit: usize,
    },
    /// Build an immutable Rust syntax index for a captured source snapshot.
    SourceBuildSymbols(SourceBuildSymbolsInput),
    /// Page through Rust declarations and reference sites for an exact name.
    SourceSymbols(SourceSymbolsInput),
    /// Page through the outer firmware components of an IPSW package.
    IpswInventory {
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Apple boot-chain, SEP and platform firmware: inspect, components,
    /// sep-apps, iboot-symbols, devicetree, trustcache, im4m, decrypt, select.
    Firmware(cuts::raw_firmware_cli::FirmwareCommand),
    /// Inspect bounded IMG4/IM4P wrapper metadata without reading its payload.
    Img4Inspect {
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        byte_offset: u64,
        #[arg(long, default_value_t = 64)]
        limit: usize,
    },
    /// Materialize an archive, disc, or visible PS4 CNT metadata member by index.
    Materialize {
        archive: PathBuf,
        index: usize,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// Materialize one architecture slice of a universal Mach-O image.
    MaterializeSlice {
        path: PathBuf,
        index: usize,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// Materialize the exact payload bytes of an IMG4 or IM4P wrapper.
    MaterializeImg4Payload {
        path: PathBuf,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// Expand a supported compressed plaintext IM4P payload.
    DecodeImg4Payload {
        path: PathBuf,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// List encoded CD-XA audio file numbers and channels in a raw sector-body stream.
    InspectXaAudio { path: PathBuf },
    /// Find structurally valid PlayStation TIM textures in a standalone or embedded file.
    ScanPsTim {
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = artifact::DEFAULT_TIM_SCAN_BYTES)]
        scan_bytes: u64,
        #[arg(long, default_value_t = artifact::DEFAULT_TIM_SCAN_LIMIT)]
        limit: usize,
    },
    /// Decode a PlayStation TIM texture at an original byte offset to an RGBA8 PNG.
    DecodePsTim {
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long)]
        palette_index: Option<usize>,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = artifact::DEFAULT_TIM_PNG_BYTES)]
        max_bytes: u64,
    },
    /// Find structurally valid PlayStation VAG audio in a standalone or embedded file.
    ScanPsVag {
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = artifact::DEFAULT_VAG_SCAN_BYTES)]
        scan_bytes: u64,
        #[arg(long, default_value_t = artifact::DEFAULT_VAG_SCAN_LIMIT)]
        limit: usize,
    },
    /// Decode one PlayStation VAG record to a linear native-rate PCM WAV.
    DecodePsVag {
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = artifact::DEFAULT_VAG_WAV_BYTES)]
        max_bytes: u64,
    },
    /// Decode one encoded CD-XA audio channel into a signed PCM WAV child.
    DecodeXaAudio {
        path: PathBuf,
        #[arg(long)]
        file_number: u8,
        #[arg(long)]
        channel: u8,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// Reopen a child source record by its origin ID.
    ChildOrigin {
        origin_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Materialize one UDIF disk image block map by index.
    MaterializeDmgVolume {
        path: PathBuf,
        index: usize,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// Read a page from an HFS Plus or HFSX catalog.
    HfsCatalog {
        path: PathBuf,
        /// JSON cursor returned in the previous page's next_cursor.
        #[arg(long, value_parser = parse_hfs_cursor)]
        cursor: Option<cuts::hfs::HfsCursor>,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Page entries in an APFS directory in the selected live checkpoint.
    ApfsDirectory {
        path: PathBuf,
        volume_oid: u64,
        #[arg(long, default_value_t = apfs::APFS_ROOT_INODE)]
        inode: u64,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Page verified physical mappings for a regular APFS data fork.
    ApfsFileExtents {
        path: PathBuf,
        volume_oid: u64,
        inode: u64,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Copy the supported APFS data fork of a regular file selected by inode.
    MaterializeApfsFile {
        path: PathBuf,
        volume_oid: u64,
        inode: u64,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = apfs::APFS_MAX_FILE_BYTES)]
        max_bytes: u64,
    },
    /// Apple platform operations: IPSW/OTA components, AEA/pbzx/Apple Archive,
    /// RTKit firmware, APFS volumes, snapshots, paths and file reads.
    Apple {
        path: PathBuf,
        /// components, identify, firmware, volumes, snapshots, list, stat, read, decode_pbzx,
        /// archive_entry, aea_inspect, aea_decrypt, aea_dmg_volume.
        operation: String,
        /// ZIP (IPSW) member to read in place, for the aea_* operations.
        #[arg(long)]
        member: Option<String>,
        /// AEA archive key: 64 hex digits, base64, or a key file path.
        #[arg(long)]
        aea_key: Option<String>,
        /// PEM P-256 private key that unwraps the archive's fcs-response key.
        #[arg(long)]
        aea_private_key: Option<PathBuf>,
        #[arg(long)]
        volume_oid: Option<u64>,
        #[arg(long)]
        snapshot_xid: Option<u64>,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        inode: Option<u64>,
        #[arg(long)]
        index: Option<usize>,
        #[arg(long)]
        offset: Option<usize>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        no_firmlinks: bool,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
        /// Archive-entry scan budget, default 1 GiB and maximum 64 GiB.
        #[arg(long)]
        max_scan_bytes: Option<u64>,
    },
    /// Copy the data fork of a selected HFS Plus or HFSX catalog file.
    MaterializeHfsFile {
        path: PathBuf,
        /// JSON locator returned for the desired catalog entry.
        #[arg(value_parser = parse_hfs_cursor)]
        locator: cuts::hfs::HfsCursor,
        #[arg(long, default_value = ".cuts/objects")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1_073_741_824)]
        max_bytes: u64,
    },
    /// Capture an immutable input once and return its content ID.
    Import {
        path: PathBuf,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = store::default_max_input_bytes())]
        max_input_bytes: u64,
    },
    /// Analyze one x86-64 or AArch64 function and persist its disassembly graph.
    Analyze {
        path: PathBuf,
        #[arg(long, value_parser = parse_address)]
        address: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 100_000)]
        max_instructions: usize,
        #[arg(long, default_value_t = 10_000)]
        max_blocks: usize,
        #[arg(long, default_value_t = store::default_max_input_bytes())]
        max_input_bytes: u64,
    },
    /// Analyze an already imported binary without copying it again.
    AnalyzeId {
        binary_id: String,
        #[arg(long, value_parser = parse_address)]
        address: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 100_000)]
        max_instructions: usize,
        #[arg(long, default_value_t = 10_000)]
        max_blocks: usize,
    },
    /// Lift a stored graph, build SSA, render pseudocode, and persist every stage.
    DecompileId {
        binary_id: String,
        #[arg(long, value_parser = parse_address)]
        address: u64,
        #[arg(long)]
        graph_artifact_id: Option<String>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read a bounded pseudocode page from one immutable decompilation.
    ReadDecompilation {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Read a bounded page of unresolved effects from a pinned decompilation.
    ReadDecompilationDiagnostics {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Read and verify a byte range of a pinned semantic JSON document.
    ReadSemanticDocument {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        artifact_id: String,
        /// Semantic document: ir, ssa, hir, go_recovery, or macho_cleanup.
        document: decomp_store::SemanticDocument,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = decomp_store::DEFAULT_SEMANTIC_PAGE_BYTES)]
        limit: usize,
    },
    /// Read a stored function graph, with bounded block pagination.
    Read {
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        artifact_id: Option<String>,
    },
    /// Discover function candidates and create a durable whole-image sweep.
    SweepPrepare {
        /// A binary ID, or a file path, which is imported on first use.
        binary_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = cuts::discovery::DiscoveryLimits::default().max_candidates)]
        max_candidates: usize,
        #[arg(long, default_value_t = cuts::discovery::DiscoveryLimits::default().max_instructions)]
        max_instructions: usize,
        #[arg(long, default_value_t = cuts::discovery::DiscoveryLimits::default().max_scan_bytes)]
        max_scan_bytes: usize,
    },
    /// Analyze and decompile discovered candidates: a bounded slice, or with
    /// --all every pending candidate in this one process.
    SweepRun {
        binary_id: String,
        sweep_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 8)]
        max_candidates: usize,
        /// Run until no candidate is pending or a bound below is reached.
        /// Progress is printed to stderr as JSON lines. An interrupted run
        /// is resumed by running the command again.
        #[arg(long)]
        all: bool,
        /// Worker threads for --all, from 1 to 64. Defaults to one less than
        /// the available cores.
        #[arg(long, requires = "all")]
        workers: Option<usize>,
        /// With --all: stop claiming candidates after this many seconds.
        #[arg(long, requires = "all")]
        time_budget: Option<f64>,
        /// With --all: record a candidate as failed after this many
        /// milliseconds. Defaults to 120000.
        #[arg(long, requires = "all")]
        candidate_deadline_ms: Option<u64>,
    },
    /// Run a durable whole-image sweep and write a TSV of pinned pseudocode.
    SweepExport(SweepExportArgs),
    /// Read the durable progress of a whole-image sweep.
    SweepProgress {
        binary_id: String,
        sweep_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page through discovered candidates and their stored results.
    SweepPage {
        binary_id: String,
        sweep_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Verify a page of saved sweep result records.
    SweepIntegrity {
        binary_id: String,
        sweep_id: String,
        #[arg(long, default_value = "native")]
        kind: sweep::SweepKind,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Page through executable bytes that discovery did not decode.
    SweepRanges {
        binary_id: String,
        sweep_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Page through Mach-O function-start records classified as inline data.
    SweepInlineData {
        binary_id: String,
        sweep_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Capture published sweep graphs and persist a reference index.
    XrefBuild {
        binary_id: String,
        sweep_id: String,
        /// Include supported static address computations and memory references.
        #[arg(long)]
        include_data: bool,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Read direct and inferred references to a target in a pinned index.
    XrefTo {
        binary_id: String,
        index_id: String,
        #[arg(value_parser = parse_address)]
        target: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// Read supported static data references from a pinned function graph.
    XrefFrom {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        graph_artifact_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 4)]
        limit: usize,
    },
    /// Read original file-backed bytes at a preferred native virtual address.
    ReadNativeBytes {
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 64)]
        length: usize,
        /// May return fewer bytes at the end of file backing.
        #[arg(long)]
        allow_short: bool,
    },
    /// Decode a bounded sequence of instructions with their original bytes.
    InstructionsAt {
        /// SHA-256 of an imported input or a selected native image ID.
        binary_id: String,
        #[arg(value_parser = parse_address)]
        address: u64,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        /// Decode 1 to 64 instructions starting at an instruction boundary.
        #[arg(long, default_value_t = 16)]
        count: usize,
    },
    /// Scan a stored ELF, PE, or Mach-O image and persist its string index.
    StringsBuild {
        binary_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page or search ASCII, UTF-8, and UTF-16LE strings of a native image.
    Strings {
        #[command(flatten)]
        filter: StringFilterInput,
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    /// List the functions whose instructions address matching strings.
    StringsXrefs {
        #[command(flatten)]
        filter: StringFilterInput,
        /// Pinned data-reference index. Defaults to the one covering most graphs.
        #[arg(long)]
        reference_index_id: Option<String>,
        /// Strings per page, from 1 to 32.
        #[arg(long, default_value_t = 8)]
        limit: usize,
        /// References listed per string, from 1 to 128.
        #[arg(long, default_value_t = 16)]
        max_references: usize,
    },
    /// Find sweep functions by name, start address, containing address, or status.
    Functions {
        binary_id: String,
        /// Sweep to search. Defaults to the sweep with the most results.
        #[arg(long)]
        sweep_id: Option<String>,
        /// Exact function name.
        #[arg(long)]
        name: Option<String>,
        /// Substring of the function name.
        #[arg(long)]
        name_contains: Option<String>,
        #[arg(long)]
        ignore_case: bool,
        /// Exact start address in hexadecimal.
        #[arg(long, value_parser = parse_address)]
        address: Option<u64>,
        /// Hexadecimal address anywhere inside a saved function body.
        #[arg(long, value_parser = parse_address)]
        containing: Option<u64>,
        /// One of complete, partial, unsupported, failed, or pending.
        #[arg(long)]
        status: Option<lookup::FunctionStatus>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        /// Saved graphs a --containing search may load, from 1 to 128.
        #[arg(long, default_value_t = lookup::DEFAULT_BODY_PROBES)]
        probe_limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Page ELF or Mach-O symbol tables, imports, or exports with file offsets.
    Symbols {
        binary_id: String,
        /// One of all, static, dynamic, imports, or exports.
        #[arg(long, default_value = "all")]
        view: symbols::SymbolView,
        /// Substring of the raw or demangled name.
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        ignore_case: bool,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// List the binaries, views, sweeps, and indexes present in a store.
    Catalog {
        /// Show one binary with up to 64 sweeps and indexes.
        #[arg(long)]
        binary_id: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 16)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Analyze, decompile, and print the first pseudocode page of one function.
    DecompileAt {
        binary_id: String,
        /// Function start address in hexadecimal.
        #[arg(value_parser = parse_address)]
        address: u64,
        /// Pseudocode lines to return, from 1 to 128.
        #[arg(long, default_value_t = 64)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Preview known function starts from one private copy of a native image.
    PreviewNativeFunctions {
        path: PathBuf,
        /// One to eight function addresses in hexadecimal, in output order.
        #[arg(required = true, num_args = 1..=native_preview::MAX_FUNCTIONS, value_parser = parse_address)]
        addresses: Vec<u64>,
        /// Select a member of a Mach-O fileset.
        #[arg(long)]
        fileset_ordinal: Option<usize>,
        /// Traversal instruction limit per function.
        #[arg(long, default_value_t = native_preview::PreviewLimits::default().max_instructions)]
        max_instructions: usize,
        /// Pseudocode line limit per function.
        #[arg(long, default_value_t = native_preview::PreviewLimits::default().max_lines)]
        max_lines: usize,
        /// Add up to 32 original instruction byte spans to observed (128 bytes per preview).
        #[arg(long, default_value_t = 0)]
        evidence_instructions: usize,
        /// Resume instruction evidence at this address; use the returned next_address.
        #[arg(long, value_parser = parse_address)]
        evidence_address: Option<u64>,
        #[arg(long, default_value_t = native_preview::MAX_INPUT_BYTES)]
        max_input_bytes: u64,
        /// Store used only to stage the private input copy.
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Find a function, import, or named address by name. One call from a path.
    FindFunction {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Raw or demangled name. Exact unless --contains is given.
        name: String,
        /// Match names that contain the text.
        #[arg(long)]
        contains: bool,
        #[arg(long)]
        ignore_case: bool,
        #[command(flatten)]
        page: PageArguments,
    },
    /// List discovered functions using a private copy without publishing a snapshot or index.
    PreviewFunctionInventory {
        path: PathBuf,
        #[command(flatten)]
        page: PageArguments,
        /// Start at this preferred address, before applying the page offset.
        #[arg(long, value_parser = parse_address)]
        from: Option<u64>,
        #[arg(long)]
        named_only: bool,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = native_preview::MAX_INPUT_BYTES)]
        max_input_bytes: u64,
    },
    /// Objective-C and Swift metadata of a Mach-O image (classes, methods,
    /// selectors, protocols, Swift types). One call from a path.
    Metadata {
        #[command(flatten)]
        target: OneCallTarget,
        /// summary, classes, class, categories, protocols, protocol, selectors, imp,
        /// senders, swift_types, swift_type, swift_protocols,
        /// swift_conformances or demangle.
        #[arg(long, default_value = "summary")]
        kind: String,
        /// Class, protocol, -[Class selector], selector, Swift type or symbol.
        #[arg(long)]
        name: Option<String>,
        /// Case-insensitive substring filter for list kinds.
        #[arg(long)]
        filter: Option<String>,
        #[command(flatten)]
        page: PageArguments,
        /// classes: methods listed per class row, 0 to 32 (default 3).
        #[arg(long)]
        methods: Option<usize>,
    },
    /// Find the function that contains an address. One call from a path.
    FunctionAt {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[arg(value_parser = parse_address)]
        address: u64,
    },
    /// Report executable bytes attributed to the bounded function index.
    FunctionCoverage {
        #[command(flatten)]
        target: OneCallTarget,
    },
    /// Decompile a whole function by name or address. One call from a path.
    Decompile {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// A name, or an address written with 0x. An address may be anywhere
        /// inside the function. Omit with --entry or --export.
        function: Option<String>,
        /// First pseudocode line to return.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Pseudocode bytes to return before paging, up to 1048576.
        #[arg(long, default_value_t = onecall::DEFAULT_DECOMPILE_BYTES)]
        max_bytes: usize,
        /// Return source bytes per line and a control address for conditional lines.
        #[arg(long)]
        evidence: bool,
        /// Treat an address as a function start without building the index.
        #[arg(long)]
        assume_entry: bool,
        /// Decompile the image's entry point instead of a named function.
        #[arg(long, conflicts_with_all = ["function", "export"])]
        entry: bool,
        /// Decompile the PE export with this exact, case-sensitive name from a
        /// linked PE image instead of a named function.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["function", "entry"])]
        export: Option<String>,
        /// Print only the pseudocode text instead of the JSON result.
        #[arg(long)]
        text: bool,
        /// Rendering style: `forensic` (default, keeps inline provenance) or `handwritten` (Wave 9 clean C++17).
        #[arg(long, default_value = "forensic")]
        style: String,
        /// NEON vector rendering style for `--style handwritten`: `vector-ops` (default) or `intrinsics`.
        #[arg(long, default_value = "vector-ops")]
        neon_style: String,
    },
    /// List references to a function, import, or address. One call from a path.
    Xrefs {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        function: FunctionArgument,
        #[command(flatten)]
        page: PageArguments,
    },
    /// List the functions that call a function, jump to it, or branch into
    /// it (via: call, tail_jump, conditional_branch, or through a named
    /// pointer slot). One call from a path.
    Callers {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        function: FunctionArgument,
        #[command(flatten)]
        page: PageArguments,
    },
    /// List the functions and imports a function calls, jumps to, or
    /// branches into (via says which). One call from a path.
    Callees {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        function: FunctionArgument,
        #[command(flatten)]
        page: PageArguments,
    },
    /// Find strings and the functions that reference them. One call from a path.
    FindString {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Text the string must contain.
        text: String,
        #[arg(long)]
        ignore_case: bool,
        /// Keep only strings equal to the text.
        #[arg(long)]
        exact: bool,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Strings per page, from 1 to 32.
        #[arg(long, default_value_t = onecall::DEFAULT_STRING_PAGE)]
        limit: usize,
        /// References listed per string, from 1 to 128.
        #[arg(long, default_value_t = onecall::DEFAULT_STRING_REFERENCES)]
        max_references: usize,
    },
    /// Build the function, reference, and string indexes of a binary ahead of use.
    Prepare {
        #[command(flatten)]
        target: OneCallTarget,
        /// Skip the string index.
        #[arg(long)]
        no_strings: bool,
        /// Run to completion regardless of --budget-ms.
        #[arg(long)]
        wait: bool,
    },
    /// Query an Apple kernelcache (IM4P, raw, or kernel collection): kexts,
    /// system calls, Mach traps, MIG routines, IOKit classes and vtables,
    /// inferred names, fixed-up pointers, and callers across kexts.
    Kernel {
        path: PathBuf,
        /// summary, kexts, syscalls, mach-traps, mig, classes, names, find,
        /// pointer, or callers.
        #[arg(long, default_value = "summary")]
        view: cuts::kernel_query::View,
        /// Restrict to one image by bundle identifier.
        #[arg(long)]
        kext: Option<String>,
        /// Substring filter, or for find and callers a name or 0x address.
        #[arg(long)]
        query: Option<String>,
        #[arg(long, value_parser = parse_address)]
        address: Option<u64>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = cuts::kernel_query::DEFAULT_PAGE)]
        limit: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Sweep every kext of a kernelcache (or the --kext ones) as durable,
    /// resumable per-image sweeps and report per-kext status.
    KernelSweep {
        path: PathBuf,
        #[arg(long)]
        kext: Vec<String>,
        #[arg(long)]
        workers: Option<usize>,
        /// Seconds for the whole run; images not reached stay pending.
        #[arg(long)]
        time_budget: Option<f64>,
        #[arg(long)]
        candidate_deadline_ms: Option<u64>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = store::default_max_input_bytes())]
        max_input_bytes: u64,
    },
    /// Where a value comes from inside one function (backward data flow).
    /// One call from a path.
    ValueOrigin {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Address of the instruction asked about, written with 0x.
        #[arg(value_parser = parse_address)]
        at: u64,
        /// arg:N (argument N of the call at AT, 1 is the first), target,
        /// return, store, store-address, or reg:NAME.
        #[arg(long)]
        what: String,
    },
    /// Where a parameter or a call result goes inside one function (forward
    /// data flow). One call from a path.
    ValueUses {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Address of an instruction in the function (the call for result),
        /// written with 0x.
        #[arg(value_parser = parse_address)]
        at: u64,
        /// param:N (parameter N of the function, 1 is the first) or result.
        #[arg(long)]
        what: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Uses per page, from 1 to 256.
        #[arg(long, default_value_t = onecall::dataflow::DEFAULT_USES_PAGE)]
        limit: usize,
    },
    /// What each direct caller passes as argument N of a function. One call
    /// from a path.
    CallerArgs {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        function: FunctionArgument,
        /// The argument number, 1 to 32; 1 is the first argument.
        #[arg(long)]
        arg: u32,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Call sites per page, from 1 to 32.
        #[arg(long, default_value_t = onecall::dataflow::DEFAULT_SITES_PAGE)]
        limit: usize,
    },
    /// Find a byte pattern: hex bytes, ?? any byte, ? any nibble. One call from a path.
    SearchBytes {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Hex bytes, for example "48 8b ?? 05 4?".
        pattern: String,
        /// mapped (default: bytes a loader maps) or file (every byte).
        #[arg(long)]
        scope: Option<String>,
        /// Only the sections of this name.
        #[arg(long)]
        section: Option<String>,
        /// Only mapped bytes at virtual addresses 0xSTART..0xEND (end exclusive).
        #[arg(long)]
        range: Option<String>,
        #[command(flatten)]
        paging: SearchPaging,
    },
    /// Find an instruction sequence, for example "mov r64, imm; call ->malloc".
    #[command(name = "search-insns")]
    SearchInstructions {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Instructions separated by ;, each a mnemonic and operand constraints.
        pattern: String,
        /// auto (stored sweep graphs when a sweep exists, else linear), functions, or linear.
        #[arg(long, default_value = "auto")]
        source: String,
        /// Linear source: decode only this executable section.
        #[arg(long)]
        section: Option<String>,
        #[command(flatten)]
        paging: SearchPaging,
    },
    /// Find a constant in code (immediates, addresses, built values) and data.
    #[command(name = "search-const")]
    SearchConstants {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// The value: decimal or 0x hexadecimal, negative allowed.
        value: Option<String>,
        /// A well-known constant instead of a value (--list lists them).
        #[arg(long)]
        name: Option<String>,
        /// List the well-known constants.
        #[arg(long)]
        list: bool,
        /// Data width in bits: 8, 16, 32 or 64.
        #[arg(long)]
        width: Option<u32>,
        /// Data byte order: little, big or both.
        #[arg(long)]
        endian: Option<String>,
        /// code, data or both (default).
        #[arg(long = "where")]
        place: Option<String>,
        /// Also match memory displacements.
        #[arg(long)]
        displacements: bool,
        /// Also search executable sections for data words.
        #[arg(long)]
        data_in_code: bool,
        /// auto, functions, or linear (code hits).
        #[arg(long, default_value = "auto")]
        source: String,
        #[command(flatten)]
        paging: SearchPaging,
    },
    /// Save names, comments, variable names, notes and tags about a binary
    /// (one edit from flags, or a batch with --edits), applied atomically.
    /// Later one-call answers show them beside the observed names.
    Annotate {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::annotations::cli::AnnotateArgs,
    },
    /// List or search a binary's saved annotations, or the history of one.
    Annotations {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::annotations::cli::ListArgs,
    },
    /// Export a binary's saved annotations as one JSON document.
    AnnotationsExport {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::annotations::cli::ExportArgs,
    },
    /// Import a document written by annotations-export, as one revision.
    AnnotationsImport {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::annotations::cli::ImportArgs,
    },
    /// Compare two builds of one binary: matched, changed, added and removed
    /// functions, and what differs inside a matched pair. One call from two
    /// paths or binary IDs; repeat the same call while it answers preparing.
    Diff(DiffArgs),
    /// Run a function in cuts's emulator (its lifted IR, never the host
    /// processor) with arguments; report why it stopped, the return value,
    /// the calls made and the memory written. One call from a path.
    Emulate {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        function: FunctionArgument,
        #[command(flatten)]
        emulation: onecall::emulate::EmulateArgs,
    },
    /// Run a function in cuts's emulator until an address is reached (the
    /// Nth time) and show the registers and memory there. One call from a
    /// path.
    EmulateUntil {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        function: FunctionArgument,
        #[command(flatten)]
        emulation: onecall::emulate::EmulateArgs,
        /// Stop when execution reaches this instruction address (0x...).
        #[arg(long, value_parser = parse_address)]
        until: u64,
        /// Stop at the Nth arrival (1 to 1,000,000).
        #[arg(long, default_value_t = 1)]
        hit: u32,
        /// Memory to show there: 0xADDR:LEN, arg:N:LEN or reg:NAME:LEN (LEN
        /// up to 4096). Repeatable, at most 16.
        #[arg(long)]
        show: Vec<String>,
    },
    /// Import names, comments, functions and types from an IDA .idc or .map
    /// file, a Ghidra XML export, an nm-style symbol list or CSV into the
    /// binary's annotations, as one revision (--dry-run reports first).
    InteropImport {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::interop::cli::ImportArgs,
    },
    /// Export the binary's annotations as an IDAPython or Ghidra script, a
    /// MAP file, an nm-style symbol list or CSV.
    InteropExport {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::interop::cli::ExportArgs,
    },
    /// Define C types (struct, union, enum, typedef) for a binary; reports
    /// each field's offset under the binary's ABI.
    TypesDefine {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::types::cli::DefineArgs,
    },
    /// List, search and read a binary's types, signatures and applied types,
    /// or the built-in library.
    Types {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::types::cli::ListArgs,
    },
    /// Apply a function signature, a variable type or a global type.
    TypesApply {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::types::cli::ApplyArgs,
    },
    /// Load DWARF (from the ELF or a separate debug file) or a PDB by path,
    /// check that it matches the binary, and import it.
    TypesLoad {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::types::cli::LoadArgs,
    },
    /// Remove types, signatures, applied types or a debug import.
    TypesRemove {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::types::cli::RemoveArgs,
    },
    /// Connect to a live debug server you started (gdbserver, lldb-server
    /// gdbserver, QEMU's gdbstub) over a Unix socket path or the standard
    /// input and output of a command after `--`, run the --do actions in
    /// order (breakpoints, continue, step, registers, memory), and report
    /// each stop with cuts's function and pseudocode line at the pc. cuts
    /// makes no network connection and does not start the program itself.
    Debug {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        #[command(flatten)]
        debug: onecall::debugger::DebugArgs,
    },
    /// Assemble x86-64 or AArch64 instructions at an address, checked by
    /// decoding them again. The target is a binary (its architecture and
    /// names) or the word x86_64 or aarch64. Saves nothing.
    Assemble {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::patch::cli::AssembleArgs,
    },
    /// Change a named patch set of a binary: replace bytes, assemble
    /// instructions or fill at an address, remove an operation, or drop the
    /// set. One call is one new version; nothing is written to the file.
    Patch {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::patch::cli::PatchArgs,
    },
    /// List a binary's patch sets, or one set's operations.
    Patches {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::patch::cli::PatchesArgs,
    },
    /// Disassembly and pseudocode diff of every function a patch set touches.
    PatchPreview {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::patch::cli::PreviewArgs,
    },
    /// Write a patched copy of the binary to a new path and report every
    /// changed file offset.
    PatchWrite {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::patch::cli::WriteArgs,
    },
    /// List the C++ classes the image's RTTI names (MSVC or Itanium), with
    /// bases and vtable counts, and tables found only from constructors'
    /// stores (inferred). Paged. One call from a path.
    Classes {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// Only classes whose name contains this text (case-insensitive).
        #[arg(long)]
        query: Option<String>,
        /// First row to return (the previous answer's next_offset).
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Rows per page (1 to 500).
        #[arg(long, default_value_t = cuts::classes::tools::DEFAULT_LIMIT)]
        limit: usize,
    },
    /// Read one C++ class: bases, derived classes, vtables with the function
    /// in each slot, constructors, destructors, methods, and where each fact
    /// came from. One call from a path.
    Class {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        detail: DetailArgument,
        /// The class as list_classes names it, its raw name, or 0xADDRESS of
        /// its type descriptor, typeinfo or a vtable.
        class: String,
        /// First slot of each vtable to return.
        #[arg(long, default_value_t = 0)]
        slot_offset: usize,
        /// Slots per vtable (1 to 1024).
        #[arg(long, default_value_t = cuts::classes::tools::DEFAULT_SLOT_LIMIT)]
        slot_limit: usize,
    },
    /// Build library signature sets from static libraries or object files
    /// (or --system: the libraries installed here) into the store.
    LibsigBuild(cuts::libsig::cli::BuildArgs),
    /// Match the store's library signature sets against a binary and show
    /// the names found in later answers.
    LibsigApply {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::libsig::cli::ApplyArgs,
    },
    /// List the library signature matches of a binary.
    LibsigMatches {
        #[command(flatten)]
        target: OneCallTarget,
        #[command(flatten)]
        args: cuts::libsig::cli::MatchesArgs,
    },
    /// Recursively pack all `.a`/`.o` archives in an SDK build directory (ESP-IDF, STM32Cube, Arduino, Linux) into one cross-arch `.libsig` file (`xtensa`, `riscv32`, `arm32`, `x86_64`, `aarch64`).
    LibsigPackSdk {
        /// SDK build/lib directory containing `.a` or `.o` archives.
        sdk_dir: PathBuf,
        /// Target architecture (`xtensa`, `riscv32`, `arm32`, `x86_64`, `aarch64`, `x86`).
        #[arg(long)]
        arch: String,
        /// Optional pack name (defaults to directory name).
        #[arg(long)]
        name: Option<String>,
        /// Output `.libsig` file path.
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
    },
    /// Inspect or decompile Lua 5.1-5.4 / LuaJIT / Cocos `.jsc`/`.luac` bytecode.
    LuaDump {
        path: PathBuf,
        #[arg(long)]
        proto: Option<usize>,
        #[arg(long)]
        xxtea_key: Option<String>,
        #[arg(long)]
        xxtea_sign: Option<String>,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or decompile React Native Hermes `.hbc` bytecode into JavaScript (accepts `.hbc`, `.bundle`, `.apk`, `.xapk`, `.apks`, `.aab`).
    HermesDump {
        path: PathBuf,
        #[arg(long)]
        function: Option<u32>,
        #[arg(long)]
        inspect_only: bool,
        /// Hide `node_modules` / framework boilerplate lines from emitted JS output.
        #[arg(long)]
        app_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Unity IL2CPP `global-metadata.dat` (or `.data`/`.br`/`.unityweb`) and optionally recover native VAs or WebGL WASM func indices.
    Il2cppInspect {
        metadata: PathBuf,
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Filter methods/types by assembly (`user` for game-author assemblies, or a DLL name like `Assembly-CSharp.dll`).
        #[arg(long)]
        assembly: Option<String>,
        /// Emit structured classes, fields, and methods grouped per assembly.
        #[arg(long)]
        types: bool,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 64)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Decompile a Unity IL2CPP method from `libil2cpp.so` / `GameAssembly.dll` using `global-metadata.dat`.
    Il2cppDecompile {
        binary: PathBuf,
        #[arg(long)]
        metadata: PathBuf,
        #[arg(long)]
        method: String,
        #[arg(long)]
        apply_annotations: bool,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Flutter/Dart AOT snapshot or `libapp.so` and optionally decompile a Dart function.
    DartInspect {
        path: PathBuf,
        #[arg(long)]
        decompile: Option<String>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect/extract an Unreal Engine `.pak` or decompile an `.uasset` Kismet Blueprint VM export.
    UnrealDump {
        path: PathBuf,
        #[arg(long)]
        export: Option<usize>,
        #[arg(long)]
        extract: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        aes_key: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 64)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Statically detect or unpack a UPX-compressed ELF/PE executable (NRV2B/2D/2E/LZMA + CT).
    UpxUnpack {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// De-obfuscate OLLVM/Hikari control-flow flattening, MBA math, and `.init_array` encrypted strings.
    Deobfuscate {
        path: PathBuf,
        #[arg(long)]
        function: String,
        #[arg(long)]
        emulate_init: bool,
        /// Apply pure-Rust Dead Store Elimination (DSE) over lifted pseudocode.
        #[arg(long)]
        dse: bool,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or decompile SPIR-V / DXBC GPU shaders to GLSL 450.
    SpirvDump {
        path: PathBuf,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or decompile Ethereum EVM bytecode into Solidity-like source.
    EvmDump {
        path: PathBuf,
        #[arg(long)]
        function: Option<String>,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or decompile Linux eBPF / Solana sBPF bytecode into typed C.
    EbpfDump {
        path: PathBuf,
        #[arg(long)]
        section: Option<String>,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Decompile classic 16-bit NE (Windows 3.x) or 16/32-bit LE/LX executables into C.
    LegacyDump {
        path: PathBuf,
        #[arg(long)]
        function: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Decode an Android binary XML (`AXML`, e.g. `AndroidManifest.xml`) directly or inside an `.apk`/`.zip`.
    AxmlDump {
        path: PathBuf,
        #[arg(long)]
        member: Option<String>,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or extract nodes from a UnityFS asset bundle (`data.unity3d`, `.bundle`) directly or inside an `.apk`/`.zip`.
    UnityfsInspect {
        path: PathBuf,
        #[arg(long)]
        member: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        extract: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Inspect or unpack a Unity WebGL container (`UnityWebData1.0`, `.data`, `.br`, `.gz`, `.unityweb`) or decompress `.wasm.br`/`.wasm.gz`.
    WebglUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        inspect_only: bool,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Inspect or export Unity `Texture2D` (PNG), `Sprite` slices + `spritesheet.json`, `AudioClip` (`.m4a`/`.ogg`/`.mp3`/`.wav`/`.fsb`), `TextAsset`, `Font`, and `Mesh` (`.obj`/`.glb`) assets.
    #[command(alias = "bundle-unpack")]
    UnityAssets {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "all")]
        kind: String,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long)]
        raw_fallback: bool,
        #[arg(long)]
        json: bool,
    },
    /// Export a complete Unity WebGL or Android `.xapk`/`.apk` -> HTML5 port kit (textures, cropped sprites + spritesheet.json, audio, text assets, fonts, 3D meshes OBJ+GLB, Addressables catalog, scene hierarchy, and IL2CPP scripts/type-layouts).
    UnityHtml5Kit {
        path: PathBuf,
        #[arg(long)]
        wasm: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "user")]
        assembly: String,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        decompile_user: usize,
        #[arg(long)]
        raw_fallback: bool,
        /// Bake Spine 2D `.atlas`/`.json`/`.skel` rigs to PNG under `spine_baked/`.
        #[arg(long)]
        bake_spine: bool,
        /// Emit a zero-CDN interactive `preview/index.html` asset viewer.
        #[arg(long)]
        html_preview: bool,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Unpack Wwise SoundBank (`.bnk` / `BKHD`) or File Package (`.pck` / `AKPK`) `.wem` media entries (wrapping PCM directly to `.wav`).
    WwiseUnpack {
        path: PathBuf,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Unwrap Cocos Creator `.jsc` (raw/signed XXTEA -> gzip/zlib -> JS/V8/Lua) with strictly static ELF key discovery on `libcocos*.so`.
    CocosJsc {
        path: PathBuf,
        #[arg(long)]
        xxtea_key: Option<String>,
        #[arg(long)]
        xxtea_sign: Option<String>,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 512)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or unpack a Godot Engine `.pck` (`GDPC` v1–v4) archive, decoding `.ctex`/`.stex` textures, `.oggstr`/`.mp3str` audio, and `.gdc` scripts.
    GodotUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        raw_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Decompile a compiled Godot `.gdc` (`GDSC` v11–v14 & Godot 4 v100) binary script into readable GDScript `.gd` source.
    GdcDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile V8 cached bytecode (bytenode `.jsc`) or QuickJS bytecode into JavaScript (`.js`).
    JsvmDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or extract an Unreal Engine 5 Zen IOStore (`.utoc` + `.ucas`) archive and Zen package headers.
    Ue5Utoc {
        path: PathBuf,
        #[arg(long)]
        ucas: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        aes_key: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Unpack RPG Maker RGSS (`.rgssad`/`.rgss2a`/`.rgss3a`), Ruby Marshal (`Scripts.rvdata2`), or Ruby YARV (`YARB`) into `.rb`.
    RgssRuby {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Roblox / Open-Source Luau bytecode (`v3..=v6`) into typed `.luau`.
    LuauDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Squirrel VM bytecode (`.cnut`) into `.nut`.
    SquirrelDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile DirectX `DXBC` (SM4/SM5) or `DXIL` (SM6) shaders into readable HLSL (`.hlsl`).
    HlslDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Apple `metallib` (`MTLB` + AIR) shader libraries into Metal Shading Language (`.metal`).
    MetalDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile AutoIt v3 (`.a3x` / PE overlay) or packaged PowerShell/Batch wrappers into `.au3`/`.ps1`/`.bat`.
    WinscriptDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Erlang/Elixir `BEAM` (`.beam`) modules into `.erl` or `.ex`.
    BeamDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile PHP Zend OPcache (`OPCACHE\0`) into `.php` (or detect ionCube/SourceGuardian loader stubs).
    PhpOpcache {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Perl `B::Bytecode` (`PLBC`) or TclPro `.tbc` bytecode into `.pl`/`.tcl`.
    PerltclDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Sui/Aptos Move VM (`.mv`) bytecode into `.move`.
    MoveDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct Solana SBF ELF programs into Anchor Rust (`.rs`) and `idl.json`.
    SolanaAnchor {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decompile Starknet Sierra JSON contract classes into Cairo 2 (`.cairo`).
    CairoDump {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct Go native binaries (`gopclntab`) into idiomatic `.go` packages and `go.mod`.
    GoAst {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        package_filter: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_functions: usize,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        /// Include full `.go` file sources in stdout JSON even when `--output-dir` is set.
        #[arg(long)]
        inline_source: bool,
    },
    /// Reconstruct Rust native binaries (`_R` v0 & legacy) into idiomatic `.rs` modules and `Cargo.toml`.
    RustAst {
        path: PathBuf,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        crate_filter: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_functions: usize,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        include_crt: bool,
        #[arg(long)]
        verify_syntax: bool,
    },
    /// Reconstruct Delphi/Object Pascal PE executables (`TPF0` `.dfm` + VMT) into `.pas` and `.dfm`.
    DelphiAst {
        path: PathBuf,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Reconstruct Visual Basic 6 (`VB5!` P-Code / Native) PE executables into `.vbp`/`.frm`.
    Vb6Dump {
        path: PathBuf,
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    /// Reconstruct Zig, Nim, Dlang, OCaml, Haskell, or Fortran native binaries into idiomatic source files.
    NativeLangAst {
        path: PathBuf,
        #[arg(long, default_value = "auto")]
        lang: String,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        max_functions: usize,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
    },
    /// Convert a Spine 2D binary skeleton (`.skel` 3.8 / 4.x) into Spine `.json`.
    SpineJson {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// One-shot DFIR malware triage (entropy, MD5/SHA1/SHA256/imphash/Rich/TLSH, Authenticode, IOC, optional STIX 2.1).
    MalwareTriage {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        ioc_db: Option<PathBuf>,
        #[arg(long)]
        export_stix2: Option<PathBuf>,
    },
    /// Compile offline threat-intel CSV/JSON (CC BY 4.0) into a binary `.cuts-ioc` lookup table.
    IocDbBuild {
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "Infoblox Threat Intelligence (CC BY 4.0)")]
        attribution: String,
    },
    /// Resolve dynamic API hash constants (`ROR13`/`DJB2`/`FNV1a`/`CRC32`/`Murmur3`/`Jenkins`).
    ApiHashResolve {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        extra_dll: Option<PathBuf>,
    },
    /// Recover stack strings, single-/multi-byte XOR, sub, Base64, UTF-16LE, and RC4 indicators.
    StringDecode {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
    },
    /// Scan a file (or password-protected ZIP in RAM) against built-in and custom YARA rules.
    YaraScan {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        emit_draft: bool,
    },
    /// Map imports, resolved API hashes, and decoded strings to MITRE ATT&CK techniques.
    CapaMap {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Statically inspect Office OLE2/OOXML macros, PDF streams, `.lnk`, `.msi`, `.hta`, `.vbs`, and `.vbe`.
    DropperTriage {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
    },
    /// Statically detect packers and carve plain or single-byte XOR embedded PE payloads.
    AutoUnpack {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Extract embedded C2/runtime JSON, key=value, decoded-string, or explicit RC4 configs.
    ConfigExtract {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        rc4_key: Option<String>,
    },
    /// Build a 128-lane MinHash + 16x8 LSH `.cuts-sim` similarity index from a directory.
    SimIndex {
        dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Query a `.cuts-sim` index for nearest binary variants.
    SimMatch {
        path: PathBuf,
        #[arg(long)]
        index: PathBuf,
        #[arg(long, default_value_t = 0.15)]
        min_score: f64,
        #[arg(long, default_value_t = 10)]
        top_k: usize,
        #[arg(long)]
        zip_password: Option<String>,
    },
    /// Clean-room triage of Windows Minidump (`MDMP`) and Linux ELF64 `ET_CORE` dumps.
    MemTriage {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
    },
    /// Static source-to-sink taint flow audit for command injection, overflow, and loader risks.
    TaintAudit {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
    },
    /// Inspect UEFI Firmware Volumes (`_FVH`), FFS entries, PE modules, and SMM/protocol GUIDs.
    UefiTriage {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
    },
    /// Inspect or unpack IoT firmware filesystems (SquashFS v4 `hsqs`, JFFS2 `0x1985`, UBIFS `0x06101831`, CPIO `070701`).
    IotFs {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
    },
    /// Append a PE32/PE32+ section (`--shift-headers`, overlay preservation, checksum update).
    PeAddSection {
        path: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = "rx")]
        perms: String,
        #[arg(long)]
        shift_headers: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Non-destructively insert a new DLL import (`.cuts_imp`, clears Bound Import).
    PeAddImport {
        path: PathBuf,
        #[arg(long)]
        dll: String,
        #[arg(long = "func", required = true)]
        funcs: Vec<String>,
        #[arg(long, default_value = ".cuts_im")]
        section_name: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Rebuild a PE Import Directory from a resolved RAM-dump IAT JSON map (`{ "0xva": "dll!func" }`).
    PeRebuildIat {
        path: PathBuf,
        #[arg(long)]
        iat_map: PathBuf,
        #[arg(long)]
        oep: Option<String>,
        #[arg(long)]
        fix_unmapped_dump: bool,
        #[arg(long)]
        disable_aslr: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Inspect PE Authenticode `WIN_CERTIFICATE` PKCS#7 metadata and X.509 certificate chain.
    AuthenticodeInspect { path: PathBuf },
    /// Verify PE Authenticode Image Digest (including PE Overlay) and signature offline.
    AuthenticodeVerify {
        path: PathBuf,
        #[arg(long)]
        trust_store: Option<PathBuf>,
    },
    /// Sign a PE executable using an explicit developer ECDSA P-256 certificate & PKCS#8 key PEM.
    AuthenticodeSign {
        path: PathBuf,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Add a `DT_NEEDED` entry to an ELF64 LE binary via a new page-aligned `PT_LOAD` segment.
    ElfAddNeeded {
        path: PathBuf,
        #[arg(long)]
        soname: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Insert an `LC_LOAD_DYLIB` entry into a Mach-O 64 LE binary (+ optional ad-hoc signature refresh).
    MachoAddDylib {
        path: PathBuf,
        #[arg(long)]
        install_name: String,
        #[arg(long)]
        refresh_adhoc_sign: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Differential equivalence verification: compile reconstructed C++17 functions and compare outputs bit-for-bit against `cuts emulate` (`x86_64`, `aarch64`, `xtensa`, `riscv32`).
    #[command(visible_alias = "verify-equiv")]
    VerifyEquivalence {
        /// Path to the original native binary (`.so`, `.exe`, `.dll`, `.dylib`).
        binary: PathBuf,
        /// Path to the reconstructed `--compilable` C++17 project directory.
        #[arg(long)]
        project: PathBuf,
        #[arg(long, default_value_t = 24)]
        max_functions: usize,
        #[arg(long, default_value_t = 16)]
        vectors: usize,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Audit one native binary or a directory of binaries for `partial` rates, diagnostic reasons, and top unmodeled AArch64 opcodes.
    PartialAudit {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 2048)]
        max_functions: usize,
        #[arg(long)]
        full: bool,
        #[arg(long, default_value_t = 50)]
        top_opcodes: usize,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        healthy_only: bool,
    },
    /// Emit a clean multi-file C99 project + `readability_report.json` via the 7-pass pipeline.
    CleanEmit {
        path: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "hand-written")]
        style: String,
        #[arg(long)]
        with_report: bool,
        #[arg(long, default_value_t = 64)]
        max_functions: usize,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        include_crt: bool,
        #[arg(long)]
        verify_compile: bool,
    },
    /// Statically audit a Windows kernel driver (`.sys` WDM/KMDF/Minifilter) for IOCTL `CTL_CODE`s and BYOVD risks.
    WinDriverAudit {
        path: PathBuf,
        #[arg(long)]
        zip_password: Option<String>,
        #[arg(long)]
        export_stix2: Option<PathBuf>,
    },
    /// Semantically diff two binaries or C sources for 1-Day security patches or game-update RVA migrations.
    PatchAudit {
        old_path: PathBuf,
        new_path: PathBuf,
        #[arg(long, default_value = "security")]
        focus: String,
        #[arg(long, default_value_t = 64)]
        max_pairs: usize,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Devirtualize simple stack-VM bytecode or simplify nested MBA expressions via bounded pure-Rust E-graph.
    VmDevirt {
        path: Option<PathBuf>,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long)]
        expr: Option<String>,
        #[arg(long, default_value_t = 256)]
        max_handlers: usize,
        #[arg(long)]
        out_c: Option<PathBuf>,
        /// Run bounded concolic VM dispatcher trace lifting (`VIP`/`VSP` DSE).
        #[arg(long)]
        trace_concolic: bool,
        /// Optionally query `integrations/triton-sidecar/` if present.
        #[arg(long)]
        use_triton: bool,
        #[arg(long, default_value_t = 250_000)]
        max_trace_insns: usize,
    },
    /// Slice backward from a faulting IP or Windows Minidump (`.dmp`) exception to unchecked inputs on Clean-C.
    CrashSlice {
        path: PathBuf,
        #[arg(long)]
        crash_ip: Option<String>,
        #[arg(long)]
        minidump: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Inspect a split Android package (`.xapk`, `.apks`, `.aab`, or nested-APK `.zip`) without extracting to disk.
    XapkInspect { path: PathBuf },
    /// Locate and de-obfuscate plain or disguised/index-shifted IL2CPP metadata inside `.dat`, `.apk`, or `.xapk` packages.
    Il2cppRecover {
        path: PathBuf,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Include resolved MetadataRegistration type, property, and field-offset summaries in JSON output.
        #[arg(long)]
        with_types: bool,
        /// Disable in-memory ELF `DT_RELA`/`DT_REL`/`DT_RELR`/`APS2` pointer relocation overlay.
        #[arg(long)]
        no_reloc_overlay: bool,
    },
    /// Recover schema-less Google FlatBuffers (`.fbs` + `.json`) from `.bytes`, directories, UnityFS `.bundle`, or `.xapk`.
    FlatbuffersRecover {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 32)]
        max_items: usize,
    },
    /// Decode Unity Addressables `catalog.json` or binary `catalog.bin` locator keys, buckets, and entries from `.json`, `.bin`, `.apk`, or `.xapk`.
    UnityAddressables {
        path: PathBuf,
        #[arg(long, default_value_t = 128)]
        max_entries: usize,
    },
    /// Inspect or unpack a GameMaker IFF `FORM` (`data.win`/`game.unx`/`game.droid`) container and decompile GML VM bytecode to `.gml`.
    GamemakerUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Unpack a Ren'Py `RPA-3.0`/`2.0` `.rpa` archive or decompile a compiled `.rpyc` (`RENPY RPC2`) script into `.rpy`.
    RenpyUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Detect Nuitka C-compiled Python binary markers, compiled `modulecode_*` modules, and constant string pools.
    NuitkaInspect { path: PathBuf },
    /// Inspect or unpack a Defold HTML5 archive (`archive_files.json`, `game.arci` v4/v5, split `game*.arcd` LZ4 chunks, `game.dmanifest`).
    DefoldUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        include_other: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or extract images, sounds, SymbolClass names, AVM1/AVM2 scripts from a Flash `.swf` (`FWS`/`CWS`/`ZWS`).
    SwfUnpack {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or unpack Emscripten `file_packager` `.data`+`.js`, ZIP-in-`.data`, or `FPAK` game containers.
    EmscriptenUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Auto-detect ANY web game engine (Unity, Godot, Defold, Flash SWF, Emscripten/WASM, Cocos, Construct, GameMaker, PlayCanvas, GDevelop, Phaser, PixiJS, RPG Maker) and inspect or extract a unified HTML5 kit.
    GameKit {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Non-destructively copy and slim a JS/HTML5 game directory (decodes Cocos `.cconb`, decrypts RPG Maker `.rpgmvp`/`.png_`, extracts inline base64 data-URIs, strips `.map` junk, and patches offline `sdk-stub.js`).
    WebSlim {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 4096)]
        min_data_uri_bytes: usize,
        #[arg(long)]
        no_offline_sdk: bool,
        #[arg(long)]
        extract_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Compute cryptographic digests (MD5/128, SHA-1/160, SHA-256, SHA-512, SHA3, Keccak-256, BLAKE2b, SHAKE128/256 128/512/1024/1028/N-bit) or HMAC.
    Hash {
        path: Option<PathBuf>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        hex: Option<String>,
        #[arg(long, default_value = "all")]
        algo: String,
        #[arg(long)]
        bits: Option<usize>,
        #[arg(long)]
        hmac_key_hex: Option<String>,
    },
    /// Scan a binary for cryptographic constants (secp256k1, P-256, AES, SHA-256/512, MD5, Keccak, BLAKE2b, XXTEA) and optionally run emulator digest oracle.
    CryptoScan {
        path: PathBuf,
        #[arg(long)]
        verify: bool,
    },
    /// Verify/recover secp256k1 ECDSA signatures (DER or 64/65-byte compact, Low-S, ecrecover, Ethereum address, reused-nonce private-key recovery).
    Secp256k1Check {
        #[arg(long)]
        msg_hash: String,
        #[arg(long)]
        sig: String,
        #[arg(long)]
        pubkey: Option<String>,
        #[arg(long)]
        recid: Option<u8>,
        #[arg(long)]
        msg_hash2: Option<String>,
        #[arg(long)]
        sig2: Option<String>,
    },
    /// Solve classical 128-bit algebraic/ECC problems (Kangaroo, Pohlig-Hellman, Wiener RSA) or simulate quantum Shor IQFT circuits & resource estimates.
    AlgebraSolve {
        kind: String,
        #[arg(long)]
        n: Option<String>,
        #[arg(long)]
        a: Option<String>,
        #[arg(long)]
        b: Option<String>,
        #[arg(long)]
        p: Option<String>,
        #[arg(long)]
        g: Option<String>,
        #[arg(long)]
        h: Option<String>,
        #[arg(long)]
        gx: Option<String>,
        #[arg(long)]
        gy: Option<String>,
        #[arg(long, alias = "px")]
        qx: Option<String>,
        #[arg(long, alias = "py")]
        qy: Option<String>,
        #[arg(long)]
        order: Option<String>,
        #[arg(long, alias = "min-k")]
        low: Option<String>,
        #[arg(long, alias = "max-k")]
        high: Option<String>,
        #[arg(long)]
        e: Option<String>,
        #[arg(long)]
        bits: Option<u32>,
        #[arg(long)]
        threads: Option<usize>,
    },
    /// Run 6-stage recursive peel, crypto annotation, cross-artifact stitching, and buildable reconstruction (`delta`, `slice`, or `static-c`).
    Reconstruct {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "delta")]
        mode: String,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long, default_value_t = 64)]
        max_functions: usize,
        #[arg(long)]
        verify_crypto: bool,
        #[arg(long)]
        xxtea_key: Option<String>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        oss_cache: Option<PathBuf>,
        #[arg(long)]
        no_semantic_names: bool,
        #[arg(long)]
        emit_docker: bool,
        #[arg(long)]
        oss_catalog: Option<PathBuf>,
        #[arg(long, value_delimiter = ',')]
        oss_strip: Vec<String>,
        #[arg(long)]
        oss_fetch: bool,
        #[arg(long)]
        clean_unpacked: bool,
    },
    /// Apply `@cuts_override` patches in a reconstructed project, injecting aligned `.cuts_tx` section caves when patches outgrow the original function.
    Rebuild {
        project_dir: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run the complete 6-stage closed-loop pipeline (peel -> crypto audit -> annotate -> stitch -> reconstruct -> emulate verification).
    Pipeline {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "delta")]
        mode: String,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long, default_value_t = 64)]
        max_functions: usize,
        #[arg(long)]
        verify_crypto: bool,
        #[arg(long)]
        xxtea_key: Option<String>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        oss_cache: Option<PathBuf>,
        #[arg(long)]
        no_semantic_names: bool,
        #[arg(long)]
        emit_docker: bool,
        #[arg(long)]
        oss_catalog: Option<PathBuf>,
        #[arg(long, value_delimiter = ',')]
        oss_strip: Vec<String>,
        #[arg(long)]
        oss_fetch: bool,
        #[arg(long)]
        clean_unpacked: bool,
    },
    /// Run the full 7-Tier System Architecture Reconstructor (Containers, Components, State Flows, Schemas, C4 Architecture, Mock Server & Equivalence Vectors).
    ArchReconstruct {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "delta")]
        mode: String,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long, default_value_t = 64)]
        max_functions: usize,
        #[arg(long)]
        verify_crypto: bool,
        #[arg(long)]
        xxtea_key: Option<String>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        oss_cache: Option<PathBuf>,
        #[arg(long)]
        no_semantic_names: bool,
        #[arg(long)]
        emit_docker: bool,
        #[arg(long)]
        oss_catalog: Option<PathBuf>,
        #[arg(long, value_delimiter = ',')]
        oss_strip: Vec<String>,
        #[arg(long)]
        oss_fetch: bool,
        #[arg(long)]
        clean_unpacked: bool,
    },
    /// Reconstruct Unity `.unity` Scenes, `.prefab` hierarchies, `GameObject <-> MonoBehaviour` links & deterministic `.cs.meta` GUIDs.
    UnityProject {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        metadata: Option<PathBuf>,
        #[arg(long, default_value_t = 32)]
        max_assets: usize,
        #[arg(long)]
        json: bool,
    },
    /// Unified extractor for mobile/3D game formats (`BLK\x1a` Zstd+DDS/ASTC+Frames, `BIN1` XML, `FGUI`/raw `.astc`/`.csb`/`.blu`, and `YPM\x07` -> `.glb`).
    MobileAssets {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Copy APK/XAPK assets with provenance and also decode Unity PAD bundles when present.
    AssetExtract {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 0)]
        limit: usize,
        #[arg(long, default_value = "all")]
        kind: String,
        #[arg(long)]
        json: bool,
    },
    /// Unpack Playrix CDS ZIP packs already downloaded to a local directory.
    CdsUnpack {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 0)]
        limit: usize,
        #[arg(long, default_value = "all")]
        kind: String,
    },
    /// Download and optionally unpack packs from a supplied JSON manifest.
    CdsDownload {
        manifest: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long = "allow-host", required = true)]
        allow_hosts: Vec<String>,
        #[arg(long)]
        allow_http_localhost: bool,
        #[arg(long)]
        unpack: bool,
    },
    /// Inventory Android signing files and possible app integrity checks without modifying the package.
    IntegrityCheck { path: PathBuf },
    /// Package a locally supplied Frida Gadget into an APK/XAPK and sign all splits with one key.
    InjectGadget {
        path: PathBuf,
        #[arg(long)]
        abi: String,
        #[arg(long)]
        gadget: PathBuf,
        #[arg(long)]
        apktool_jar: PathBuf,
        #[arg(long)]
        zipalign: PathBuf,
        #[arg(long)]
        apksigner: PathBuf,
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long, default_value = "CUTS_KEYSTORE_PASS")]
        keystore_password_env: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        hook: Option<PathBuf>,
        #[arg(long)]
        adb: Option<PathBuf>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        install: bool,
    },
    /// Inspect a PLXE header and report encryption status without guessing a cipher.
    PlxeInspect { path: PathBuf },
    /// Decode a PLXE Zstd envelope (flags 0x00040004); encrypted manifests remain unsupported.
    PlxeUnpack {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Unpack `BLK\x1a` v3 Zstd containers (DDS ASTC/BCn/ETC/DX10 -> PNG/WebP + `<Frames>` XML sprite slices) and report v4/`PLXE` entries.
    BlkUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        webp: bool,
        #[arg(long, default_value_t = 90)]
        webp_quality: u8,
        #[arg(long)]
        trim_fill: Option<f32>,
        #[arg(long)]
        max_fx_dim: Option<u32>,
        #[arg(long)]
        mirror_half_ribbons: bool,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Decode `BIN1` NUL-delimited binary XML files to UTF-8 XML, slice `<TextureAtlas>`, unrotate 90°, mirror ribbons & emit 9-slice CSS hints.
    Bin1Decode {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        webp: bool,
        #[arg(long, default_value_t = 90)]
        webp_quality: u8,
        #[arg(long)]
        trim_fill: Option<f32>,
        #[arg(long)]
        max_fx_dim: Option<u32>,
        #[arg(long)]
        mirror_half_ribbons: bool,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Unpack `FGUI` (`.fui`) UI packages, raw ARM `.astc` (`13 ab a1 5c`) atlases, `.csb` FlatBuffers UI, and `.blu` voxel blueprints.
    FguiUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        webp: bool,
        #[arg(long, default_value_t = 90)]
        webp_quality: u8,
        #[arg(long)]
        trim_fill: Option<f32>,
        #[arg(long)]
        max_fx_dim: Option<u32>,
        #[arg(long)]
        mirror_half_ribbons: bool,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Decode gzipped `YPM\x07` 11-stream compressed 3D models, pair sibling JSON metadata & strip dummy grey placeholder albedo maps.
    YpmDecode {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Unpack FMOD Studio `.bank` / standalone `FSB5` audio banks (reconstructing playable Ogg Vorbis `.ogg` for `mode == 15`).
    FmodUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "native")]
        audio_format: String,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Unpack Cocos Creator 2.x/3.x bundles (`config*.json` UUID expansion, `cc.SpriteFrame` slicing) and `.pvr.ccz`/`.pvr`/`.pkm` textures.
    CocosUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        webp: bool,
        #[arg(long, default_value_t = 90)]
        webp_quality: u8,
        #[arg(long)]
        trim_fill: Option<f32>,
        #[arg(long)]
        max_fx_dim: Option<u32>,
        #[arg(long)]
        mirror_half_ribbons: bool,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Slice LibGDX / Spine text `.atlas` sprite sheets into individual PNG/WebP sprites and 9-slice CSS hints.
    GdxUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        webp: bool,
        #[arg(long, default_value_t = 90)]
        webp_quality: u8,
        #[arg(long)]
        trim_fill: Option<f32>,
        #[arg(long)]
        max_fx_dim: Option<u32>,
        #[arg(long)]
        mirror_half_ribbons: bool,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Parse and decompile RemObjects Pascal Script `IFPS` (`CompiledCode.bin` inside Inno Setup `[Code]`).
    IfpsDump {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or extract Chromium / Electron `DataPack` (`resources.pak`, v4 & v5) resources.
    /// GDA-class offline Android API-chain PathSolver, privacy taint & vulnerability audit.
    AndroidAudit {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct a Python `2.7 -> 3.14` recursive AST source tree from `.pyc` or PyInstaller `.exe`.
    PythonAst {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        include_stdlib: bool,
        #[arg(long)]
        json: bool,
    },
    /// Unpack a PyInstaller `.exe` (`CArchive` + `PYZ`) and optionally decompile user modules to `.py`.
    PyinstallerUnpack {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        include_stdlib: bool,
        #[arg(long)]
        json: bool,
    },
    /// Export or apply a drift-resistant `SemanticPatchRecipe` JSON anchored by surrounding bytes.
    PatchRecipe {
        #[arg(long)]
        mode: String, // "export" | "apply"
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        recipe: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 0)]
        len: usize,
        #[arg(long, default_value = "")]
        replacement_hex: String,
        #[arg(long, default_value = "patch")]
        label: String,
    },
    /// Inspect an Xbox 360 `XEX2` big-endian PowerPC image (extracts inner PE if unencrypted).
    XexInspect {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or unpack an XNA / MonoGame `.xnb` binary asset (`Texture2D`, `SoundEffect`, `SpriteFont`).
    XnbUnpack {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Grade reconstructed functions with CodeBreaker-style 6-tier equivalence (`Verified`..`Library`).
    CheckRebuild {
        binary: PathBuf,
        #[arg(long)]
        rebuilt: PathBuf,
        #[arg(long)]
        why: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify a deterministic game replay tape (`rng_tape` + `inputs` + per-frame states).
    GameTapeVerify {
        cases: PathBuf,
        #[arg(long)]
        actual_trace: Option<PathBuf>,
        #[arg(long)]
        runner: Option<String>,
        #[arg(long)]
        emit_spec: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Token-frugal surgical AI query returning an `EvidenceEnvelope` (`explain`, `origin`, `guards`, `field-writes`, `vtable`).
    AiQuery {
        target: PathBuf,
        query: String,
        #[arg(long)]
        session_cache: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect AI/ML models (`GGUF`, `safetensors`, `TFLite`, static Pickle RCE audit) & Rust `.dep-v0` SBOM offline.
    ModelInspect {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Unpack Webpack/Browserify/Vite JS bundles and fold static `obfuscator.io` escapes & string arrays (BU-13).
    JsWebcrack {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Deep stripped Go `buildinfo`, `pclntab` (Go 1.2–1.24), and reflection `rtype`/`itab` recovery (BU-14).
    GoResym {
        path: PathBuf,
        #[arg(long, default_value_t = 256)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Read-only Flutter / Dart AOT architecture and MASVS TLS marker inventory auditor (BU-15).
    FlutterAudit {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Scan UE4/UE5 executables for `FNamePool` runs & `/Script/` packages and emit C++ SDK headers (BU-16).
    UeSdkDump {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 256)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export `Il2CppDumper`-compatible `script.json`, `il2cpp.h`, and `dump.cs` with base-VA normalization (BU-17).
    Il2cppDump {
        path: PathBuf,
        #[arg(long)]
        metadata: Option<PathBuf>,
        #[arg(long)]
        image_base: Option<String>,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Export binary symbols or Studio JSON state into BinSync-compatible TOML directories (BU-18).
    BinsyncIoExport {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long, default_value = "cuts")]
        user: String,
        #[arg(long)]
        json: bool,
    },
    /// Import BinSync-compatible TOML directories back into JSON state (BU-18).
    BinsyncIoImport {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Evaluate a declarative JSON binary struct schema at an offset (BU-18).
    HexStruct {
        path: PathBuf,
        schema: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long)]
        json: bool,
    },
    /// Detect commercial DEX obfuscators/packers and fold static `fill-array-data` ASCII tables (BU-19).
    DexObfAudit {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Generate read-only diagnostic entry-argument trace scripts (`frida-log`, `gdb-py`, `lldb-py`, `x64dbg-txt`) (BU-20).
    TraceGen {
        path: PathBuf,
        #[arg(long, default_value = "frida-log")]
        format: String,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 1-touch Electron unpacker (`NSIS`/`.exe`/`.app`/dir/`.asar` -> `package.json`, `asar_src/`, `js-webcrack`) (V3-01).
    ElectronUnpack {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long, default_value_t = 8)]
        max_js: usize,
        #[arg(long)]
        json: bool,
    },
    /// Cross-layer FFI stitcher (`Java_*` + `RegisterNatives`, .NET P/Invoke, Node N-API, Dart FFI) (V3-04 / V4-02).
    FfiStitch {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 128)]
        limit: usize,
        #[arg(long)]
        app_only: bool,
        #[arg(long)]
        decompile_bodies: bool,
        #[arg(long)]
        json: bool,
    },
    /// Whole-program stripped struct & vtable synthesizer (`synthesized_structs.h`) (V4-06).
    StructSynth {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 48)]
        max_functions: usize,
        #[arg(long)]
        json: bool,
    },
    /// AST-level semantic patch differ with security tags & unified hunks (V4-07).
    SemanticDiff {
        old_path: PathBuf,
        new_path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Clean-room `.wxapkg` mini-app bundle unpacker (`V1MMWX` reported encrypted) (V4-08).
    WxapkgUnpack {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Deterministic local functional-equivalence harness generator (`c` or `rust`) (V4-09).
    HarnessGen {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long, default_value = "c")]
        lang: String,
        #[arg(long)]
        func: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 1-touch Apple `.ipa`/`.app`/`Assets.car`/`.nib` unpacker (`BOMStore` + `NIBArchive` + Swift/ObjC) (V3-05).
    IpaProjectUnpack {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Export C/C++ headers from `.pdb` (MSF 7.0), PE `RSDS` sidecar, or compressed `DWARF v2-v5` (V3-06).
    DebugTypesExport {
        path: PathBuf,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 512)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Pure-Rust 1..=4 variable linear & degree-2 polynomial MBA simplifier with 64-vector verification (V3-07).
    MbaSimplify {
        expr: String,
        #[arg(long, default_value_t = 64)]
        bits: u32,
        #[arg(long)]
        json: bool,
    },
    /// Pure-Rust bounded bitvector constraint solver (`&&` / `;` conjunctions) (V3-07).
    SolveGuards {
        guards: String,
        #[arg(long, default_value_t = 64)]
        bits: u32,
        #[arg(long)]
        json: bool,
    },
    /// Convert Spine 2D binary `.skel` (v3.7/3.8 and v4.0-4.2) skeletons into canonical Spine `.skel.json`.
    SpineDecode {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// One-shot mobile/hybrid game HTML5 asset kit extractor (`ui/`, `gameplay/`, `fx/`, `audio/`, `models/`, `levels/` + `kit-manifest.json`).
    MobileGameKit {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
        #[arg(long)]
        trim_fill: Option<f32>,
        #[arg(long)]
        webp: bool,
        #[arg(long, default_value_t = 90)]
        webp_quality: u8,
        #[arg(long)]
        max_fx_dim: Option<u32>,
        #[arg(long, default_value = "native")]
        audio_format: String,
        #[arg(long)]
        mirror_half_ribbons: bool,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct Android `res/layout/*.xml`, `res/values/*.xml`, View Containers & Dagger/Hilt DI graphs.
    AndroidRes {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Unbundle Webpack/Vite/Electron ASAR JS bundles into React JSX/TSX, Vue SFC, and Redux/Zustand state containers.
    WebUnbundle {
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Extract `.proto` schemas, SQL DDL `schema.sql`, OpenAPI 3.1 specs & request-signing pipelines.
    ProtocolExtract {
        path: PathBuf,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Serve the reconstructed Behavioral Twin mock HTTP backend from `<PROJECT_DIR>/mock_server/routes.json`.
    MockServe {
        project_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
    /// Audit file integrity (empty/truncated/missing/undecodable/partial), function health (obfuscated/broken/misbehaving), end-to-end process connectivity self-tests, and emit 4 Mermaid diagrams.
    #[command(visible_alias = "diagnose")]
    ArchDiagnose {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 64)]
        max_functions: usize,
        #[arg(long)]
        adversarial_ledger: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Generate a one-shot mobile app dossier (`dossier.json`, `APP_DOSSIER.md`) and optional offline `redesign/` token pack.
    AppDossier {
        path: PathBuf,
        #[arg(long)]
        export_redesign: Option<PathBuf>,
        #[arg(long)]
        show_secrets: bool,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 64)]
        max_kotlin_classes: usize,
        #[arg(long)]
        json: bool,
    },
    /// Run 6-gate deterministic SHA-256 adversarial verification comparing original source vs rebuilt APK/workspace (`LEDGER_DOI_KHANG.json`).
    AdversarialAudit {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        rebuilt: PathBuf,
        #[arg(long)]
        brand_tokens: Option<String>,
        #[arg(long)]
        runtime_log: Option<PathBuf>,
        #[arg(long)]
        require_release_signing: bool,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Unpack a full Android APK/XAPK project tree (`AndroidManifest.xml`, decoded XML layouts, `res/values/resources-summary.json`, `src/main/java/`).
    ApkProjectUnpack {
        path: PathBuf,
        #[arg(long, short = 'o')]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Decompile DEX, APK, or JVM `.class`/`.jar` classes into structured Java AST with R.*, lineage, and JNI linking.
    DexJava {
        path: PathBuf,
        #[arg(long = "class")]
        class_filter: Option<String>,
        #[arg(long = "method")]
        method_filter: Option<String>,
        #[arg(long)]
        arsc: Option<PathBuf>,
        #[arg(long = "native")]
        natives: Vec<PathBuf>,
        #[arg(long, default_value_t = 64)]
        max_classes: usize,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        hide_synthetic: bool,
        #[arg(long)]
        app_only: bool,
        #[arg(long)]
        mapping: Option<PathBuf>,
        #[arg(long)]
        normalize_names: bool,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        json: bool,
    },
    /// Lift Kotlin `@kotlin.Metadata` classes from DEX/APK/JAR/class into idiomatic `.kt` files with KDoc lineage.
    KotlinAst {
        path: PathBuf,
        #[arg(long = "class")]
        class_filter: Option<String>,
        #[arg(long)]
        max_classes: Option<usize>,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        all_classes: bool,
        #[arg(long)]
        app_only: bool,
        #[arg(long)]
        no_semantic_names: bool,
        /// Disable parallel multi-DEX `class_def` ranking.
        #[arg(long)]
        no_parallel_dex: bool,
        /// Keep raw Jetpack Compose `Composer`/`$changed`/`$default` boilerplate instead of cleaning it.
        #[arg(long)]
        raw_compose: bool,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Recover C++ `.hpp`/`.cpp` classes, member offsets, and virtual overrides from native ELF/PE/Mach-O binaries.
    CppAst {
        path: PathBuf,
        #[arg(long = "class")]
        class_filter: Option<String>,
        /// Functions to decompile at most; 0 (the default) decompiles every function.
        #[arg(long, default_value_t = 0)]
        max_functions: usize,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        oss_cache: Option<PathBuf>,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        /// Optional persistent store directory for `--compilable` (defaults to `<output_dir>/.cuts_cpp17_store`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit a directly compilable hand-written-style CMake C++17 project (`cuts_runtime.hpp` + `sdk_stubs/` + clang++ gate).
        #[arg(long)]
        compilable: bool,
        /// Style for `--compilable`: `handwritten` (default) or `forensic`.
        #[arg(long, default_value = "handwritten")]
        style: String,
        /// NEON vector style for `--compilable`: `vector-ops` (default) or `intrinsics`.
        #[arg(long, default_value = "vector-ops")]
        neon_style: String,
        /// Maximum `.rodata` string / GLSL shader length recovered in full (bytes).
        #[arg(long, default_value_t = 65536)]
        max_string_len: usize,
        /// Run real `clang++ -std=c++17 -c` compilation verification on the emitted project.
        #[arg(long)]
        verify_compile: bool,
        /// Also link all compiled `.o` translation units into a shared library (`-shared`).
        #[arg(long)]
        verify_link: bool,
        /// Also cross-compile with Android NDK `aarch64-linux-android*-clang++` if installed.
        #[arg(long)]
        verify_ndk: bool,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct C# `.cs` files from managed `.NET CIL` PEs, Xamarin/MAUI `assemblies.blob`, or Unity IL2CPP `global-metadata.dat` pairs.
    CsharpAst {
        path: PathBuf,
        #[arg(long)]
        metadata: Option<PathBuf>,
        #[arg(long = "class")]
        class_filter: Option<String>,
        #[arg(long)]
        max_types: Option<usize>,
        /// Maximum native IL2CPP method bodies to lift into C# (default 512).
        #[arg(long, default_value_t = 512)]
        max_native_methods: usize,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        #[arg(long)]
        no_semantic_names: bool,
        /// Disable folding backing fields + getter/setter pairs into C# auto-properties.
        #[arg(long)]
        no_fold_properties: bool,
        /// Run balanced-brace & lexical syntax verification on emitted `.cs` files.
        #[arg(long)]
        verify_syntax: bool,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Lift Flutter/Dart AOT snapshots (or `.apk`/`.xapk`/`.apks`/`.aab`) into `.dart` libraries and extract `MethodChannel` bridges.
    DartAst {
        path: PathBuf,
        #[arg(long = "package")]
        package_filter: Option<String>,
        #[arg(long, default_value_t = 96)]
        max_functions: usize,
        #[arg(long, default_value = "auto")]
        oss_policy: String,
        /// Emit only app-author Dart libraries (exclude `dart:*` and `package:flutter/*`).
        #[arg(long)]
        app_only: bool,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct Apple `.ipa`/`.app`/Mach-O bundles (`bplist00`, FairPlay DRM audit, Entitlements, Swift & ObjC AST, ad-hoc repack).
    AppleApp {
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, value_delimiter = ',')]
        oss_strip: Vec<String>,
        #[arg(long, default_value_t = 64)]
        max_functions: usize,
        #[arg(long)]
        repack_ipa: Option<PathBuf>,
    },
    /// Resolve, stage, or download detected 3rd-party SDK packages from `deps-manifest.json` (`oss-fetch`).
    OssFetch {
        target: PathBuf,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        online: bool,
    },
    /// Run Classical + NIST Post-Quantum Cryptography (FIPS 203/204/205/206, HQC, LMS, Hybrids) scanner and verification suite.
    #[command(visible_alias = "crypto-suite")]
    PqcCrypto {
        #[command(subcommand)]
        action: PqcCryptoAction,
    },
    /// Synthesize missing SDK stubs (`third_party/sdk_stubs/`) and verify reconstructed code compiles (`verification/build-verification.json`).
    VerifyBuild {
        workspace: PathBuf,
        #[arg(long)]
        adversarial_ledger: Option<PathBuf>,
    },
    /// Inspect or unpack Windows desktop installers (`NSIS-3`, `7z` LZMA/LZMA2/BCJ/BCJ2/BZip2, Squirrel `.nupkg`, Inno, WiX Burn, MSI, CAB, RAR SFX).
    InstallerUnpack {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
        #[arg(long)]
        list_only: bool,
        /// Optional password for encrypted Inno Setup headers (`shEncrypted`).
        #[arg(long)]
        inno_password: Option<String>,
        /// Optional password for user-owned encrypted 7z archives (`7zAES`).
        #[arg(long = "7z-password")]
        seven_z_password: Option<String>,
        /// Optional password for user-owned encrypted RAR5 archives.
        #[arg(long)]
        rar_password: Option<String>,
    },
    /// Inspect a Windows Installer (`.msi`) streaming from disk (`<= 2 GiB`) and optionally extract embedded `.cab` streams.
    MsiInspect {
        path: PathBuf,
        #[arg(long)]
        extract_cabs: Option<PathBuf>,
    },
    /// Inspect or unpack a Microsoft `MSCF` Cabinet (`.cab`: `NONE`, `MSZIP`, `LZX`).
    CabUnpack {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        list_only: bool,
    },
    /// List directory entries of a `RAR4`, `RAR5`, or WinRAR PE SFX archive (no password cracking).
    RarList {
        path: PathBuf,
        /// Optional password for user-owned encrypted RAR5 archives.
        #[arg(long)]
        rar_password: Option<String>,
    },
    /// Inspect or unpack a Cocos2d-x `CCZ!` / `CCZp` compressed texture container.
    CczUnpack {
        path: PathBuf,
        /// Optional 32-hex-char (16-byte) XXTEA key for `CCZp`.
        #[arg(long)]
        ccz_key: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Apply a live 2-way C struct/prototype retype atomically to `annotations/v1/` and print the 1-hop diff.
    Retype {
        target: String,
        #[arg(long)]
        decl: String,
        #[arg(long)]
        va: Option<String>,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        no_propagate: bool,
    },
    /// Lift Apple `.ipa` or Mach-O binaries into hand-written Swift source (ARC elision, async/await & throws folding).
    SwiftAst {
        path: PathBuf,
        #[arg(long)]
        module: Option<String>,
        #[arg(long)]
        no_hide_arc: bool,
        #[arg(long)]
        no_fold_async: bool,
        #[arg(long)]
        verify_syntax: bool,
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    /// Detect and safely evaluate XOR/Base64 Dalvik string decryptors inside `.dex`, `.apk`, or lifted source.
    DexDecryptStrings { path: PathBuf },
    /// Inspect or unpack Node.js single-executable binaries (`pkg`, Node 20+ SEA, Bun standalone, Deno compile).
    NodePkgUnpack {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        list_only: bool,
    },
    /// Extract an Electron `app.asar` archive (filtering `monaco-editor` / vendor bloat by default).
    AsarExtract {
        path: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        include_vendor: bool,
    },
    /// Inspect or unpack Xamarin.Android / .NET MAUI `assemblies.blob` (`XABA` / `XALZ` LZ4) from `.blob`, `.so`, `.dll`, or split APK/AAB.
    XamarinUnpack {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        list_only: bool,
    },
    /// Launch the embedded CUTS Studio interactive 2-way Web UI workbench, or export a standalone offline `file:///` HTML snapshot (`--export-html`).
    Studio {
        workspace: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8090)]
        port: u16,
        /// Write a self-contained offline clickable HTML snapshot (`file:///` compatible) and exit.
        #[arg(long)]
        export_html: Option<PathBuf>,
    },
    /// Deobfuscate JavaScript files (string arrays, parseInt rotation IIFE solver, RC4/base64 decoding, CFF unflattening, constant folding, property cleanup, Webpack/Vite/esbuild unbundling).
    JsDeobf {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        /// Unpack recovered Webpack 5 / Vite / esbuild modules into this directory.
        #[arg(long)]
        unpack_dir: Option<PathBuf>,
    },
    /// Inspect or unpack Chromium/Electron DataPack `.pak` v4/v5 resource bundles with MIME sniffing.
    PakUnpack {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        #[arg(long)]
        list_only: bool,
        #[arg(long, default_value_t = 4096)]
        max_entries: usize,
    },
    /// Remap obfuscated Java/Kotlin sources using ProGuard/R8/Tiny v2 mapping files and/or Unicode identifier auto-deobfuscation.
    Remap {
        path: PathBuf,
        #[arg(long)]
        mapping: Option<PathBuf>,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        #[arg(long)]
        auto_unicode: bool,
    },
    /// Decompile a WebAssembly `.wasm` or compressed `.bin` (e.g., Playgama/Unity WebGL) into structured C-like AST functions.
    WasmAst {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 128)]
        max_functions: usize,
    },
    /// Run bounded symbolic execution and opaque-predicate / branch-constraint solving over a native function.
    Symexec {
        path: PathBuf,
        #[arg(long, value_parser = parse_address)]
        address: Option<u64>,
        #[arg(long, value_parser = parse_address)]
        target: Option<u64>,
    },
    /// Evaluate an ImHex-style `.hexpat` declarative binary struct template (inline string, `.hexpat` file path, or `--builtin <esp_image|cbin_font|dynamixel_pkt|pe_dos|elf32|tflite_hdr>`).
    Hexpat {
        path: PathBuf,
        #[arg(long)]
        pattern: Option<String>,
        /// Use a built-in `.hexpat` template (`esp_image`, `cbin_font`, `dynamixel_pkt`, `pe_dos`, `elf32`, `tflite_hdr`).
        #[arg(long)]
        builtin: Option<String>,
    },
    /// Generate benign Frida JS, GDB, or x64dbg function-tracing scripts from native exports or Android DEX classes.
    HookGen {
        path: PathBuf,
        #[arg(long, default_value = "frida")]
        target: String,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value_t = 64)]
        max_hooks: usize,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
    },
    /// Recover static Unreal Engine 4/5 C++ struct/class header layouts (`SDK_Structs.hpp`) from a binary.
    UeSdk {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
    },
    /// Inspect or unpack a `.NET 5–9` SingleFile AppHost bundle (`<PublishSingleFile>true</PublishSingleFile>`).
    DotnetBundle {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output-dir"])]
        output: Option<PathBuf>,
        #[arg(long)]
        list_only: bool,
    },
    /// Export Perfare `Il2CppDumper`-compatible `script.json` and `il2cpp.h` from an IL2CPP APK/XAPK/metadata pair.
    Il2cppPerfareExport {
        path: PathBuf,
        #[arg(long)]
        metadata: Option<PathBuf>,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: PathBuf,
    },
    /// Export store annotations into a BinSync-compatible JSON or TOML collaboration state with behavioral function hashes.
    BinsyncExport {
        binary_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value = "analyst")]
        user: String,
        #[arg(long, visible_aliases = ["out"])]
        output: PathBuf,
        #[arg(long)]
        toml: bool,
    },
    /// Import a BinSync JSON state into the local store for a binary.
    BinsyncImport {
        binary_id: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long)]
        state: PathBuf,
    },
    /// Generate universal `RE_DOSSIER.md`, optional `GAME.md`, and compact `ai_context_pack.json` for any binary/app/game.
    ReaDossier {
        path: PathBuf,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        game: bool,
    },
    /// Run a static Android DEX/APK source-to-sink security taint & permission-to-API mapping audit.
    AndroidTaint { path: PathBuf },
    /// Export the compact `CUTS_SKILL.md` AI Agent routing guide for Cuts Anything v2.0.
    SkillExport {
        #[arg(long, visible_aliases = ["out"])]
        output: Option<PathBuf>,
    },
    /// Install or preview a `cuts-mcp` server configuration for Claude Desktop, Claude Code, Cursor, VS Code, or Antigravity.
    McpInstall {
        #[arg(long)]
        client: String,
        #[arg(long, default_value = ".cuts")]
        store: PathBuf,
        #[arg(long, default_value = ".")]
        import_root: PathBuf,
        #[arg(long, default_value = "compact")]
        tools: String,
        #[arg(long)]
        print_only: bool,
    },
    /// Export a workspace (annotations, diagnostics, diagrams, reconstructed sources) into a single `.cutsproj` archive.
    CutsprojExport {
        workspace: PathBuf,
        #[arg(long, visible_aliases = ["out"])]
        output: PathBuf,
    },
    /// Unpack a `.cutsproj` single-file project bundle safely into an output directory.
    CutsprojImport {
        archive: PathBuf,
        #[arg(long, visible_aliases = ["out", "output"])]
        output_dir: PathBuf,
    },
    /// Deeply inspect an ESP-IDF/ESP32/ESP32-S3/ESP32-C3..C6 `.bin` app/bootloader, `partition-table.bin`, full flash dump, or `nvs.bin`; optionally emit a valid Xtensa/RISC-V ELF32 (`--to-elf`) for decompilation.
    EspInspect {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
        /// Write a synthesized little-endian ELF32 (`EM_XTENSA` / `EM_RISCV`) for `cuts inspect` / `cuts decompile` / `cuts cpp-ast`.
        #[arg(long)]
        to_elf: Option<PathBuf>,
    },
    /// Inspect or unpack Espressif `esp_mmap_assets` (`configured_assets.bin`), LittleFS, or embedded IoT asset bundles.
    EspAssets {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
    },
    /// Safely patch null-terminated strings in-place inside an ESP-IDF `.bin` image and recompute valid XOR checksum + SHA-256 footer.
    EspPatch {
        path: PathBuf,
        /// Replacement pairs formatted as `OLD=NEW` (repeatable; `NEW` must not exceed `OLD` byte length).
        #[arg(long = "replace", value_name = "OLD=NEW", required = true)]
        replacements: Vec<String>,
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
    },
    /// Convert Intel HEX (`.hex`), Motorola S-Record (`.srec`/`.s19`), or Microsoft UF2 (`.uf2`) MCU firmware into a flat `.bin` image + base address report.
    HexConvert {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Annotate raw hex MMIO addresses in decompiled MCU C/C++ code using a CMSIS-SVD `.svd` XML file or built-in chip map (`esp32s3`, `esp32`, `stm32f4`, `stm32f1`).
    SvdApply {
        /// Path to a `.svd` XML file or built-in chip name (`esp32s3`, `esp32`, `stm32f4`, `stm32f1`).
        svd: String,
        /// Input C/C++ source file or directory of reconstructed files.
        input: PathBuf,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
    },
    /// Parse and decompile a MicroPython `.mpy` (v5/v6) bytecode file into readable Python pseudocode.
    MpyDecompile {
        path: PathBuf,
        /// Optional path to write the recovered `.py` source file.
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Decode an LVGL v8/v9 binary image (`.bin`/`.cbin`) into a standard PNG, or inspect an LVGL binary font.
    LvglDecode {
        path: PathBuf,
        /// Optional path to write the decoded `.png` image.
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Pack a directory of edited assets (`.gif`, `.png`, `index.json`, `srmodels.bin`, fonts) back into an Espressif `esp_mmap_assets` (`configured_assets.bin`) bundle.
    EspAssetsPack {
        /// Directory containing assets to pack.
        input_dir: PathBuf,
        /// Output `.bin` path for the flashable `esp_mmap_assets` bundle.
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
    },
    /// Profile an IoT/MCU firmware image against 17 open-source ecosystems (ESP-IDF, Arduino, ESPHome, Tasmota, WLED, Matter, Meshtastic, Xiaozhi, MicroPython, TinyGo, LVGL, FastLED, ArduinoJson, PubSubClient) and optionally scaffold a ready-to-build PlatformIO project.
    IotProfile {
        path: PathBuf,
        /// Optional output directory to generate a clean PlatformIO starter project (`platformio.ini`, `partitions.csv`, `src/main.cpp`).
        #[arg(long, visible_aliases = ["scaffold-dir"])]
        scaffold_pio: Option<PathBuf>,
        /// Optional path to write the JSON profile report.
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// 1-shot MCU firmware reconstructor (ESP-IDF Xtensa/RISC-V, raw ARM Cortex-M auto-base, HEX/SREC/UF2, ELF32, or `--arch 8051`): recovers ROM/SDK symbols & vector tables, inlines DROM literals & SVD MMIO registers, traverses helper callees (`--call-depth`), extracts Web UIs, and emits a PlatformIO project.
    McuReconstruct {
        path: PathBuf,
        /// Optional architecture hint (`auto`, `esp32`, `cortex-m`, `riscv`, `avr`, `8051`).
        #[arg(long, default_value = "auto")]
        arch: String,
        /// Output directory for reconstructed ELF32, C++ source, PlatformIO project, Web UI, and JSON report.
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
        /// Maximum number of discovered functions to decompile (default 32, max 1024).
        #[arg(long, default_value_t = cuts::mcu_reconstruct::DEFAULT_MAX_FUNCTIONS)]
        max_functions: usize,
        /// Pipe/comma-separated case-insensitive filter keywords to target specific modules (e.g. `otto|servo|chassis`).
        #[arg(long)]
        filter: Option<String>,
        /// Recursive call-graph depth (`0..=4`, default `1`) to pull in helper callees lacking DROM strings.
        #[arg(long, default_value_t = 1)]
        call_depth: usize,
        /// Also extract embedded raw/GZIP HTML Web UI pages & HTTP REST routes into `<out>/web_ui/`.
        #[arg(long, default_value_t = false)]
        extract_web_ui: bool,
        /// Optional cross-arch `.libsig` file(s) (`xtensa`, `riscv32`, `arm32`) to match stripped static SDK libraries.
        #[arg(long = "libsig")]
        libsig_files: Vec<PathBuf>,
        /// Disable MCU struct field recovery (`this->m_u32_XX`).
        #[arg(long, default_value_t = false)]
        no_recover_structs: bool,
        /// Run host `clang++ -std=c++17 -fsyntax-only` compilation verification on the emitted MCU C++17 project.
        #[arg(long, default_value_t = false)]
        verify_compile: bool,
    },
    /// Dissect CRC-verified robotics & telemetry binary packets (`Dynamixel Protocol 2.0`, `MAVLink v1/v2`, `CRSF/ELRS RC`) from a capture or firmware dump.
    RoboticsPacket {
        path: PathBuf,
        /// Optional path to write the JSON packet dissection report.
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Extract embedded TFLite Micro (`TFL3`) models and static C-array RL / MLP neural network weights (`float32`/`int8`, e.g. `hrobot-firmware` PPO policies) from MCU firmware to JSON and C headers.
    McuNnExtract {
        path: PathBuf,
        /// Optional output directory for `recovered_policy_weights.h`, carved `.tflite` models, and JSON report.
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
    },
    /// Inspect a robotics / humanoid / drone / smart-car MCU firmware for Dynamixel Protocol 2.0, CAN/FOC, PWM servos, IMU/ToF sensors, Dual-Core FreeRTOS control loops, and embedded RL policies.
    RoboticsInspect {
        path: PathBuf,
        /// Optional path to write the JSON inspection report.
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Encode a PNG image into an LVGL v8 or v9 binary image (`rgb565`, `rgb565a8`, `rgb888`, `argb8888`, `xrgb8888`, `l8`).
    LvglEncode {
        path: PathBuf,
        /// LVGL color format (`rgb565`, `rgb565a8`, `rgb888`, `argb8888`, `xrgb8888`, `l8`).
        #[arg(long, default_value = "rgb565")]
        format: String,
        /// LVGL header version (`8` or `9`, default `9`).
        #[arg(long, default_value_t = 9)]
        lvgl_version: u8,
        /// Output `.bin` file path.
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
    },
    /// Inspect and unpack a LittleFS v2 image (ESP32/ESPHome/MicroPython/Arduino).
    LittlefsUnpack {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
    },
    /// Pack a directory of files into a flashable LittleFS v2 image.
    LittlefsPack {
        input_dir: PathBuf,
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
        #[arg(long, default_value_t = 4096)]
        block_size: usize,
        #[arg(long, default_value_t = 16)]
        block_count: usize,
    },
    /// Inspect and unpack a SPIFFS image (ESP8266/ESP32).
    SpiffsUnpack {
        path: PathBuf,
        #[arg(long, default_value_t = 256)]
        page_size: usize,
        #[arg(long, visible_aliases = ["output", "output-dir"])]
        out: Option<PathBuf>,
    },
    /// Edit an ESP-IDF `nvs.bin` partition (`--set ns:key=value`, `--del ns:key`) with full IEEE CRC32 recomputation.
    EspNvsEdit {
        path: PathBuf,
        /// Set key-value pairs (`ns:key=value`, prefix `u32:` or `u8:` for integers).
        #[arg(long = "set", value_name = "NS:KEY=VAL")]
        set_ops: Vec<String>,
        /// Delete keys (`ns:key`).
        #[arg(long = "del", value_name = "NS:KEY")]
        del_ops: Vec<String>,
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
    },
    /// Inspect an Espressif ESP-SR `srmodels.bin` WakeNet/MultiNet speech model bundle.
    EspSrInspect { path: PathBuf },
    /// Inspect a Xiaozhi-ESP32 `.p3` Opus-packet audio file and optionally export lossless RFC 7845 `.opus`, WAV, or JSON packets.
    P3Audio {
        path: PathBuf,
        #[arg(long)]
        opus_out: Option<PathBuf>,
        #[arg(long)]
        wav_out: Option<PathBuf>,
        #[arg(long)]
        packets_out: Option<PathBuf>,
    },
    /// Pack a standard RFC 7845 Ogg Opus (`.opus`) audio file losslessly into Xiaozhi-ESP32 `.p3` packet format.
    P3Pack {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
    },
    /// Disassemble and lift an Intel 8051 / MCS-51 (STC/Nuvoton/Silabs) `.bin` or `.hex` appliance firmware to C with named SFRs.
    Mcs51Decompile {
        path: PathBuf,
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Compare two IoT/MCU firmware builds or `esp_mmap_assets` bundles (4 KiB flash-page diff, segment/asset delta, URL/MQTT/string diff).
    FwDiff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long, visible_aliases = ["output"])]
        out: Option<PathBuf>,
    },
    /// Probe installed host MCU/IoT flashing tools (`esptool`, `probe-rs`, `openocd`, `stm32flash`, `avrdude`, `pio`, `ffmpeg`) and connected serial/COM ports.
    HwProbe,
    /// Safely dump flash from an unlocked developer board via `esptool`/`probe-rs`/`stm32flash`/`avrdude` (dry-run by default; pass `--confirm` to execute, optionally chaining `--auto-reconstruct`).
    HwDump {
        #[arg(long, default_value = "esptool")]
        tool: String,
        #[arg(long)]
        port: Option<String>,
        #[arg(long, default_value = "esp32s3")]
        chip: String,
        #[arg(long, default_value_t = 460800)]
        baud: u32,
        #[arg(long, default_value = "0x0")]
        offset: String,
        #[arg(long, default_value = "0x400000")]
        size: String,
        #[arg(long, visible_aliases = ["output"])]
        out: PathBuf,
        #[arg(long)]
        auto_reconstruct: Option<PathBuf>,
        /// Actually execute the validated hardware command (default is safe dry-run preview).
        #[arg(long)]
        confirm: bool,
    },
    /// Safely flash user-built firmware or repacked assets to an unlocked developer board via `esptool`/`probe-rs`/`stm32flash` (dry-run by default; pass `--confirm` to write flash).
    HwFlash {
        #[arg(long, default_value = "esptool")]
        tool: String,
        #[arg(long)]
        port: Option<String>,
        #[arg(long, default_value = "esp32s3")]
        chip: String,
        #[arg(long, default_value_t = 460800)]
        baud: u32,
        #[arg(long, default_value = "0x0")]
        offset: String,
        #[arg(long)]
        input: PathBuf,
        /// Actually write to device flash (default is safe dry-run preview).
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum PqcCryptoAction {
    /// Scan a binary, library, or container for classical + NIST PQC signatures, NTT tables, OIDs & hardware crypto ISA.
    Scan { path: PathBuf },
    /// Execute FIPS 203 ML-KEM (512/768/1024) KeyGen/Encaps/Decaps self-test.
    MlKemTest {
        #[arg(long, default_value = "768")]
        variant: String,
    },
    /// Execute FIPS 204 ML-DSA (44/65/87) KeyGen/Sign/Verify self-test.
    MlDsaTest {
        #[arg(long, default_value = "65")]
        variant: String,
        #[arg(long, default_value = "cuts-pqc-message")]
        message: String,
    },
    /// Execute FIPS 205 SLH-DSA stateful/stateless hash-based signature self-test.
    SlhDsaTest {
        #[arg(long, default_value = "shake-128f")]
        variant: String,
        #[arg(long, default_value = "cuts-slh-message")]
        message: String,
    },
    /// Execute X25519+ML-KEM-768 and Composite ML-DSA-65+Ed25519 hybrid round-trip tests.
    HybridTest,
    /// Audit RSA public key DER/PEM parameters (Batch-GCD, Fermat, Wiener small-d).
    RsaAudit { path: PathBuf },
}

fn parse_address(s: &str) -> Result<u64, String> {
    let trimmed = s.trim_start_matches("0x");
    u64::from_str_radix(trimmed, 16).map_err(|e| e.to_string())
}

fn parse_hfs_cursor(value: &str) -> Result<cuts::hfs::HfsCursor, String> {
    serde_json::from_str(value).map_err(|error| error.to_string())
}

fn parse_command(args: &[OsString]) -> (Command, Option<PathBuf>) {
    // `cuts --version` alone prints what clap would print for it, without
    // building the command tree: that tree is most of the code and heap a
    // version check touches (benchmarks/results/speed-batch11-floor).
    if let [_, flag] = args
        && (flag == "--version" || flag == "-V")
    {
        print_version_and_exit();
    }
    // These commands only need their own arguments on a successful parse.
    // The full parser still supplies help and error context.
    let focused_args = || args.iter().take(1).chain(args.iter().skip(2)).cloned();
    let focused = match args.get(1).and_then(|name| name.to_str()) {
        Some("sweep-export") => parse_focused_args(focused_args()).map(Command::SweepExport),
        Some("inspect") => parse_focused_args(focused_args()).map(Command::Inspect),
        _ => None,
    };
    if let Some(command) = focused {
        return (command, None);
    }
    parse_full_command(args, Cli::command)
}

fn parse_full_command(
    args: &[OsString],
    command: impl Fn() -> clap::Command + Clone + Send + 'static,
) -> (Command, Option<PathBuf>) {
    // Building the whole command tree takes about 0.4 MiB of stack and
    // 0.7 MiB of heap, in every run and whatever the command. On a thread of
    // its own that memory does not stay with the process: the thread's
    // stack is given back when it ends, and its allocations come from an
    // arena that the next thread reuses, not from the main heap.
    //
    // Debug builds of the parser can overflow an 8 MiB spawned thread on
    // Windows GNU once the full subcommand tree is constructed.
    // Both the initial parse and store rebind use this stack reservation.
    let parse = |args: &[OsString], command: &dyn Fn() -> clap::Command| {
        let mut matches = command().get_matches_from(args);
        let store = selected_store(&matches).cloned();
        (command_from_matches(&mut matches), store)
    };
    let owned = args.to_vec();
    let worker_command = command.clone();
    match std::thread::Builder::new()
        .name("cuts-args".to_owned())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || parse(&owned, &worker_command))
    {
        Ok(thread) => thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        Err(_) => parse(args, &command),
    }
}

#[cfg(cuts_linux)]
fn parse_native_store_command(args: &[OsString], root: &Path) -> (Command, Option<PathBuf>) {
    let root = root.to_owned();
    parse_full_command(args, move || native_store_command(Cli::command(), &root))
}

/// clap's `--version` output: the command name, a space, the version.
fn print_version_and_exit() -> ! {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "cuts {VERSION}");
    let _ = out.flush();
    std::process::exit(0);
}

fn command_from_matches(matches: &mut ArgMatches) -> Command {
    Cli::from_arg_matches_mut(matches)
        .unwrap_or_else(|error| error.format(&mut Cli::command()).exit())
        .command
}

// Use the parser's typed path, including defaults and flattened options.
fn selected_store(matches: &ArgMatches) -> Option<&PathBuf> {
    matches
        .subcommand()
        .and_then(|(_, child)| selected_store(child))
        .or_else(|| matches.try_get_one::<PathBuf>("store").ok().flatten())
}

#[cfg(cuts_linux)]
fn native_store_command(cli: clap::Command, root: &Path) -> clap::Command {
    cli.mut_args(|arg| {
        if arg.get_id().as_str() == "store" {
            let root = root.to_owned();
            arg.value_parser(PathBufValueParser::new().map(move |_| root.clone()))
        } else {
            arg
        }
    })
    .mut_subcommands(|child| native_store_command(child, root))
}

fn parse_focused_args<T: Args>(args: impl Iterator<Item = std::ffi::OsString>) -> Option<T> {
    let mut matches = T::augment_args(clap::Command::new("cuts"))
        .try_get_matches_from(args)
        .ok()?;
    T::from_arg_matches_mut(&mut matches).ok()
}

/// Take `--strict-path-trust` out of the arguments, wherever it stands
/// before a `--`, and say whether it was there. It is a start-up switch of
/// the Windows folder check, not an option of one command.
fn take_strict_path_trust(args: &mut Vec<OsString>) -> bool {
    let flag = cuts::windows_path_trust::principal::STRICT_FLAG;
    let end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let before = args.len();
    let mut index = 0;
    args.retain(|arg| {
        index += 1;
        index > end || index == 1 || arg != flag
    });
    args.len() != before
}

fn main() {
    let mut args: Vec<_> = std::env::args_os().collect();
    // Windows: a store whose parents other accounts can change is held
    // open while this process runs.
    cuts::store::trust::hold_store_roots();
    // Strict path trust (Windows): fixed here from the command line and
    // the environment, before anything opens the store.
    let strict = take_strict_path_trust(&mut args);
    if let Err(error) = cuts::windows_path_trust::install_strict_path_trust(strict) {
        println!(
            "{}",
            serde_json::json!({ "status": "error", "message": format!("{error:#}") })
        );
        std::process::exit(1);
    }
    // The operator override of the Windows access-control check comes from
    // the environment only; say so when it is in effect.
    match cuts::windows_path_trust::operator_trusted_sids() {
        Ok(sids) => {
            if let Some(note) = cuts::windows_path_trust::principal::override_note(sids) {
                eprintln!("cuts: {note}");
            }
        }
        Err(error) => {
            println!(
                "{}",
                serde_json::json!({ "status": "error", "message": format!("{error:#}") })
            );
            std::process::exit(1);
        }
    }
    let (command, store) = parse_command(&args);
    let result = run_with_store(command, store.as_deref(), &args);
    // An access list entry of an orphaned SID was ignored: say which.
    for note in cuts::windows_path_trust::take_ignored_notes() {
        eprintln!("cuts: {note}");
    }
    // A cache entry that named a missing or damaged pack was dropped and
    // the answer rendered again: say so beside the answer.
    for repair in cuts::decomp_store::take_cache_repairs() {
        eprintln!(
            "{}",
            serde_json::json!({ "event": "cache_repaired", "repair": repair })
        );
    }
    if let Err(error) = result {
        let status = if error.is::<ReadOnlyCapsuleStore>() {
            "read_only"
        } else if error
            .downcast_ref::<cuts::decomp_store::StaleArtifact>()
            .is_some()
        {
            "stale"
        } else if error
            .downcast_ref::<cuts::dmg::UnsupportedDmgVolume>()
            .is_some()
            || cuts::image::unsupported_native_layout(&error)
            || error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::Unsupported)
        {
            "unsupported"
        } else {
            "error"
        };
        println!(
            "{}",
            serde_json::json!({
                "status": status,
                "message": format!("{error:#}"),
            })
        );
        std::process::exit(1);
    }
}

#[derive(Debug)]
struct ReadOnlyCapsuleStore;

impl std::fmt::Display for ReadOnlyCapsuleStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "capsule-backed store supports persisted native reads only. Use a separate ordinary store for imports or analysis",
        )
    }
}

impl std::error::Error for ReadOnlyCapsuleStore {}

fn run_with_store(
    mut command: Command,
    declared_store: Option<&Path>,
    _args: &[OsString],
) -> Result<()> {
    let requested = match &command {
        Command::SweepExport(args) => Some(args.store.as_path()),
        _ => declared_store,
    };
    let Some(requested) = requested else {
        return run(command);
    };
    // Windows: the folder at the store path must be the one recorded for
    // it when other accounts can change its parents.
    cuts::store::trust::admit_store_location(requested)?;
    #[cfg(cuts_linux)]
    if let Some(bootstrap) = bootstrap::probe(requested)? {
        return run_bootstrap_store(command, bootstrap, _args);
    }
    let Some(packed) = capsule::probe_store(requested)? else {
        return run(command);
    };
    if let Command::SweepExport(args) = &command {
        if !onecall::is_binary_id(&args.binary_id) {
            return Err(ReadOnlyCapsuleStore.into());
        }
        return export_packed_sweep(args, packed);
    }
    let store = persisted_native_store(&mut command).ok_or(ReadOnlyCapsuleStore)?;
    let lease = packed.open()?;
    *store = lease.root().to_owned();
    run(command)
}

#[cfg(cuts_linux)]
fn run_bootstrap_store(
    command: Command,
    bootstrap: bootstrap::Bootstrap,
    args: &[OsString],
) -> Result<()> {
    let mut command = match command {
        Command::SweepExport(options) => return export_bootstrap_store(options, bootstrap),
        other => other,
    };
    if let Some(store) = persisted_native_store(&mut command) {
        let lease = bootstrap.open_read()?;
        *store = lease.root().to_owned();
        lease.check()?;
        return run(command);
    }
    let lease = hydrate_for_writing(bootstrap)?;
    // The first parse validated all user arguments. This reparse changes only
    // the actual storage path used by the same registered command.
    let (command, _) = parse_native_store_command(args, lease.root());
    lease.check()?;
    run(command)
}

/// The environment variable that lets a command write into a received
/// bootstrap wrapper (Bootstrap::hydrate_received). The user's explicit
/// choice: what the wrapper holds never makes it writable.
#[cfg(cuts_linux)]
const HYDRATE_RECEIVED_ENV: &str = "CUTS_HYDRATE_RECEIVED";

/// A writable native store for a command that changes the store: a wrapper
/// this installation made is hydrated; a received one only when the user
/// set [HYDRATE_RECEIVED_ENV] to 1, otherwise the command is refused (its
/// readers still work read-only).
#[cfg(cuts_linux)]
fn hydrate_for_writing(bootstrap: bootstrap::Bootstrap) -> Result<bootstrap::NativeLease> {
    if bootstrap.session_mode()? == bootstrap::SessionMode::Mutable {
        return bootstrap.hydrate();
    }
    anyhow::ensure!(
        std::env::var(HYDRATE_RECEIVED_ENV).is_ok_and(|value| value == "1"),
        "this bootstrap wrapper holds a capsule this installation did not produce: it is served read-only (read commands and cuts-mcp work). To change it anyway, set {HYDRATE_RECEIVED_ENV}=1 (or start cuts-mcp with --hydrate-received); its records stay labelled received"
    );
    bootstrap.hydrate_received()
}

#[cfg(cuts_linux)]
fn export_bootstrap_store(
    mut args: SweepExportArgs,
    mut bootstrap: bootstrap::Bootstrap,
) -> Result<()> {
    let started = std::time::Instant::now();
    validate_sweep_export_output(&args.output)?;
    let options = whole_sweep_options(args.workers, None, args.candidate_deadline_ms)?;
    args.output = canonical_export_destination(&args.output)?;
    let wrapper = bootstrap.root().to_owned();
    anyhow::ensure!(
        !args.output.starts_with(&wrapper),
        "export must be published outside the bootstrap wrapper"
    );
    let limits = discovery::DiscoveryLimits {
        max_candidates: args.max_candidates,
        max_instructions: args.max_instructions,
        max_scan_bytes: args.max_scan_bytes,
    };
    if onecall::is_binary_id(&args.binary_id) && limits == discovery::DiscoveryLimits::default() {
        let lease = bootstrap.open_read()?;
        lease.check_export_destination(&args.output)?;
        match &lease {
            bootstrap::ReadLease::Native(_) => {
                args.store = lease.root().to_owned();
                lease.check()?;
                return run(Command::SweepExport(args));
            }
            bootstrap::ReadLease::Snapshot(snapshot)
                if args
                    .binary_id
                    .eq_ignore_ascii_case(&snapshot.receipt().binary_id) =>
            {
                let receipt = snapshot.receipt();
                let prepared =
                    sweep::sweep_progress(lease.root(), &receipt.binary_id, &receipt.sweep_id)?;
                if prepared.discovery_limits == limits && finalized_sweep(&prepared, receipt.rows) {
                    lease.check()?;
                    return replay_finalized_export(
                        lease.root(),
                        &args.output,
                        &prepared,
                        &options,
                        started,
                    );
                }
            }
            _ => {}
        }
        // For a different requested plan or binary, resume through the
        // ordinary mutable store path with the current authoritative generation.
        drop(lease);
        bootstrap = bootstrap::probe(&wrapper)?
            .ok_or_else(|| anyhow::anyhow!("bootstrap wrapper changed before activation"))?;
    }
    let lease = bootstrap::ReadLease::Native(hydrate_for_writing(bootstrap)?);
    lease.check_export_destination(&args.output)?;
    args.store = lease.root().to_owned();
    lease.check()?;
    run(Command::SweepExport(args))
}

fn persisted_native_store(command: &mut Command) -> Option<&mut PathBuf> {
    match command {
        Command::Read { store, .. }
        | Command::ReadDecompilation { store, .. }
        | Command::ReadDecompilationDiagnostics { store, .. }
        | Command::ReadSemanticDocument { store, .. }
        | Command::SweepProgress { store, .. }
        | Command::SweepPage { store, .. }
        | Command::SweepIntegrity {
            kind: sweep::SweepKind::Native,
            store,
            ..
        }
        | Command::SweepRanges { store, .. }
        | Command::SweepInlineData { store, .. }
        | Command::XrefFrom { store, .. }
        | Command::ReadNativeBytes { store, .. }
        | Command::Catalog { store, .. } => Some(store),
        Command::Functions {
            binary_id, store, ..
        }
        | Command::Symbols {
            binary_id, store, ..
        } if onecall::is_binary_id(binary_id) => Some(store),
        _ => None,
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Firmware(command) => cuts::raw_firmware_cli::run(command)?,
        Command::Inspect(InspectArgs {
            path,
            offset,
            limit,
            pe_detail,
        }) => {
            let mut info = artifact::inspect_page(&path, offset, limit)?;
            let is_dex = info.kind == artifact::ArtifactKind::Dex;
            let pe_header = info.pe_header.take();
            // A PE's PDB on the symbol path (CUTS_SYMBOL_PATH) or beside
            // the input: located and matched, not loaded.
            let pdb = {
                use cuts::types::symbols;
                let symbol_path = symbols::SymbolPath::from_option_or_env(None);
                let input_dir = input_directory(path.to_str());
                let search = symbols::Search {
                    symbols: Some(&symbol_path),
                    input_dir: input_dir
                        .as_ref()
                        .map(|anchor| (anchor.path().to_owned(), anchor)),
                    import_roots: Vec::new(),
                };
                symbols::inspect(
                    &path,
                    info.kind == artifact::ArtifactKind::Pe,
                    &search,
                    None,
                )
            };
            let mut result = serde_json::to_value(info)?;
            // Observed PE header identity; addresses are already hexadecimal.
            if let Some(report) = &pe_header {
                result["pe_header"] = cuts::pe_header::shape(report, pe_detail);
            }
            // The same shape as MCP inspect_artifact: image segments paged
            // with offset and limit, addresses as hexadecimal strings.
            let segments = cuts::mcp_json::page_segments(&mut result, offset, limit);
            if !is_dex {
                let clr = result
                    .as_object_mut()
                    .and_then(|object| object.remove("clr"));
                cuts::mcp_json::encode_addresses(&mut result);
                if let Some(clr) = clr {
                    result["clr"] = clr;
                }
            }
            if let Some(segments) = segments {
                result["segments_page"] = segments;
            }
            if let Some(pdb) = pdb {
                result["pdb"] = pdb;
            }
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DyldImage(input) => {
            let (path, companions) = input.resolve()?;
            let paths: Vec<_> = companions.into_iter().map(|(_, path)| path).collect();
            let report =
                dyld_cache::inspect_image_with_subcaches(&path, input.image_index, &paths)?;
            let mut result = serde_json::to_value(report)?;
            if !input.subcache_ids.is_empty() {
                result["companion_binary_ids"] = serde_json::json!(input.subcache_ids);
            }
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DyldCache {
            cache,
            action,
            query,
            store,
            max_input_bytes,
        } => {
            let result = cuts::dyld_cli::run(&store, &cache, action, &query, max_input_bytes)?;
            println!("{result}");
        }
        Command::DyldSelect(input) => {
            let (path, companions) = input.resolve()?;
            let (snapshot, view, warnings) = dyld_view::select(
                &input.store,
                &path,
                &input.binary_id,
                input.image_index,
                &companions,
            )?;
            let result = serde_json::json!({
                "status": "complete",
                "binary_id": snapshot.binary_id,
                "kind": artifact::ArtifactKind::DyldCacheView,
                "size": snapshot.size,
                "dyld_view": view,
                "warnings": warnings,
            });
            println!("{result}");
        }
        Command::MachoSliceSelect {
            binary_id,
            index,
            store,
        } => {
            let parent = store::open_snapshot(&store, &binary_id)?;
            let (snapshot, selected) =
                macho_slice_view::select(&store, &parent, &binary_id, index)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "complete",
                    "kind": artifact::ArtifactKind::MachOSliceView,
                    "binary_id": snapshot.binary_id,
                    "size": snapshot.size,
                    "macho_slice_view": selected.view,
                    "slice": selected.slice,
                    "image": selected.image,
                })
            );
        }
        Command::MachoSliceBytes {
            binary_id,
            offset,
            limit,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let native_view::ImageSource::MachoSlice { parent, index } =
                native_view::ImageSource::resolve_in_store(&store, &path)?
            else {
                anyhow::bail!("binary ID does not identify a Mach-O slice view");
            };
            let page = macho_slice_view::read_bytes(&parent, index, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::FilesetImage {
            binary_id,
            ordinal,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let report = macho_fileset::inspect_image(&path, ordinal)?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Command::FilesetSelect {
            binary_id,
            ordinal,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let (snapshot, view) = fileset_view::select(&store, &path, &binary_id, ordinal)?;
            let result = serde_json::json!({
                "status": "complete",
                "binary_id": snapshot.binary_id,
                "kind": artifact::ArtifactKind::MachOFilesetView,
                "size": snapshot.size,
                "fileset_view": view,
            });
            println!("{result}");
        }
        Command::FilesetBytes {
            binary_id,
            ordinal,
            segment_index,
            offset,
            limit,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let page =
                macho_fileset::read_image_bytes(&path, ordinal, segment_index, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::PeImports {
            binary_id,
            offset,
            limit,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let page = pe_metadata::read_imports(&path, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::PeDelayImports {
            binary_id,
            offset,
            limit,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let page = pe_metadata::delay_imports(&path, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::PeExports {
            binary_id,
            offset,
            limit,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let page = pe_metadata::read_exports(&path, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::Resources {
            path,
            type_filter,
            id,
            lang,
            mui,
            no_auto_mui,
            string,
            message,
            decode,
            offset,
            limit,
            items,
            hex,
        } => {
            use cuts::pe_resources::{ResKey, report};
            let number = |text: &str, what: &str| -> Result<u32> {
                match ResKey::parse(text, false) {
                    ResKey::Id(value) => Ok(value),
                    ResKey::Name(_) => anyhow::bail!("{what} must be a number, got {text:?}"),
                }
            };
            let mut request = report::Request::new(path);
            request.type_filter = type_filter.map(|text| ResKey::parse(&text, true));
            request.id = id.map(|text| ResKey::parse(&text, false));
            request.language = lang
                .map(|text| {
                    u16::try_from(number(&text, "--lang")?)
                        .map_err(|_| anyhow::anyhow!("--lang must fit in 16 bits"))
                })
                .transpose()?;
            request.mui = mui;
            request.auto_mui = !no_auto_mui;
            request.string_id = string.map(|text| number(&text, "--string")).transpose()?;
            request.message_id = message.map(|text| number(&text, "--message")).transpose()?;
            request.decode = decode;
            request.offset = offset;
            request.limit = limit;
            request.max_items = items;
            request.hex_window = hex
                .map(|text| -> Result<(usize, usize)> {
                    let (start, length) = text
                        .split_once(':')
                        .ok_or_else(|| anyhow::anyhow!("--hex must be OFFSET:LENGTH"))?;
                    Ok((
                        number(start, "--hex offset")? as usize,
                        number(length, "--hex length")? as usize,
                    ))
                })
                .transpose()?;
            if request.hex_window.is_some() {
                request.decode = true;
            }
            println!("{}", serde_json::to_string(&report::report(&request)?)?);
        }
        Command::CilInstructions {
            binary_id,
            token,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let report =
                artifact::read_cil_instructions(&path, u32::try_from(token)?, offset, limit)?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Command::CilControlFlow {
            binary_id,
            token,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let report =
                artifact::read_cil_control_flow(&path, u32::try_from(token)?, offset, limit)?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Command::CilPersist {
            binary_id,
            token,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let artifact =
                cil_store::build_with_snapshot(&store, &binary_id, u32::try_from(token)?, &path)?;
            println!("{}", serde_json::to_string(&artifact)?);
        }
        Command::CilRead {
            binary_id,
            token,
            artifact_id,
            store,
            offset,
            limit,
        } => {
            let page = cil_store::page(
                &store,
                &binary_id,
                u32::try_from(token)?,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::CilDecompile(CilMethodInput {
            binary_id,
            token,
            store,
        }) => {
            let token = u32::try_from(token)?;
            let path = store::open_snapshot(&store, &binary_id)?;
            let artifact =
                cil_pseudocode_store::build_with_snapshot(&store, &binary_id, token, &path)?;
            println!("{}", serde_json::to_string(&artifact)?);
        }
        Command::CilReadDecompilation(CilDecompilationPageInput {
            method:
                CilMethodInput {
                    binary_id,
                    token,
                    store,
                },
            artifact_id,
            offset,
            limit,
        }) => {
            let page = cil_pseudocode_store::page(
                &store,
                &binary_id,
                u32::try_from(token)?,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::CilSweepPrepare(BytecodeSweepPrepareInput { binary_id, store }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let progress = cil_sweep::prepare_with_snapshot(&store, &binary_id, &path)?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::CilSweepRun(input) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = input.sweep;
            let progress = cil_sweep::Runner::open(&store, &binary_id, &sweep_id)?
                .run_with_snapshot(input.max_methods, || {
                    store::open_snapshot(&store, &binary_id)
                })?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::CilSweepProgress(BytecodeSweepInput {
            binary: BytecodeSweepPrepareInput { binary_id, store },
            sweep_id,
        }) => {
            let progress = cil_sweep::Runner::open(&store, &binary_id, &sweep_id)?.progress()?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::CilSweepPage(input) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = input.sweep;
            let page =
                cil_sweep::read_page(&store, &binary_id, &sweep_id, input.offset, input.limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::DexClassMethods {
            binary_id,
            class_index,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let dex = artifact::open_dex_bytes(&path)?;
            let result = dex::class_methods(&dex, class_index, offset, limit);
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DexMethodCode {
            binary_id,
            class_index,
            method_index,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let dex = artifact::open_dex_bytes(&path)?;
            let result = dex::method_code(&dex, class_index, method_index, offset, limit);
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DexMethodInstructions {
            binary_id,
            class_index,
            method_index,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let dex = artifact::open_dex_bytes(&path)?;
            let result = dex::method_instructions(&dex, class_index, method_index, offset, limit);
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DexPersist {
            binary_id,
            class_index,
            method_index,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let result = dex_store::build_with_snapshot(
                &store,
                &binary_id,
                class_index,
                method_index,
                &path,
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DexRead {
            binary_id,
            class_index,
            method_index,
            artifact_id,
            store,
            offset,
            limit,
        } => {
            let result = dex_store::page(
                &store,
                &binary_id,
                class_index,
                method_index,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DexDecompile(DexMethodInput {
            binary_id,
            class_index,
            method_index,
            store,
        }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let artifact = dex_pseudocode_store::build_with_snapshot(
                &store,
                &binary_id,
                class_index,
                method_index,
                &path,
            )?;
            println!("{}", serde_json::to_string(&artifact)?);
        }
        Command::DexReadDecompilation(DexDecompilationPageInput {
            method:
                DexMethodInput {
                    binary_id,
                    class_index,
                    method_index,
                    store,
                },
            artifact_id,
            offset,
            limit,
        }) => {
            let page = dex_pseudocode_store::page(
                &store,
                &binary_id,
                class_index,
                method_index,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::AndroidJniBinding {
            binary_id,
            dex_member_index,
            elf_member_index,
            class_index,
            method_index,
            store,
        } => {
            let binding = store::resolve_android_jni_binding_from_apk(
                &store,
                &binary_id,
                dex_member_index,
                elf_member_index,
                class_index,
                method_index,
            )?;
            println!("{}", serde_json::to_string(&binding)?);
        }
        Command::ReadAndroidJniBinding { binding_id, store } => {
            let binding = store::read_android_jni_binding(&store, &binding_id)?;
            println!("{}", serde_json::to_string(&binding)?);
        }
        Command::AndroidJniRender {
            binding_id,
            native_artifact_id,
            store,
        } => {
            let rendering =
                cuts::android_jni_render::render(&store, &binding_id, &native_artifact_id)?;
            println!("{}", serde_json::to_string(&rendering)?);
        }
        Command::DexSweepPrepare(BytecodeSweepPrepareInput { binary_id, store }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let cache = dex_pseudocode_store::DexInputCache::default();
            let progress = dex_sweep::prepare_with_snapshot(&cache, &store, &binary_id, &path)?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::DexSweepRun(input) => {
            let DexSweepRunInput {
                slice: MethodSweepRunInput { sweep, max_methods },
                all,
                workers,
                result_pages,
            } = input;
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let cache = dex_pseudocode_store::DexInputCache::default();
            let runner = dex_sweep::Runner::open(&store, &binary_id, &sweep_id)?;
            let open = || store::open_snapshot(&store, &binary_id);
            let progress = if all {
                runner.run_to_completion_with_snapshot(&cache, workers, open)?
            } else {
                runner.run_with_snapshot(&cache, max_methods, open)?
            };
            if result_pages {
                use std::io::{BufWriter, Write};

                let mut output = BufWriter::new(std::io::stdout().lock());
                serde_json::to_writer(&mut output, &progress)?;
                output.write_all(b"\n")?;
                runner.visit_pages(dex_sweep::MAX_SWEEP_PAGE_ENTRIES, |page| {
                    serde_json::to_writer(&mut output, &page)?;
                    output.write_all(b"\n")?;
                    Ok(())
                })?;
                output.flush()?;
            } else {
                println!("{}", serde_json::to_string(&progress)?);
            }
        }
        Command::DexSweepProgress(BytecodeSweepInput {
            binary: BytecodeSweepPrepareInput { binary_id, store },
            sweep_id,
        }) => {
            let progress = dex_sweep::Runner::open(&store, &binary_id, &sweep_id)?.progress()?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::DexSweepPage(input) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = input.sweep;
            let page = dex_sweep::Runner::open(&store, &binary_id, &sweep_id)?
                .read_page(input.offset, input.limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::JvmMethod {
            binary_id,
            method_index,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let result = artifact::read_jvm_method(&path, method_index, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::JvmDecompile(JvmPseudocodeInput {
            binary_id,
            method_index,
            store,
        }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let artifact = jvm_store::build_with_snapshot(&store, &binary_id, method_index, &path)?;
            println!("{}", serde_json::to_string(&artifact)?);
        }
        Command::JvmReadDecompilation(JvmPseudocodePageInput {
            method:
                JvmPseudocodeInput {
                    binary_id,
                    method_index,
                    store,
                },
            artifact_id,
            offset,
            limit,
        }) => {
            let page = jvm_store::page(
                &store,
                &binary_id,
                method_index,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::JvmSweepPrepare(BytecodeSweepPrepareInput { binary_id, store }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let cache = jvm_store::JvmInputCache::default();
            let progress = jvm_sweep::prepare_with_snapshot(&cache, &store, &binary_id, &path)?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::JvmSweepRun(MethodSweepRunInput { sweep, max_methods }) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let cache = jvm_store::JvmInputCache::default();
            let runner = jvm_sweep::Runner::open(&store, &binary_id, &sweep_id)?;
            let progress =
                runner.run(&cache, max_methods, |id| store::open_snapshot(&store, id))?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::JvmSweepProgress(BytecodeSweepInput {
            binary: BytecodeSweepPrepareInput { binary_id, store },
            sweep_id,
        }) => {
            let progress = jvm_sweep::Runner::open(&store, &binary_id, &sweep_id)?.progress()?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::JvmSweepPage(BytecodeSweepPageInput {
            sweep,
            offset,
            limit,
        }) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let page =
                jvm_sweep::Runner::open(&store, &binary_id, &sweep_id)?.read_page(offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::JvmSweepClasses(BytecodeSweepPageInput {
            sweep,
            offset,
            limit,
        }) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let runner = jvm_sweep::Runner::open(&store, &binary_id, &sweep_id)?;
            println!(
                "{}",
                serde_json::to_string(&runner.read_classes(offset, limit)?)?
            );
        }
        Command::WasmFunction {
            binary_id,
            index,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let result = wasm::function(&path, index, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::WasmPersist {
            binary_id,
            index,
            store,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let result = wasm_store::build_with_snapshot(&store, &binary_id, index, &path)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::WasmRead {
            binary_id,
            index,
            artifact_id,
            store,
            offset,
            limit,
        } => {
            let result = wasm_store::page(&store, &binary_id, index, &artifact_id, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::WasmDecompile(WasmPseudocodeInput {
            binary_id,
            index,
            store,
        }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let result =
                wasm_store::build_pseudocode_with_snapshot(&store, &binary_id, index, &path)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::WasmReadDecompilation(input) => {
            let WasmPseudocodeInput {
                binary_id,
                index,
                store,
            } = input.function;
            let result = wasm_store::pseudocode_page(
                &store,
                &binary_id,
                index,
                &input.artifact_id,
                input.offset,
                input.limit,
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::WasmSweepPrepare(BytecodeSweepPrepareInput { binary_id, store }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let progress = wasm_sweep::prepare_with_snapshot(&store, &binary_id, &path)?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::PycCode {
            binary_id,
            code_index,
            store,
            offset,
            limit,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let result = artifact::read_pyc_code(&path, code_index, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::PycDecompile(PycPseudocodeInput {
            binary_id,
            code_index,
            store,
        }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let artifact = pyc_store::build_with_snapshot(&store, &binary_id, code_index, &path)?;
            println!("{}", serde_json::to_string(&artifact)?);
        }
        Command::PycReadDecompilation(PycPseudocodePageInput {
            code:
                PycPseudocodeInput {
                    binary_id,
                    code_index,
                    store,
                },
            artifact_id,
            offset,
            limit,
        }) => {
            let page =
                pyc_store::page(&store, &binary_id, code_index, &artifact_id, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::PycSweepPrepare(BytecodeSweepPrepareInput { binary_id, store }) => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let cache = pyc_store::PycInputCache::default();
            let progress = pyc_sweep::prepare_with_snapshot(&cache, &store, &binary_id, &path)?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::PycSweepRun(MethodSweepRunInput { sweep, max_methods }) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let cache = pyc_store::PycInputCache::default();
            let runner = pyc_sweep::Runner::open(&store, &binary_id, &sweep_id)?;
            let progress =
                runner.run(&cache, max_methods, |id| store::open_snapshot(&store, id))?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::PycSweepProgress(BytecodeSweepInput {
            binary: BytecodeSweepPrepareInput { binary_id, store },
            sweep_id,
        }) => {
            let progress = pyc_sweep::Runner::open(&store, &binary_id, &sweep_id)?.progress()?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::PycSweepPage(BytecodeSweepPageInput {
            sweep,
            offset,
            limit,
        }) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let page =
                pyc_sweep::Runner::open(&store, &binary_id, &sweep_id)?.read_page(offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::PycSweepModules(BytecodeSweepPageInput {
            sweep,
            offset,
            limit,
        }) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = sweep;
            let runner = pyc_sweep::Runner::open(&store, &binary_id, &sweep_id)?;
            println!(
                "{}",
                serde_json::to_string(&runner.read_modules(offset, limit)?)?
            );
        }
        Command::PycDump {
            target,
            store,
            max_input_bytes,
            module,
            scripts_only,
            code_index,
            max_modules,
            output_dir,
            text,
        } => {
            run_pyc_dump(
                &store,
                &target,
                max_input_bytes,
                module.as_deref(),
                scripts_only,
                code_index,
                max_modules,
                output_dir.as_deref(),
                text,
            )?;
        }
        Command::WasmSweepRun(input) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = input.sweep;
            let progress = wasm_sweep::Runner::open(&store, &binary_id, &sweep_id)?
                .run_with_snapshot(input.max_functions, || {
                    store::open_snapshot(&store, &binary_id)
                })?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::WasmSweepProgress(BytecodeSweepInput {
            binary: BytecodeSweepPrepareInput { binary_id, store },
            sweep_id,
        }) => {
            let progress = wasm_sweep::Runner::open(&store, &binary_id, &sweep_id)?.progress()?;
            println!("{}", serde_json::to_string(&progress)?);
        }
        Command::WasmSweepPage(input) => {
            let BytecodeSweepInput {
                binary: BytecodeSweepPrepareInput { binary_id, store },
                sweep_id,
            } = input.sweep;
            let page =
                wasm_sweep::read_page(&store, &binary_id, &sweep_id, input.offset, input.limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::SourceImport { path, store } => {
            let result = source_index::import_directory(&store, &path)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SourceInventory {
            snapshot_id,
            store,
            offset,
            limit,
        } => {
            let result = source_index::inventory(&store, &snapshot_id, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SourceSearch {
            snapshot_id,
            query,
            store,
            offset,
            limit,
        } => {
            let result = source_index::search(&store, &snapshot_id, &query, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SourceRead {
            snapshot_id,
            path,
            store,
            offset,
            limit,
        } => {
            let result = source_index::read_file(&store, &snapshot_id, &path, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SourceBuildSymbols(SourceBuildSymbolsInput {
            snapshot_id,
            store,
            edition,
        }) => {
            let index = source_symbols::build(&store, &snapshot_id, edition)?;
            println!("{}", serde_json::to_string(&index)?);
        }
        Command::SourceSymbols(SourceSymbolsInput {
            snapshot_id,
            index_id,
            name,
            role,
            store,
            offset,
            limit,
        }) => {
            let page =
                source_symbols::page(&store, &snapshot_id, &index_id, &name, role, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::IpswInventory {
            path,
            offset,
            limit,
        } => {
            let result = ipsw::inventory(&path, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Img4Inspect {
            path,
            byte_offset,
            limit,
        } => {
            let result = img4::inspect(&path, byte_offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Materialize {
            archive,
            index,
            output_dir,
            max_bytes,
        } => {
            let result = artifact::materialize_entry(&archive, index, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::MaterializeSlice {
            path,
            index,
            output_dir,
            max_bytes,
        } => {
            let result = artifact::materialize_macho_slice(&path, index, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::MaterializeImg4Payload {
            path,
            output_dir,
            max_bytes,
        } => {
            let result = artifact::materialize_img4_payload(&path, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::DecodeImg4Payload {
            path,
            output_dir,
            max_bytes,
        } => {
            let result = artifact::decode_img4_payload(&path, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::InspectXaAudio { path } => {
            println!(
                "{}",
                serde_json::to_string(&artifact::inspect_xa_audio(&path)?)?
            );
        }
        Command::ScanPsTim {
            path,
            offset,
            scan_bytes,
            limit,
        } => {
            let page = artifact::scan_ps_tim(&path, offset, scan_bytes, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::DecodePsTim {
            path,
            offset,
            palette_index,
            output_dir,
            max_bytes,
        } => {
            let png =
                artifact::decode_ps_tim(&path, offset, palette_index, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&png)?);
        }
        Command::ScanPsVag {
            path,
            offset,
            scan_bytes,
            limit,
        } => {
            let page = artifact::scan_ps_vag(&path, offset, scan_bytes, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::DecodePsVag {
            path,
            offset,
            output_dir,
            max_bytes,
        } => {
            let wav = artifact::decode_ps_vag(&path, offset, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&wav)?);
        }
        Command::DecodeXaAudio {
            path,
            file_number,
            channel,
            output_dir,
            max_bytes,
        } => {
            let result =
                artifact::decode_xa_audio(&path, file_number, channel, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::ChildOrigin { origin_id, store } => {
            let mut origin = store::read_child_origin(&store, &origin_id)?;
            origin["origin_id"] = serde_json::json!(origin_id.to_ascii_lowercase());
            println!("{}", serde_json::to_string(&origin)?);
        }
        Command::MaterializeDmgVolume {
            path,
            index,
            output_dir,
            max_bytes,
        } => {
            let result = artifact::materialize_dmg_volume(&path, index, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::HfsCatalog {
            path,
            cursor,
            limit,
        } => {
            let page = artifact::inspect_hfs_catalog(&path, cursor, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::ApfsDirectory {
            path,
            volume_oid,
            inode,
            offset,
            limit,
        } => {
            let page = apfs::list_directory(
                &mut std::fs::File::open(path)?,
                volume_oid,
                inode,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::ApfsFileExtents {
            path,
            volume_oid,
            inode,
            offset,
            limit,
        } => {
            let page = apfs::file_extents(
                &mut std::fs::File::open(path)?,
                volume_oid,
                inode,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::MaterializeApfsFile {
            path,
            volume_oid,
            inode,
            output_dir,
            max_bytes,
        } => {
            let (file, child) =
                artifact::materialize_apfs_file(&path, volume_oid, inode, &output_dir, max_bytes)?;
            let mut result = serde_json::to_value(file)?;
            result["child"] = serde_json::to_value(child)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Apple {
            path,
            operation,
            member,
            aea_key,
            aea_private_key,
            volume_oid,
            snapshot_xid,
            file,
            inode,
            index,
            offset,
            limit,
            no_firmlinks,
            output_dir,
            max_bytes,
            max_scan_bytes,
        } => {
            let request = cuts::cryptex_agent::AppleRequest {
                operation,
                volume_oid,
                snapshot_xid,
                path: file,
                inode,
                index,
                offset,
                limit,
                follow_firmlinks: Some(!no_firmlinks),
                peek: Some(true),
                max_bytes: Some(max_bytes),
                max_scan_bytes,
                member,
                aea_key,
                aea_private_key,
            };
            let (mut result, child) = cuts::cryptex_agent::run(&path, &request, Some(&output_dir))?;
            result["child"] = cuts::cryptex_agent::child_json(&child);
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::MaterializeHfsFile {
            path,
            locator,
            output_dir,
            max_bytes,
        } => {
            let result = artifact::materialize_hfs_file(&path, locator, &output_dir, max_bytes)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Import {
            path,
            store: store_path,
            max_input_bytes,
        } => {
            let snapshot =
                store::snapshot_input_reusing_verified(&path, &store_path, max_input_bytes)?;
            println!("{}", serde_json::to_string(&snapshot)?);
        }
        Command::Analyze {
            path,
            address,
            store: store_path,
            max_instructions,
            max_blocks,
            max_input_bytes,
        } => {
            let snapshot =
                store::snapshot_input_reusing_verified(&path, &store_path, max_input_bytes)?;
            let saved = analyze_saved(
                &snapshot.path,
                &store_path,
                &snapshot.binary_id,
                address,
                analysis::Limits {
                    max_instructions,
                    max_blocks,
                },
            )?;
            println!("{}", serde_json::to_string(&saved)?);
        }
        Command::AnalyzeId {
            binary_id,
            address,
            store: store_path,
            max_instructions,
            max_blocks,
        } => {
            let limits = analysis::Limits {
                max_instructions,
                max_blocks,
            };
            if let Some(saved) = store::cached_function(&store_path, &binary_id, address, limits)? {
                println!("{}", serde_json::to_string(&saved)?);
                return Ok(());
            }
            let snapshot_path = store::open_snapshot(&store_path, &binary_id)?;
            let saved = analyze_saved(&snapshot_path, &store_path, &binary_id, address, limits)?;
            println!("{}", serde_json::to_string(&saved)?);
        }
        Command::DecompileId {
            binary_id,
            address,
            graph_artifact_id,
            store: store_path,
        } => {
            let context = decompile::pipeline::Context::current();
            if let Some(graph_id) = graph_artifact_id.as_deref()
                && let Some(saved) = decompile::pipeline::cached_current_for_pin(
                    &store_path,
                    &binary_id,
                    address,
                    graph_id,
                )?
            {
                println!("{}", serde_json::to_string(&saved)?);
                return Ok(());
            }
            let (graph, graph_id) = store::load_function_graph(
                &store_path,
                &binary_id,
                address,
                graph_artifact_id.as_deref(),
                65_536,
                4_096,
            )?;
            let callees = decompile::callees::for_binary(&store_path, &binary_id, None);
            let output = decompile::pipeline::run_owned_with(graph, &context, callees.as_ref());
            let saved = decomp_store::save_output(&store_path, &binary_id, &graph_id, &output)?;
            println!("{}", serde_json::to_string(&saved)?);
        }
        Command::ReadDecompilation {
            binary_id,
            address,
            artifact_id,
            store: store_path,
            offset,
            limit,
        } => {
            let page = decomp_store::read_decompilation_page(
                &store_path,
                &binary_id,
                address,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::ReadDecompilationDiagnostics {
            binary_id,
            address,
            artifact_id,
            store: store_path,
            offset,
            limit,
        } => {
            let page = decomp_store::read_diagnostic_page(
                &store_path,
                &binary_id,
                address,
                &artifact_id,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::ReadSemanticDocument {
            binary_id,
            address,
            artifact_id,
            document,
            store: store_path,
            offset,
            limit,
        } => {
            let page = decomp_store::read_semantic_document_page(
                &store_path,
                &binary_id,
                address,
                &artifact_id,
                document,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::Read {
            store: store_path,
            binary_id,
            address,
            offset,
            limit,
            artifact_id,
        } => {
            let result = store::read_function_page_artifact(
                &store_path,
                &binary_id,
                address,
                offset,
                limit,
                artifact_id.as_deref(),
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepPrepare {
            binary_id,
            store: store_path,
            max_candidates,
            max_instructions,
            max_scan_bytes,
        } => {
            let binary_id = sweep_binary_id(&store_path, &binary_id)?;
            let result = sweep::prepare_sweep(
                &store_path,
                &binary_id,
                discovery::DiscoveryLimits {
                    max_candidates,
                    max_instructions,
                    max_scan_bytes,
                },
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepRun {
            binary_id,
            sweep_id,
            store: store_path,
            all: true,
            workers,
            time_budget,
            candidate_deadline_ms,
            ..
        } => {
            let binary_id = sweep_binary_id(&store_path, &binary_id)?;
            let report = run_whole_sweep(
                &store_path,
                &binary_id,
                &sweep_id,
                workers,
                time_budget,
                candidate_deadline_ms,
            )?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Command::SweepRun {
            binary_id,
            sweep_id,
            store: store_path,
            max_candidates,
            ..
        } => {
            let binary_id = sweep_binary_id(&store_path, &binary_id)?;
            let result =
                sweep::run_sweep_slice(&store_path, &binary_id, &sweep_id, max_candidates)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepExport(SweepExportArgs {
            binary_id,
            output,
            store,
            workers,
            max_candidates,
            max_instructions,
            max_scan_bytes,
            candidate_deadline_ms,
            export_threads,
        }) => {
            let started = std::time::Instant::now();
            validate_sweep_export_output(&output)?;
            let options = whole_sweep_options(workers, None, candidate_deadline_ms)?;
            let limits = discovery::DiscoveryLimits {
                max_candidates,
                max_instructions,
                max_scan_bytes,
            };
            #[cfg(cuts_linux)]
            if !std::env::var_os("CUTS_BENCH_AUTO_CAPSULE_STORE").is_some_and(|value| value == "1")
                && let Some(receipt) =
                    try_automatic_bootstrap(&binary_id, &store, &output, limits, &options)?
            {
                print_sweep_export(
                    &receipt.prepare,
                    &receipt.sweep,
                    Some(receipt.artifact.rows),
                    receipt.prepare_us / 1_000,
                    receipt.sweep_us / 1_000,
                    (receipt.assemble_us + receipt.publish_us) / 1_000,
                );
                return Ok(());
            }
            if let Some(receipt) =
                benchmark_cold_capsule(&binary_id, &store, &output, limits, &options)?
            {
                print_sweep_export(
                    &receipt.prepare,
                    &receipt.sweep,
                    Some(receipt.artifact.rows),
                    receipt.prepare_us / 1_000,
                    receipt.sweep_us / 1_000,
                    (receipt.assemble_us + receipt.publish_us) / 1_000,
                );
                return Ok(());
            }
            let target = sweep_target(&store, &binary_id)?;
            let binary_id = target.binary_id;
            let (runner, prepared) = match target.snapshot.as_deref() {
                Some(path) => {
                    sweep::SweepRunner::prepare_with_snapshot(&store, &binary_id, limits, path)?
                }
                None => sweep::SweepRunner::prepare(&store, &binary_id, limits)?,
            };
            let prepare_ms = started.elapsed().as_millis();
            let stage = std::time::Instant::now();
            let (report, staged) = if prepared.pending > 0
                && prepared.pending == prepared.candidate_count
            {
                runner.run_to_completion_with_export(&options, &mut report_sweep_update, &output)?
            } else {
                (
                    runner.run_to_completion_from_store(&options, &mut report_sweep_update)?,
                    None,
                )
            };
            let sweep_ms = stage.elapsed().as_millis();
            let stage = std::time::Instant::now();
            let exported = if report.stop_reason == sweep::SweepStopReason::Finished
                && !matches!(
                    report.progress.discovery_status,
                    discovery::DiscoveryStatus::Unsupported | discovery::DiscoveryStatus::Failed
                ) {
                let from_fresh = match staged {
                    Some(archive) => archive.publish()?,
                    None => None,
                };
                Some(match from_fresh {
                    Some(rows) => rows,
                    None => {
                        let threads = if export_threads == 0 {
                            std::thread::available_parallelism().map_or(4, |n| n.get().min(8))
                        } else {
                            export_threads.min(16)
                        };
                        sweep::export_pseudocode_with_threads(
                            &store,
                            &binary_id,
                            &prepared.sweep_id,
                            &output,
                            threads,
                        )?
                    }
                })
            } else {
                None
            };
            print_sweep_export(
                &prepared,
                &report,
                exported,
                prepare_ms,
                sweep_ms,
                stage.elapsed().as_millis(),
            );
        }
        Command::SweepProgress {
            binary_id,
            sweep_id,
            store: store_path,
        } => {
            let result = sweep::sweep_progress(&store_path, &binary_id, &sweep_id)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepPage {
            binary_id,
            sweep_id,
            store: store_path,
            offset,
            limit,
        } => {
            let result = sweep::read_sweep_page(&store_path, &binary_id, &sweep_id, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepIntegrity {
            binary_id,
            sweep_id,
            kind,
            store: store_path,
            offset,
            limit,
        } => {
            let result = sweep::read_sweep_integrity(
                &store_path,
                &binary_id,
                &sweep_id,
                kind,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepRanges {
            binary_id,
            sweep_id,
            store: store_path,
            offset,
            limit,
        } => {
            let result =
                sweep::read_sweep_ranges(&store_path, &binary_id, &sweep_id, offset, limit)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SweepInlineData {
            binary_id,
            sweep_id,
            store: store_path,
            offset,
            limit,
        } => {
            let page =
                sweep::read_sweep_inline_data(&store_path, &binary_id, &sweep_id, offset, limit)?;
            let mut value = serde_json::to_value(page)?;
            cuts::mcp_json::encode_addresses(&mut value);
            println!("{}", value);
        }
        Command::XrefBuild {
            binary_id,
            sweep_id,
            include_data,
            store,
        } => {
            let index =
                references::build_with_options(&store, &binary_id, &sweep_id, include_data)?;
            println!("{}", serde_json::to_string(&index)?);
        }
        Command::XrefTo {
            binary_id,
            index_id,
            target,
            store,
            offset,
            limit,
        } => {
            let page = references::page(&store, &binary_id, &index_id, target, offset, limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::XrefFrom {
            binary_id,
            address,
            graph_artifact_id,
            store,
            offset,
            limit,
        } => {
            let page = references::page_from(
                &store,
                &binary_id,
                &graph_artifact_id,
                address,
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::ReadNativeBytes {
            binary_id,
            address,
            store,
            length,
            allow_short,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let source = native_view::ImageSource::resolve_in_store(&store, &path)?;
            let page = source.mapped_bytes(&binary_id, address, length, allow_short)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::InstructionsAt {
            binary_id,
            address,
            store,
            count,
        } => {
            let path = store::open_snapshot(&store, &binary_id)?;
            let source = native_view::ImageSource::resolve_observed(&path, |parent| {
                store::open_snapshot(&store, parent)
            })?;
            let image = source.open()?;
            let mut reply = serde_json::to_value(cuts::instruction_window::instructions_at(
                &image, address, count,
            )?)?;
            reply["binary_id"] = serde_json::json!(binary_id);
            println!("{reply}");
        }
        Command::StringsBuild { binary_id, store } => {
            let binary_id = navigation_id(&store, &binary_id)?;
            let index = strings::build(&store, &binary_id)?;
            println!("{}", serde_json::to_string(&index)?);
        }
        Command::Strings { mut filter, limit } => {
            filter.binary_id = navigation_id(&filter.store, &filter.binary_id)?;
            let Some(index_id) = filter.index_id()? else {
                return Ok(());
            };
            let page = strings::page(
                &filter.store,
                &filter.binary_id,
                &index_id,
                &filter.query(),
                filter.offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::StringsXrefs {
            mut filter,
            reference_index_id,
            limit,
            max_references,
        } => {
            filter.binary_id = navigation_id(&filter.store, &filter.binary_id)?;
            let Some(index_id) = filter.index_id()? else {
                return Ok(());
            };
            let page = strings::references_to_strings(
                &filter.store,
                &filter.binary_id,
                &index_id,
                reference_index_id.as_deref(),
                &filter.query(),
                filter.offset,
                limit,
                max_references,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::Functions {
            binary_id,
            sweep_id,
            name,
            name_contains,
            ignore_case,
            address,
            containing,
            status,
            offset,
            limit,
            probe_limit,
            store,
        } => {
            let binary_id = navigation_id(&store, &binary_id)?;
            let sweep_id = match sweep_id {
                Some(sweep_id) => sweep_id,
                None => match catalog::best_native_sweep(&store, &binary_id)? {
                    Some(sweep_id) => sweep_id,
                    None => {
                        println!(
                            "{}",
                            serde_json::json!({
                                "status": "sweep_not_prepared",
                                "binary_id": binary_id,
                                "message": "No native sweep exists for this binary. Run sweep-prepare, then sweep-run until pending is 0.",
                            })
                        );
                        return Ok(());
                    }
                },
            };
            let found = lookup::find_functions(
                &store,
                &binary_id,
                &sweep_id,
                &lookup::FunctionQuery {
                    name,
                    name_contains,
                    ignore_case,
                    address,
                    containing,
                    status,
                },
                offset,
                limit,
                probe_limit,
            )?;
            println!("{}", serde_json::to_string(&found)?);
        }
        Command::Symbols {
            binary_id,
            view,
            query,
            ignore_case,
            offset,
            limit,
            store,
        } => {
            let binary_id = navigation_id(&store, &binary_id)?;
            let page = symbols::page(
                &store,
                &binary_id,
                &symbols::SymbolQuery {
                    view,
                    name_contains: query,
                    ignore_case,
                },
                offset,
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        Command::Catalog {
            binary_id,
            offset,
            limit,
            store,
        } => {
            let listing = catalog::list(&store, binary_id.as_deref(), offset, limit)?;
            println!("{}", serde_json::to_string(&listing)?);
        }
        Command::DecompileAt {
            binary_id,
            address,
            limit,
            store,
        } => {
            let binary_id = navigation_id(&store, &binary_id)?;
            let result = lookup::decompile_at(&store, &binary_id, address, limit, || {
                lookup::open_image_in_store(&store, &binary_id)
            })?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::PreviewNativeFunctions {
            path,
            addresses,
            fileset_ordinal,
            max_instructions,
            max_lines,
            evidence_instructions,
            evidence_address,
            max_input_bytes,
            store,
        } => {
            let previews = native_preview::preview_native_functions(
                &path,
                &store,
                max_input_bytes,
                &addresses,
                native_preview::PreviewLimits {
                    max_instructions,
                    max_lines,
                    evidence_instructions,
                    evidence_address,
                },
                fileset_ordinal,
            )?;
            println!("{}", serde_json::to_string(&previews)?);
        }
        Command::PreviewFunctionInventory {
            path,
            page,
            from,
            named_only,
            store,
            max_input_bytes,
        } => {
            let result = onecall::preview_function_inventory(
                &store,
                &path,
                max_input_bytes,
                &onecall::FunctionListing {
                    offset: page.offset,
                    limit: page.limit,
                    from,
                    named_only,
                },
            )?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::FindFunction {
            target,
            detail,
            name,
            contains,
            ignore_case,
            page,
        } => {
            let annotated = !target.no_annotations;
            target.run_shaped(onecall::Tool::FindFunction, &detail, |session| {
                let query = function_index::NameQuery {
                    text: name,
                    contains,
                    ignore_case,
                };
                let mut answer = onecall::find_function(session, &query, page.offset, page.limit)?;
                cuts::annotations::present::find_function(
                    session,
                    &query,
                    page.limit,
                    annotated,
                    &mut answer,
                );
                Ok(answer)
            })?
        }
        Command::Metadata {
            target,
            kind,
            name,
            filter,
            page,
            methods,
        } => target.run(|session| {
            let request = cuts::macho_meta_query::Request {
                kind,
                name,
                filter,
                offset: page.offset,
                limit: page.limit,
                methods,
            };
            onecall::metadata(session, &request)
        })?,
        Command::FunctionAt {
            target,
            detail,
            address,
        } => target.run_shaped(onecall::Tool::FunctionAt, &detail, |session| {
            onecall::function_at(session, address)
        })?,
        Command::FunctionCoverage { target } => target.run(onecall::function_coverage)?,
        Command::Decompile {
            mut target,
            detail,
            function,
            offset,
            max_bytes,
            evidence,
            assume_entry,
            entry,
            export,
            text,
            style,
            neon_style,
        } => {
            let special = entry || export.is_some();
            anyhow::ensure!(
                special != function.is_some(),
                "--entry or --export takes no function argument, and a function is required otherwise"
            );
            let subject = function
                .as_deref()
                .map(onecall::parse_subject)
                .transpose()?;
            let options = onecall::DecompileOptions {
                offset,
                max_bytes,
                with_evidence: evidence,
                compact_evidence: false,
                assume_entry: assume_entry || special,
                // A brief answer shows no function row or index summary,
                // so a declared start needs no function index.
                tables_first: detail.detail()? == onecall::Detail::Brief,
            };
            target.annotated_bytes = Some(max_bytes);
            let annotated = !target.no_annotations;
            let handwritten = style.eq_ignore_ascii_case("handwritten")
                || style.eq_ignore_ascii_case("hand-written");
            let neon = cuts::decompile::float_expr::NeonStyle::parse(&neon_style);
            let task = |session: &onecall::Session<'_>| {
                let mut res = if entry {
                    onecall::decompile_image_entry(session, options)?
                } else if let Some(export) = export.as_deref() {
                    onecall::decompile_pe_export(session, export, options)?
                } else {
                    let subject = subject.as_ref().expect("a function argument");
                    cuts::annotations::present::by_name(session, subject, annotated, |subject| {
                        onecall::decompile(session, subject, options)
                    })?
                };
                if handwritten
                    && let Some(raw_c) = res
                        .get("pseudocode")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                {
                    let (clean, _, _, _) =
                        cuts::cpp_compilable_emitter::transform_function_handwritten(
                            &raw_c, neon, true, None, None,
                        );
                    res["pseudocode"] = serde_json::Value::String(clean);
                }
                Ok(res)
            };
            if text {
                anyhow::ensure!(!evidence, "--text and --evidence cannot be combined");
                target.run_text(&detail, task)?
            } else {
                target.run_shaped(onecall::Tool::Decompile, &detail, task)?
            }
        }
        Command::Xrefs {
            target,
            detail,
            function,
            page,
        } => {
            let subject = onecall::parse_subject(&function.function)?;
            let annotated = !target.no_annotations;
            target.run_shaped(onecall::Tool::Xrefs, &detail, |session| {
                cuts::annotations::present::by_name(session, &subject, annotated, |subject| {
                    onecall::xrefs(session, subject, page.offset, page.limit)
                })
            })?
        }
        Command::Callers {
            target,
            detail,
            function,
            page,
        } => {
            let subject = onecall::parse_subject(&function.function)?;
            let annotated = !target.no_annotations;
            target.run_shaped(onecall::Tool::Callers, &detail, |session| {
                cuts::annotations::present::by_name(session, &subject, annotated, |subject| {
                    onecall::call_graph(session, subject, false, page.offset, page.limit)
                })
            })?
        }
        Command::Callees {
            target,
            detail,
            function,
            page,
        } => {
            let subject = onecall::parse_subject(&function.function)?;
            let annotated = !target.no_annotations;
            target.run_shaped(onecall::Tool::Callees, &detail, |session| {
                cuts::annotations::present::by_name(session, &subject, annotated, |subject| {
                    onecall::call_graph(session, subject, true, page.offset, page.limit)
                })
            })?
        }
        Command::FindString {
            target,
            detail,
            text,
            ignore_case,
            exact,
            offset,
            limit,
            max_references,
        } => target.run_shaped(onecall::Tool::FindString, &detail, |session| {
            let search = onecall::StringSearch {
                text,
                ignore_case,
                exact,
            };
            onecall::find_string(session, &search, offset, limit, max_references)
        })?,
        Command::Prepare {
            mut target,
            no_strings,
            wait,
        } => {
            if wait {
                target.budget_ms = Some(onecall::MAX_BUDGET_MS);
            }
            target.run(|session| session.prepare(!no_strings))?
        }
        Command::Kernel {
            path,
            view,
            kext,
            query,
            address,
            offset,
            limit,
            store,
        } => {
            let options = cuts::kernel_query::QueryOptions {
                kext,
                query,
                address,
                offset,
                limit: Some(limit),
            };
            let result = cuts::kernel_query::query(&store, &path, view, &options)?;
            println!("{result}");
        }
        Command::KernelSweep {
            path,
            kext,
            workers,
            time_budget,
            candidate_deadline_ms,
            store,
            max_input_bytes,
        } => {
            if let Some(seconds) = time_budget {
                anyhow::ensure!(
                    seconds.is_finite() && (0.0..=31_536_000.0).contains(&seconds),
                    "time-budget must be between 0 and 31536000 seconds"
                );
            }
            let options = cuts::kernel_query::SweepOptions {
                kexts: kext,
                workers,
                time_budget: time_budget.map(std::time::Duration::from_secs_f64),
                candidate_deadline: candidate_deadline_ms.map(std::time::Duration::from_millis),
                max_input_bytes,
            };
            let result = cuts::kernel_query::sweep_all(&store, &path, &options, &mut |row| {
                eprintln!(
                    "{}",
                    serde_json::json!({"event": "kext_sweep", "kext": row})
                );
            })?;
            println!("{result}");
        }
        Command::ValueOrigin {
            target,
            detail,
            at,
            what,
        } => {
            let what = onecall::dataflow::OriginWhat::parse(&what)?;
            let detail = detail.detail()?;
            target.run(|session| onecall::dataflow::value_origin(session, at, &what, detail))?
        }
        Command::ValueUses {
            target,
            detail,
            at,
            what,
            offset,
            limit,
        } => {
            let what = onecall::dataflow::UsesWhat::parse(&what)?;
            let detail = detail.detail()?;
            target.run(|session| {
                onecall::dataflow::value_uses(session, at, what, offset, limit, detail)
            })?
        }
        Command::CallerArgs {
            target,
            detail,
            function,
            arg,
            offset,
            limit,
        } => {
            let subject = onecall::parse_subject(&function.function)?;
            let detail = detail.detail()?;
            target.run(|session| {
                onecall::dataflow::caller_args(session, &subject, arg, offset, limit, detail)
            })?
        }
        Command::SearchBytes {
            target,
            detail,
            pattern,
            scope,
            section,
            range,
            paging,
        } => {
            let search = cuts::search::ByteSearch {
                pattern,
                scope: cuts::search::Scope::parse(
                    scope.as_deref(),
                    section.as_deref(),
                    range.as_deref(),
                )?,
                paging: paging.paging(&detail)?,
            };
            target.run(|session| cuts::search::search_bytes(session, &search))?
        }
        Command::SearchInstructions {
            target,
            detail,
            pattern,
            source,
            section,
            paging,
        } => {
            let search = cuts::search::InsnSearch {
                pattern,
                source: source.parse()?,
                section,
                paging: paging.paging(&detail)?,
            };
            target.run(|session| cuts::search::search_instructions(session, &search))?
        }
        Command::SearchConstants {
            target,
            detail,
            value,
            name,
            list,
            width,
            endian,
            place,
            displacements,
            data_in_code,
            source,
            paging,
        } => {
            let search = cuts::search::ConstSearch {
                value,
                name,
                list,
                width,
                endian,
                place,
                displacements,
                data_in_code,
                source: source.parse()?,
                paging: paging.paging(&detail)?,
            };
            target.run(|session| cuts::search::search_constants(session, &search))?
        }
        Command::Annotate { target, args } => {
            target.run(|session| cuts::annotations::cli::annotate(session, &args))?
        }
        Command::Annotations { target, args } => {
            target.run(|session| cuts::annotations::cli::list(session, &args))?
        }
        Command::AnnotationsExport { target, args } => {
            target.run(|session| cuts::annotations::cli::export(session, &args))?
        }
        Command::AnnotationsImport { target, args } => {
            target.run(|session| cuts::annotations::cli::import(session, &args))?
        }
        Command::TypesDefine { target, args } => {
            target.run(|session| cuts::types::cli::define(session, &args))?
        }
        Command::Types { target, args } => {
            target.run(|session| cuts::types::cli::list(session, &args))?
        }
        Command::TypesApply { target, args } => {
            target.run(|session| cuts::types::cli::apply(session, &args))?
        }
        Command::TypesLoad { target, args } => {
            target.run(|session| cuts::types::cli::load(session, &args))?
        }
        Command::TypesRemove { target, args } => {
            target.run(|session| cuts::types::cli::remove(session, &args))?
        }
        Command::Diff(args) => args.run()?,
        Command::Emulate {
            target,
            detail,
            function,
            emulation,
        } => {
            let subject = onecall::parse_subject(&function.function)?;
            let detail = detail.detail()?;
            let (request, render) = emulation.request()?;
            target.run(|session| {
                onecall::emulate::emulate(session, &subject, request.clone(), render, detail)
            })?
        }
        Command::EmulateUntil {
            target,
            detail,
            function,
            emulation,
            until,
            hit,
            show,
        } => {
            let subject = onecall::parse_subject(&function.function)?;
            let detail = detail.detail()?;
            let (mut request, render) = emulation.request()?;
            request.until = Some((until, hit));
            request.views = show
                .iter()
                .map(|text| cuts::emulate::View::parse(text))
                .collect::<Result<_>>()?;
            target.run(|session| {
                onecall::emulate::emulate(session, &subject, request.clone(), render, detail)
            })?
        }
        Command::InteropImport { target, args } => {
            target.run(|session| cuts::interop::cli::import(session, &args))?
        }
        Command::InteropExport { target, args } => {
            target.run(|session| cuts::interop::cli::export_command(session, &args))?
        }
        Command::Debug {
            target,
            detail,
            debug,
        } => {
            let detail = detail.detail()?;
            target.run(|session| onecall::debugger::cli(session, &debug, detail))?
        }
        Command::Assemble { target, args } => {
            if matches!(
                target.target.as_str(),
                "x86_64" | "aarch64" | "arm64" | "amd64"
            ) {
                let value = cuts::patch::cli::assemble_arch(&target.target, &args)?;
                println!("{}", serde_json::to_string(&value)?);
            } else {
                target.run(|session| cuts::patch::cli::assemble(session, &args))?
            }
        }
        Command::Patch { target, args } => {
            target.run(|session| cuts::patch::cli::patch(session, &args))?
        }
        Command::Patches { target, args } => {
            target.run(|session| cuts::patch::cli::patches(session, &args))?
        }
        Command::PatchPreview { target, args } => {
            target.run(|session| cuts::patch::cli::preview(session, &args))?
        }
        Command::PatchWrite { target, args } => {
            target.run(|session| cuts::patch::cli::write(session, &args))?
        }
        Command::Classes {
            target,
            detail,
            query,
            offset,
            limit,
        } => {
            let detail = detail.detail()?;
            target.run(|session| {
                cuts::classes::tools::list_classes(session, query.as_deref(), offset, limit, detail)
            })?
        }
        Command::Class {
            target,
            detail,
            class,
            slot_offset,
            slot_limit,
        } => {
            let detail = detail.detail()?;
            target.run(|session| {
                cuts::classes::tools::read_class(session, &class, slot_offset, slot_limit, detail)
            })?
        }
        Command::LibsigBuild(args) => {
            println!(
                "{}",
                serde_json::to_string(&cuts::libsig::cli::build(&args)?)?
            );
        }
        Command::LibsigApply { target, args } => {
            target.run(|session| cuts::libsig::cli::apply(session, &args))?
        }
        Command::LibsigMatches { target, args } => {
            target.run(|session| cuts::libsig::cli::matches(session, &args))?
        }
        Command::LibsigPackSdk {
            sdk_dir,
            arch,
            name,
            out,
        } => {
            let parsed_arch = cuts::libsig::format::Arch::parse(&arch).ok_or_else(|| {
                anyhow::anyhow!(
                    "unsupported arch '{arch}' (expected x86_64, aarch64, xtensa, riscv32, arm32)"
                )
            })?;
            let pack_name = name.unwrap_or_else(|| {
                sdk_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "sdk".to_owned())
            });
            let build_opts = cuts::libsig::generate::BuildOptions {
                name: Some(pack_name.clone()),
                version: None,
                generator: format!("cuts {}", env!("CARGO_PKG_VERSION")),
            };
            let (sets, report) =
                cuts::libsig::generate::pack_sdk_directory(&sdk_dir, &build_opts)?;
            let chosen = sets
                .into_iter()
                .find(|s| s.header.arch == Some(parsed_arch))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no signatures found for arch '{}' under {}",
                        parsed_arch.as_str(),
                        sdk_dir.display()
                    )
                })?;
            if let Some(p) = out.parent()
                && !p.as_os_str().is_empty()
            {
                std::fs::create_dir_all(p)?;
            }
            let encoded = cuts::libsig::format::write(&chosen);
            std::fs::write(&out, encoded)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "ok",
                    "output": out.display().to_string(),
                    "arch": parsed_arch.as_str(),
                    "name": chosen.header.name,
                    "signatures": chosen.signatures.len(),
                    "objects_scanned": report.objects,
                    "functions_seen": report.functions_seen,
                    "duplicates_merged": report.duplicates_merged,
                }))?
            );
        }
        Command::LuaDump {
            path,
            proto,
            xxtea_key,
            xxtea_sign,
            inspect_only,
            json,
        } => run_lua_dump(
            &path,
            proto,
            xxtea_key.as_deref(),
            xxtea_sign.as_deref(),
            inspect_only,
            json,
        )?,
        Command::HermesDump {
            path,
            function,
            inspect_only,
            app_only,
            json,
        } => run_hermes_dump(&path, function, inspect_only, app_only, json)?,
        Command::Il2cppInspect {
            metadata,
            binary,
            assembly,
            types,
            store,
            offset,
            limit,
            json,
        } => run_il2cpp_inspect(
            &metadata,
            binary.as_deref(),
            assembly.as_deref(),
            types,
            &store,
            offset,
            limit,
            json,
        )?,
        Command::Il2cppDecompile {
            binary,
            metadata,
            method,
            apply_annotations,
            store,
            json,
        } => run_il2cpp_decompile(&binary, &metadata, &method, apply_annotations, &store, json)?,
        Command::DartInspect {
            path,
            decompile,
            store,
            json,
        } => run_dart_inspect(&path, decompile.as_deref(), &store, json)?,
        Command::UnrealDump {
            path,
            export,
            extract,
            output,
            aes_key,
            offset,
            limit,
            json,
        } => run_unreal_dump(
            &path,
            export,
            extract.as_deref(),
            output.as_deref(),
            aes_key.as_deref(),
            offset,
            limit,
            json,
        )?,
        Command::UpxUnpack {
            path,
            output,
            inspect_only,
            json,
        } => run_upx_unpack(&path, output.as_deref(), inspect_only, json)?,
        Command::Deobfuscate {
            path,
            function,
            emulate_init,
            dse,
            store,
            json,
        } => run_deobfuscate(&path, &function, emulate_init, dse, &store, json)?,
        Command::SpirvDump {
            path,
            inspect_only,
            json,
        } => run_spirv_dump(&path, inspect_only, json)?,
        Command::EvmDump {
            path,
            function,
            inspect_only,
            json,
        } => run_evm_dump(&path, function.as_deref(), inspect_only, json)?,
        Command::EbpfDump {
            path,
            section,
            inspect_only,
            json,
        } => run_ebpf_dump(&path, section.as_deref(), inspect_only, json)?,
        Command::LegacyDump {
            path,
            function,
            json,
        } => run_legacy_dump(&path, function.as_deref(), json)?,
        Command::AxmlDump {
            path,
            member,
            inspect_only,
            json,
        } => run_axml_dump(&path, member.as_deref(), inspect_only, json)?,
        Command::UnityfsInspect {
            path,
            member,
            offset,
            limit,
            extract,
            output,
        } => run_unityfs_inspect(
            &path,
            member.as_deref(),
            offset,
            limit,
            extract.as_deref(),
            output.as_deref(),
        )?,
        Command::WebglUnpack {
            path,
            output,
            inspect_only,
            offset,
            limit,
        } => run_webgl_unpack(&path, output.as_deref(), inspect_only, offset, limit)?,
        Command::UnityAssets {
            path,
            output,
            kind,
            limit,
            raw_fallback,
            json,
        } => run_unity_assets(&path, output.as_deref(), &kind, limit, raw_fallback, json)?,
        Command::UnityHtml5Kit {
            path,
            wasm,
            output,
            assembly,
            limit,
            decompile_user,
            raw_fallback,
            bake_spine,
            html_preview,
            store,
            json,
        } => run_unity_html5_kit(
            &path,
            wasm.as_deref(),
            output.as_deref(),
            &assembly,
            limit,
            decompile_user,
            raw_fallback,
            bake_spine,
            html_preview,
            &store,
            json,
        )?,
        Command::WwiseUnpack {
            path,
            output_dir,
            limit,
            json,
        } => {
            let rep = cuts::wwise::unpack_wwise_path(&path, output_dir.as_deref(), limit)?;
            if json || output_dir.is_some() {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Wwise: banks={}, entries={}, wav={}, wem={}",
                    rep.banks.len(),
                    rep.entries.len(),
                    rep.wav_wrapped_count,
                    rep.wem_raw_count
                );
            }
        }
        Command::CocosJsc {
            path,
            xxtea_key,
            xxtea_sign,
            output_dir,
            limit,
            json,
        } => {
            let rep = cuts::cocos_jsc::unpack_cocos_jsc_path(
                &path,
                xxtea_key.as_deref().map(str::as_bytes),
                xxtea_sign.as_deref().map(str::as_bytes),
                output_dir.as_deref(),
                limit,
            )?;
            if json || output_dir.is_some() {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Cocos .jsc: status={}, found={}, decrypted={}, split_so_missing={}",
                    rep.status, rep.jsc_files_found, rep.decrypted_count, rep.split_so_missing
                );
            }
        }
        Command::GodotUnpack {
            path,
            output,
            offset,
            limit,
            raw_only,
            json,
        } => {
            if let Some(out) = output {
                let rep = cuts::godot_pck::extract_pck(&path, &out, limit, !raw_only)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let target = cuts::godot_pck::discover_pck_file(&path).unwrap_or(path);
                let rep = cuts::godot_pck::inspect_path(&target, offset, limit);
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "Godot PCK v{} (engine {}): {} files ({} bytes), exts={:?}",
                        rep.pack_version,
                        rep.engine_version,
                        rep.total_files,
                        rep.total_payload_bytes,
                        rep.extension_counts
                    );
                }
            }
        }
        Command::GdcDump { path, output, json } => {
            let raw = std::fs::read(&path)?;
            let gd = cuts::game_formats::decompile_godot_gdc(&raw)?;
            if let Some(out) = output {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out, gd.as_bytes())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "complete",
                        "output": out.display().to_string(),
                        "bytes_written": gd.len(),
                    }))?
                );
            } else if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "complete",
                        "gdscript": gd,
                    }))?
                );
            } else {
                print!("{gd}");
            }
        }
        Command::JsvmDump { path, output, json } => {
            let rep = cuts::js_vm::decompile_js_vm_path(&path)?;
            if let Some(out) = output {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out, rep.javascript.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.javascript);
            }
        }
        Command::Ue5Utoc {
            path,
            ucas,
            output,
            aes_key,
            offset,
            limit,
        } => {
            if let Some(out) = output {
                let rep = cuts::ue5_zen::extract_iostore(
                    &path,
                    ucas.as_deref(),
                    &out,
                    aes_key.as_deref(),
                    limit,
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let rep =
                    cuts::ue5_zen::inspect_utoc_path(&path, aes_key.as_deref(), offset, limit)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::RgssRuby { path, output, json } => {
            let rep = cuts::game_vm_extra::decompile_rgss_or_ruby_path(&path)?;
            if let Some(out) = output {
                std::fs::create_dir_all(&out)?;
                for s in &rep.scripts {
                    let safe: String = s
                        .name
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let dest = out.join(if safe.ends_with(".rb") {
                        safe
                    } else {
                        format!("{safe}.rb")
                    });
                    std::fs::write(dest, s.ruby_source.as_bytes())?;
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.ruby_source);
            }
        }
        Command::LuauDump { path, output, json } => {
            let rep = cuts::game_vm_extra::decompile_luau_bytecode(&std::fs::read(&path)?)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.luau_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.luau_source);
            }
        }
        Command::SquirrelDump { path, output, json } => {
            let rep = cuts::game_vm_extra::decompile_squirrel_cnut(&std::fs::read(&path)?)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.squirrel_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.squirrel_source);
            }
        }
        Command::HlslDump { path, output, json } => {
            let rep = cuts::shader_ast::decompile_directx_path(&path)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.hlsl.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.hlsl);
            }
        }
        Command::MetalDump { path, output, json } => {
            let rep = cuts::shader_ast::decompile_metallib_path(&path)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.metal_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.metal_source);
            }
        }
        Command::WinscriptDump { path, output, json } => {
            let rep = cuts::win_script::decompile_winscript_path(&path)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.script_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.script_source);
            }
        }
        Command::BeamDump { path, output, json } => {
            let rep = cuts::backend_vm::decompile_beam_path(&path)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.source);
            }
        }
        Command::PhpOpcache { path, output, json } => {
            let rep = cuts::backend_vm::decompile_php_opcache(&std::fs::read(&path)?)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.php_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.php_source);
            }
        }
        Command::PerltclDump { path, output, json } => {
            let rep = cuts::backend_vm::decompile_perl_or_tcl(&std::fs::read(&path)?)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.source);
            }
        }
        Command::MoveDump { path, output, json } => {
            let rep = cuts::web3_vm::decompile_move_path(&path)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.move_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.move_source);
            }
        }
        Command::SolanaAnchor { path, output, json } => {
            let rep = cuts::web3_vm::reconstruct_solana_anchor(&std::fs::read(&path)?)?;
            if let Some(out) = output {
                std::fs::create_dir_all(&out)?;
                std::fs::write(out.join("lib.rs"), rep.anchor_rust.as_bytes())?;
                std::fs::write(
                    out.join("idl.json"),
                    serde_json::to_string_pretty(&rep.idl_json)?,
                )?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.anchor_rust);
            }
        }
        Command::CairoDump { path, output, json } => {
            let rep = cuts::web3_vm::decompile_starknet_sierra(&std::fs::read(&path)?)?;
            if let Some(out) = output {
                std::fs::write(&out, rep.cairo_source.as_bytes())?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.cairo_source);
            }
        }
        Command::GoAst {
            path,
            output_dir,
            package_filter,
            max_functions,
            oss_policy,
            store,
            inline_source,
        } => {
            let policy = cuts::oss_resolver::OssPolicy::parse(&oss_policy)?;
            let rep = cuts::go_ast::decompile_go_path(
                &path,
                Some(&store),
                &cuts::go_ast::GoAstOptions {
                    max_functions,
                    package_filter,
                    oss_policy: policy,
                },
            )?;
            if let Some(dir) = output_dir {
                let written = cuts::go_ast::write_go_project(&rep, &dir)?;
                if inline_source {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": rep.status,
                            "go_version": rep.go_version,
                            "module_path": rep.module_path,
                            "packages_recovered": rep.packages_recovered,
                            "functions_lifted": rep.functions_lifted,
                            "stdlib_skipped": rep.stdlib_skipped,
                            "files_emitted": rep.files.len(),
                            "syntax_errors": rep.syntax_errors,
                            "written_files": written,
                        }))?
                    );
                }
            } else {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::RustAst {
            path,
            output_dir,
            crate_filter,
            max_functions,
            oss_policy,
            store,
            include_crt,
            verify_syntax,
        } => {
            let policy = cuts::oss_resolver::OssPolicy::parse(&oss_policy)?;
            let rep = cuts::rust_ast::decompile_rust_path(
                &path,
                Some(&store),
                &cuts::rust_ast::RustAstOptions {
                    max_functions,
                    crate_filter,
                    oss_policy: policy,
                    include_crt,
                    verify_syntax,
                },
            )?;
            if let Some(dir) = output_dir {
                let _ = cuts::rust_ast::write_rust_project(&rep, &dir)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DelphiAst {
            path,
            output_dir,
            store,
        } => {
            let rep = cuts::delphi_vb6_ast::reconstruct_delphi_pe(&path, Some(&store))?;
            if let Some(dir) = output_dir {
                let _ = cuts::delphi_vb6_ast::write_delphi_project(&rep, &dir)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Vb6Dump { path, output_dir } => {
            let rep = cuts::delphi_vb6_ast::decompile_vb6_pe(&path)?;
            if let Some(dir) = output_dir {
                for (rel, body) in &rep.files {
                    let dest = dir.join(rel);
                    if let Some(par) = dest.parent() {
                        std::fs::create_dir_all(par)?;
                    }
                    std::fs::write(dest, body)?;
                }
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::NativeLangAst {
            path,
            lang,
            output_dir,
            max_functions,
            store,
        } => {
            let lang_opt = cuts::systems_func_ast::NativeLangKind::parse(&lang)?;
            let rep = cuts::systems_func_ast::decompile_native_lang_path(
                &path,
                Some(&store),
                lang_opt,
                max_functions,
            )?;
            if let Some(dir) = output_dir {
                let _ = cuts::systems_func_ast::write_native_lang_project(&rep, &dir)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SpineJson { path, output } => {
            if let Ok(rep) =
                cuts::spine_skel::decode_spine_skel_path(&path, output.as_deref(), 2000)
            {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let raw = std::fs::read(&path)?;
                let val = cuts::game_formats::convert_spine_skel_to_json(&raw)?;
                let pretty = serde_json::to_string_pretty(&val)?;
                if let Some(out) = output {
                    if let Some(parent) = out.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&out, pretty.as_bytes())?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "complete",
                            "output": out.display().to_string(),
                            "bytes_written": pretty.len(),
                        }))?
                    );
                } else {
                    println!("{pretty}");
                }
            }
        }
        Command::MalwareTriage {
            path,
            zip_password,
            ioc_db,
            export_stix2,
        } => {
            let rep = cuts::malware_triage::triage_path(
                &path,
                zip_password.as_deref(),
                None,
                ioc_db.as_deref(),
            )?;
            if let Some(stix_out) = export_stix2 {
                let capa_rep = cuts::capa_map::map_path(&path, zip_password.as_deref(), None).ok();
                let attack_techniques: Vec<(String, String)> = capa_rep
                    .map(|c| {
                        c.matches
                            .into_iter()
                            .map(|m| (m.technique_id, m.name))
                            .collect()
                    })
                    .unwrap_or_default();
                let input = cuts::stix2_export::StixExportInput {
                    sample_name: rep.sample_name.clone(),
                    md5: rep.hashes.md5.clone(),
                    sha1: rep.hashes.sha1.clone(),
                    sha256: rep.hashes.sha256.clone(),
                    imphash: rep.hashes.imphash.clone(),
                    tlsh: rep.hashes.tlsh.clone(),
                    ipv4s: rep.iocs.ipv4.clone(),
                    domains: rep.iocs.domains.clone(),
                    urls: rep.iocs.urls.clone(),
                    yara_rules: Vec::new(),
                    attack_techniques,
                    offline_attributions: rep
                        .offline_matches
                        .iter()
                        .map(|m| (m.indicator.clone(), m.attribution.clone()))
                        .collect(),
                };
                let _ = cuts::stix2_export::write_stix2_bundle(&input, &stix_out)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::IocDbBuild {
            input,
            output,
            attribution,
        } => {
            let hdr = cuts::ioc_db::build_ioc_db(&input, &output, Some(&attribution))?;
            println!("{}", serde_json::to_string_pretty(&hdr)?);
        }
        Command::ApiHashResolve {
            path,
            zip_password,
            extra_dll,
        } => {
            let rep = cuts::api_hash::resolve_api_hashes_path(
                &path,
                zip_password.as_deref(),
                None,
                extra_dll.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::StringDecode { path, zip_password } => {
            let rep =
                cuts::string_decode::decode_strings_path(&path, zip_password.as_deref(), None)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::YaraScan {
            path,
            zip_password,
            rules,
            emit_draft,
        } => {
            let rep = cuts::yara_scan::scan_yara_path(
                &path,
                zip_password.as_deref(),
                None,
                rules.as_deref(),
                true,
                emit_draft,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CapaMap {
            path,
            zip_password,
            rules,
        } => {
            let rep = cuts::capa_map::map_path(&path, zip_password.as_deref(), rules.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DropperTriage { path, zip_password } => {
            let rep = cuts::dropper_triage::triage_path(&path, zip_password.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AutoUnpack {
            path,
            zip_password,
            out_dir,
        } => {
            let rep =
                cuts::auto_unpack::unpack_path(&path, zip_password.as_deref(), out_dir.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::ConfigExtract {
            path,
            zip_password,
            rc4_key,
        } => {
            let rep = cuts::config_extract::extract_config_path(
                &path,
                zip_password.as_deref(),
                rc4_key.as_deref().map(str::as_bytes),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SimIndex { dir, output } => {
            let count = cuts::sim_index::build_index_from_dir(&dir, &output)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "complete",
                    "indexed_count": count,
                    "output": output.display().to_string(),
                }))?
            );
        }
        Command::SimMatch {
            path,
            index,
            min_score,
            top_k,
            zip_password,
        } => {
            let (name, bytes) = cuts::quarantine_zip::load_input_bytes_maybe_zip(
                &path,
                zip_password.as_deref(),
                None,
            )?;
            let idx = cuts::sim_index::SimIndex::load(&index)?;
            let rep = idx.query(&name, &bytes, min_score, top_k);
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::MemTriage { path, zip_password } => {
            let rep = cuts::mem_triage::triage_memory_path(&path, zip_password.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::TaintAudit { path, zip_password } => {
            let rep = cuts::taint_audit::audit_path(&path, zip_password.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::UefiTriage { path, zip_password } => {
            let rep = cuts::uefi_triage::triage_uefi_path(&path, zip_password.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::IotFs {
            path,
            zip_password,
            out,
        } => {
            let rep =
                cuts::iot_fs::unpack_iot_path(&path, zip_password.as_deref(), out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PeAddSection {
            path,
            name,
            data,
            perms,
            shift_headers,
            out,
        } => {
            let payload = std::fs::read(&data)?;
            let rep = cuts::pe_builder::pe_add_section_path(
                &path,
                &out,
                &cuts::pe_builder::AddSectionOpts {
                    name,
                    data: payload,
                    perms: cuts::pe_builder::SectionPerms::parse(&perms)?,
                    shift_headers,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PeAddImport {
            path,
            dll,
            funcs,
            section_name,
            out,
        } => {
            let rep = cuts::pe_builder::pe_add_import_path(
                &path,
                &out,
                &cuts::pe_builder::AddImportOpts {
                    dll_name: dll,
                    functions: funcs,
                    section_name,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PeRebuildIat {
            path,
            iat_map,
            oep,
            fix_unmapped_dump,
            disable_aslr,
            out,
        } => {
            let raw_map: std::collections::BTreeMap<String, String> =
                serde_json::from_str(&std::fs::read_to_string(&iat_map)?)?;
            let mut parsed_map = std::collections::BTreeMap::new();
            for (k, v) in raw_map {
                let s = k.trim();
                let addr = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(h, 16)?
                } else {
                    s.parse::<u64>()?
                };
                parsed_map.insert(addr, v);
            }
            let oep_va = if let Some(os) = oep {
                let s = os.trim();
                Some(
                    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                        u64::from_str_radix(h, 16)?
                    } else {
                        s.parse::<u64>()?
                    },
                )
            } else {
                None
            };
            let rep = cuts::pe_builder::pe_rebuild_iat_path(
                &path,
                &out,
                &cuts::pe_builder::RebuildIatOpts {
                    iat_map: parsed_map,
                    oep: oep_va,
                    fix_unmapped_dump,
                    disable_aslr,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AuthenticodeInspect { path } => {
            let rep = cuts::authenticode::authenticode_inspect_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AuthenticodeVerify { path, trust_store } => {
            let rep = cuts::authenticode::authenticode_verify_path(&path, trust_store.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AuthenticodeSign {
            path,
            cert,
            key,
            out,
        } => {
            let rep = cuts::authenticode::authenticode_sign_path(&path, &cert, &key, &out)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::ElfAddNeeded { path, soname, out } => {
            let rep = cuts::elf_macho_builder::elf_add_needed_path(&path, &out, &soname)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::MachoAddDylib {
            path,
            install_name,
            refresh_adhoc_sign,
            out,
        } => {
            let rep = cuts::elf_macho_builder::macho_add_dylib_path(
                &path,
                &out,
                &install_name,
                refresh_adhoc_sign,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::VerifyEquivalence {
            binary,
            project,
            max_functions,
            vectors,
            store,
        } => {
            let rep = cuts::verify_equivalence::verify_project_equivalence(
                &binary,
                &project,
                &cuts::verify_equivalence::EquivalenceOptions {
                    max_functions,
                    vectors_per_function: vectors,
                    store_dir: store,
                    include_memory_functions: true,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PartialAudit {
            path,
            out,
            max_functions,
            full,
            top_opcodes,
            store,
            healthy_only,
        } => {
            let rep = cuts::partial_audit::audit_path(
                &path,
                &cuts::partial_audit::PartialAuditOptions {
                    max_functions: if full { 0 } else { max_functions },
                    top_opcodes,
                    store_dir: store,
                    healthy_only,
                },
            )?;
            let json_text = serde_json::to_string_pretty(&rep)?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &json_text)?;
            }
            println!("{json_text}");
        }
        Command::CleanEmit {
            path,
            out,
            style,
            with_report,
            max_functions,
            store,
            include_crt,
            verify_compile,
        } => {
            let rep = cuts::project_emitter::emit_clean_project(
                &path,
                &out,
                &cuts::project_emitter::CleanEmitOpts {
                    style: cuts::decompile::clean_code::CleanEmitStyle::parse(&style),
                    with_report,
                    max_functions,
                    store_dir: store,
                    include_crt,
                    verify_compile,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::WinDriverAudit {
            path,
            zip_password,
            export_stix2,
        } => {
            let rep = cuts::win_driver_audit::audit_win_driver_path(
                &path,
                zip_password.as_deref(),
                export_stix2.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PatchAudit {
            old_path,
            new_path,
            focus,
            max_pairs,
            store,
            out,
        } => {
            let rep = cuts::bindiff::semantic_diff::audit_patch_paths(
                &old_path,
                &new_path,
                cuts::bindiff::semantic_diff::PatchFocus::parse(&focus),
                max_pairs,
                store.as_deref(),
            )?;
            if let Some(dir) = out {
                std::fs::create_dir_all(&dir)?;
                std::fs::write(
                    dir.join("offsets_migration.json"),
                    serde_json::to_string_pretty(&rep.offsets_migration)?,
                )?;
                std::fs::write(
                    dir.join("patch_audit.json"),
                    serde_json::to_string_pretty(&rep)?,
                )?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::VmDevirt {
            path,
            entry,
            expr,
            max_handlers,
            out_c,
            trace_concolic,
            use_triton,
            max_trace_insns,
        } => {
            if let Some(ex) = expr {
                let rep = cuts::vm_devirt::simplify_mba_egraph(&ex);
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else if trace_concolic {
                let target =
                    path.ok_or_else(|| anyhow::anyhow!("supply <path> for --trace-concolic"))?;
                let cfg = cuts::vm_devirt::VmTraceConfig {
                    entry_va: entry.unwrap_or_else(|| "0x140000000".to_owned()),
                    max_trace_insns,
                    max_handlers,
                    use_triton_sidecar: use_triton,
                };
                let rep = cuts::vm_devirt::lift_vm_dispatcher_concolic(&target, &cfg)?;
                if let Some(dest) = out_c {
                    std::fs::write(&dest, &rep.lifted_c)?;
                }
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let target =
                    path.ok_or_else(|| anyhow::anyhow!("supply <path> or --expr <mba>"))?;
                let entry_va = entry
                    .as_deref()
                    .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                    .unwrap_or(0x1_4000_0000);
                let rep = cuts::vm_devirt::devirtualize_vm_path(&target, entry_va, max_handlers)?;
                if let Some(dest) = out_c {
                    std::fs::write(&dest, &rep.clean_c)?;
                }
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::CrashSlice {
            path,
            crash_ip,
            minidump,
            store,
        } => {
            let ip = crash_ip
                .as_deref()
                .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok());
            let rep = cuts::crash_slice::slice_crash_path(
                &path,
                ip,
                minidump.as_deref(),
                store.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::XapkInspect { path } => {
            let rep = cuts::split_apk::inspect_split_apk(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Il2cppRecover {
            path,
            binary,
            out,
            with_types,
            no_reloc_overlay,
        } => {
            let rep = cuts::il2cpp::recover_il2cpp_from_path_with_opts(
                &path,
                binary.as_deref(),
                out.as_deref(),
                !no_reloc_overlay,
            )?;
            if with_types {
                let mut val = serde_json::to_value(&rep)?;
                if let Ok((_, meta_bytes, mut parsed)) =
                    cuts::il2cpp::discover_and_parse_metadata_from_container(&path)
                {
                    if let Some(bin_p) = binary.as_deref()
                        && let Ok(img) = cuts::image::Image::open(bin_p)
                    {
                        let _ = cuts::il2cpp::resolve_metadata_registration(&img, &mut parsed);
                    }
                    let samples: Vec<serde_json::Value> = parsed
                        .types
                        .iter()
                        .take(32)
                        .map(|t| {
                            let fq = if t.namespace.is_empty() {
                                t.name.clone()
                            } else {
                                format!("{}.{}", t.namespace, t.name)
                            };
                            serde_json::json!({
                                "full_name": fq,
                                "is_enum": t.is_enum,
                                "is_valuetype": t.is_valuetype,
                                "properties": t.properties.len(),
                                "fields": t.fields.len(),
                                "interfaces": t.interfaces,
                            })
                        })
                        .collect();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert(
                            "type_summary".to_owned(),
                            serde_json::json!({
                                "metadata_bytes": meta_bytes.len(),
                                "total_types": parsed.types.len(),
                                "resolved_type_count": parsed.resolved_type_count,
                                "resolved_field_offset_count": parsed.resolved_field_offset_count,
                                "metadata_registration_va": parsed.metadata_registration_va,
                                "metadata_usage_count": parsed.metadata_usage_count,
                                "sample_types": samples,
                            }),
                        );
                    }
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::FlatbuffersRecover {
            path,
            out,
            max_items,
        } => {
            let rep = cuts::flatbuffers_recover::recover_flatbuffers_path(
                &path,
                out.as_deref(),
                max_items,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::UnityAddressables { path, max_entries } => {
            let rep = cuts::unity_addressables::inspect_addressables_path(&path, max_entries)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::GamemakerUnpack {
            path,
            output,
            limit,
            json,
        } => {
            if let Some(out) = output {
                let rep = cuts::game_formats::extract_gamemaker_form(&path, &out, limit)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let rep = cuts::game_formats::inspect_gamemaker_form(&path)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "GameMaker FORM ({} bytes, {} chunks): game={:?} (BC v{}, {}x{}), strings={}, textures={}, audio={}, code_entries={}",
                        rep.total_size,
                        rep.chunks.len(),
                        rep.game_name,
                        rep.bytecode_version,
                        rep.window_width,
                        rep.window_height,
                        rep.strings_count,
                        rep.textures_count,
                        rep.audio_count,
                        rep.code_entries_count
                    );
                }
            }
        }
        Command::RenpyUnpack { path, output, json } => {
            let raw = std::fs::read(&path)?;
            if raw.starts_with(b"RPA-") {
                let entries = cuts::game_formats::unpack_renpy_rpa(&raw)?;
                if let Some(out) = output {
                    std::fs::create_dir_all(&out)?;
                    let mut written = 0usize;
                    let mut rpyc_lifted = 0usize;
                    for (rel, data) in &entries {
                        let mut safe = PathBuf::new();
                        for comp in Path::new(rel).components() {
                            if let std::path::Component::Normal(seg) = comp {
                                safe.push(seg);
                            }
                        }
                        if safe.as_os_str().is_empty() {
                            continue;
                        }
                        let dest = out.join(&safe);
                        if let Some(p) = dest.parent() {
                            std::fs::create_dir_all(p)?;
                        }
                        std::fs::write(&dest, data)?;
                        written += 1;
                        if rel.to_ascii_lowercase().ends_with(".rpyc")
                            && let Ok(rpy) = cuts::game_formats::decompile_renpy_rpyc(data)
                        {
                            let _ = std::fs::write(dest.with_extension("rpy"), rpy.as_bytes());
                            rpyc_lifted += 1;
                        }
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "complete",
                            "entries_total": entries.len(),
                            "files_written": written,
                            "rpyc_decompiled": rpyc_lifted,
                        }))?
                    );
                } else {
                    let listing: Vec<_> = entries
                        .iter()
                        .map(|(n, b)| serde_json::json!({ "path": n, "size": b.len() }))
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "complete",
                            "entries_total": listing.len(),
                            "entries": listing,
                        }))?
                    );
                }
            } else {
                let rpy = cuts::game_formats::decompile_renpy_rpyc(&raw)?;
                if let Some(out) = output {
                    if let Some(p) = out.parent()
                        && !p.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(p)?;
                    }
                    std::fs::write(&out, rpy.as_bytes())?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "complete",
                            "output": out.display().to_string(),
                            "bytes_written": rpy.len(),
                        }))?
                    );
                } else if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "complete",
                            "rpy_source": rpy,
                        }))?
                    );
                } else {
                    print!("{rpy}");
                }
            }
        }
        Command::NuitkaInspect { path } => {
            let rep = cuts::deobfuscate::inspect_nuitka_binary(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DefoldUnpack {
            path,
            output,
            offset,
            limit,
            include_other,
            json,
        } => {
            if let Some(out) = output {
                let rep = cuts::defold::extract_defold(&path, &out, limit, include_other)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let rep = cuts::defold::inspect_path(&path, offset, limit);
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "Defold archive v{}: {} entries ({} LZ4-compressed), {} arcd pieces ({} bytes), {} dmanifest paths",
                        rep.arci_version,
                        rep.total_entries,
                        rep.compressed_entries,
                        rep.arcd_pieces,
                        rep.arcd_total_bytes,
                        rep.manifest_paths_found
                    );
                }
            }
        }
        Command::SwfUnpack {
            path,
            output,
            limit,
            json,
        } => {
            if let Some(out) = output {
                let rep = cuts::swf::extract_swf(&path, &out, limit)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let rep = cuts::swf::inspect_path(&path);
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "Flash SWF {} v{} ({}x{} @ {:.1}fps, {} frames): {} images, {} sounds, {} symbols, {} ABC blocks",
                        rep.signature,
                        rep.version,
                        rep.stage_width_px,
                        rep.stage_height_px,
                        rep.frame_rate,
                        rep.frame_count,
                        rep.images_found,
                        rep.sounds_found,
                        rep.symbol_count,
                        rep.abc_blocks_found
                    );
                }
            }
        }
        Command::EmscriptenUnpack {
            path,
            output,
            offset,
            limit,
            json,
        } => {
            if let Some(out) = output {
                let rep = cuts::emscripten_pack::extract_pack(&path, &out, limit)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let rep = cuts::emscripten_pack::inspect_path(&path, offset, limit);
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "Emscripten Pack [{}]: {} entries ({} bytes), exts={:?}",
                        rep.container_kind, rep.total_entries, rep.data_size, rep.extension_counts
                    );
                }
            }
        }
        Command::GameKit {
            path,
            output,
            limit,
            json,
        } => {
            let rep = cuts::web_game_kit::build_web_game_kit(&path, output.as_deref(), limit)?;
            if json || output.is_some() {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "GameKit [{} / {}]: pipeline={}, files={}, total={} bytes (wasm={}, img={}, audio={}, js={}, json={})",
                    rep.detection.engine,
                    rep.detection.category,
                    rep.pipeline_used,
                    rep.detection.total_files,
                    rep.detection.total_bytes,
                    rep.detection.wasm_bytes,
                    rep.detection.image_bytes,
                    rep.detection.audio_bytes,
                    rep.detection.js_bytes,
                    rep.detection.json_bytes
                );
            }
        }
        Command::WebSlim {
            path,
            output,
            min_data_uri_bytes,
            no_offline_sdk,
            extract_only,
            json,
        } => {
            let opts = cuts::web_game_kit::WebSlimOptions {
                min_data_uri_bytes,
                offline_sdk_stub: !no_offline_sdk,
                copy_game_files: !extract_only,
                ..cuts::web_game_kit::WebSlimOptions::default()
            };
            let rep = cuts::web_game_kit::slim_web_game(&path, &output, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "WebSlim [{}]: {} -> {} bytes | copied={}, maps_stripped={}, cconb={}, rpgmvp={}, data_uris={} ({} B), sdk_patched={}",
                    rep.engine,
                    rep.input_bytes,
                    rep.output_bytes,
                    rep.files_copied,
                    rep.sourcemaps_stripped,
                    rep.cconb_decoded,
                    rep.rpgmaker_decrypted,
                    rep.data_uris_extracted,
                    rep.data_uri_total_bytes,
                    rep.offline_sdk_patched
                );
            }
        }
        Command::Hash {
            path,
            text,
            hex,
            algo,
            bits,
            hmac_key_hex,
        } => run_hash_cli(
            path.as_deref(),
            text.as_deref(),
            hex.as_deref(),
            &algo,
            bits,
            hmac_key_hex.as_deref(),
        )?,
        Command::CryptoScan { path, verify } => {
            let rep = cuts::secp256k1_audit::scan_crypto_path(&path, verify)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Secp256k1Check {
            msg_hash,
            sig,
            pubkey,
            recid,
            msg_hash2,
            sig2,
        } => {
            let rep = cuts::secp256k1_audit::check_secp256k1_signature(
                &msg_hash,
                &sig,
                pubkey.as_deref(),
                recid,
                msg_hash2.as_deref(),
                sig2.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AlgebraSolve {
            kind,
            n,
            a,
            b,
            p,
            g,
            h,
            gx,
            gy,
            qx,
            qy,
            order,
            low,
            high,
            e,
            bits,
            threads,
        } => {
            let rep = cuts::shor_algebra::run_algebra_solve(
                &kind,
                n.as_deref(),
                a.as_deref(),
                b.as_deref(),
                p.as_deref(),
                g.as_deref(),
                h.as_deref(),
                gx.as_deref(),
                gy.as_deref(),
                qx.as_deref(),
                qy.as_deref(),
                order.as_deref(),
                low.as_deref(),
                high.as_deref(),
                e.as_deref(),
                bits,
                threads,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Reconstruct {
            path,
            output,
            mode,
            entry,
            max_functions,
            verify_crypto,
            xxtea_key,
            store,
            oss_policy,
            oss_cache,
            no_semantic_names,
            emit_docker,
            oss_catalog,
            oss_strip,
            oss_fetch,
            clean_unpacked,
        } => run_reconstruct_cli(
            &path,
            &output,
            &mode,
            entry,
            max_functions,
            verify_crypto,
            xxtea_key.as_deref(),
            &store,
            &oss_policy,
            oss_cache,
            !no_semantic_names,
            emit_docker,
            oss_catalog,
            oss_strip,
            oss_fetch,
            clean_unpacked,
        )?,
        Command::Rebuild {
            project_dir,
            output,
        } => {
            let rep = cuts::reconstruct::rebuild_project(&project_dir, output.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Pipeline {
            path,
            output,
            mode,
            entry,
            max_functions,
            verify_crypto,
            xxtea_key,
            store,
            oss_policy,
            oss_cache,
            no_semantic_names,
            emit_docker,
            oss_catalog,
            oss_strip,
            oss_fetch,
            clean_unpacked,
        }
        | Command::ArchReconstruct {
            path,
            output,
            mode,
            entry,
            max_functions,
            verify_crypto,
            xxtea_key,
            store,
            oss_policy,
            oss_cache,
            no_semantic_names,
            emit_docker,
            oss_catalog,
            oss_strip,
            oss_fetch,
            clean_unpacked,
        } => run_pipeline_cli(
            &path,
            &output,
            &mode,
            entry,
            max_functions,
            verify_crypto,
            xxtea_key.as_deref(),
            &store,
            &oss_policy,
            oss_cache,
            !no_semantic_names,
            emit_docker,
            oss_catalog,
            oss_strip,
            oss_fetch,
            clean_unpacked,
        )?,
        Command::UnityProject {
            path,
            output,
            metadata,
            max_assets,
            json,
        } => {
            let rep = cuts::unity_scene::reconstruct_unity_project(
                &path,
                metadata.as_deref(),
                Some(&output),
                max_assets,
            )?;
            if json || true {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::MobileAssets {
            path,
            output,
            limit,
            json: _,
        } => {
            let rep =
                cuts::mobile_game_assets::extract_mobile_assets(&path, output.as_deref(), limit)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AssetExtract {
            path,
            output,
            limit,
            kind,
            json: _,
        } => {
            let asset_kind = cuts::unified_asset_extract::AssetKindFilter::parse(&kind)?;
            let ext = path
                .extension()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let archive_input = matches!(ext.as_str(), "apk" | "xapk" | "apks" | "zip");
            let raw = if archive_input {
                Some(cuts::unified_asset_extract::extract_apk_assets(
                    &path,
                    &output,
                    cuts::unified_asset_extract::AssetExtractOptions {
                        limit,
                        kind: asset_kind,
                    },
                )?)
            } else {
                None
            };
            let has_unity = if archive_input {
                cuts::split_apk::VirtualSplitContainer::open(&path)
                    .map(|container| {
                        container.entries.iter().any(|entry| {
                            let name = entry.virtual_path.to_ascii_lowercase();
                            name.ends_with(".bundle")
                                || name.ends_with(".unity3d")
                                || name.ends_with(".assets")
                        })
                    })
                    .unwrap_or(false)
            } else {
                true
            };
            let unity = if has_unity {
                let unity_kind = match asset_kind {
                    cuts::unified_asset_extract::AssetKindFilter::All => {
                        cuts::unity_media::MediaKindFilter::All
                    }
                    cuts::unified_asset_extract::AssetKindFilter::Images => {
                        cuts::unity_media::MediaKindFilter::Images
                    }
                    cuts::unified_asset_extract::AssetKindFilter::Audio => {
                        cuts::unity_media::MediaKindFilter::Audio
                    }
                    cuts::unified_asset_extract::AssetKindFilter::Models => {
                        cuts::unity_media::MediaKindFilter::Meshes
                    }
                    cuts::unified_asset_extract::AssetKindFilter::Config => {
                        cuts::unity_media::MediaKindFilter::Text
                    }
                };
                Some(cuts::unity_media::extract_unity_media(
                    &path,
                    Some(&output.join("unity")),
                    &cuts::unity_media::ExtractMediaOptions {
                        kind: unity_kind,
                        limit: if limit == 0 { 100_000 } else { limit },
                        raw_fallback: true,
                    },
                )?)
            } else {
                None
            };
            anyhow::ensure!(
                archive_input || unity.is_some(),
                "asset-extract input is unsupported"
            );
            let report = serde_json::json!({
                "status": "ok",
                "input": path,
                "raw_assets": raw,
                "unity_assets": unity,
            });
            std::fs::create_dir_all(&output)?;
            std::fs::write(
                output.join("report.json"),
                serde_json::to_vec_pretty(&report)?,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::CdsUnpack {
            path,
            output,
            limit,
            kind,
        } => {
            let report = cuts::unified_asset_extract::unpack_cds_packs(
                &path,
                &output,
                cuts::unified_asset_extract::AssetExtractOptions {
                    limit,
                    kind: cuts::unified_asset_extract::AssetKindFilter::parse(&kind)?,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::CdsDownload {
            manifest,
            output,
            allow_hosts,
            allow_http_localhost,
            unpack,
        } => {
            let report = cuts::unified_asset_extract::download_cds_manifest(
                &manifest,
                &output,
                &allow_hosts,
                allow_http_localhost,
                unpack,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::IntegrityCheck { path } => {
            let report = cuts::android_integrity::inspect_android_integrity(&path)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::InjectGadget {
            path,
            abi,
            gadget,
            apktool_jar,
            zipalign,
            apksigner,
            keystore,
            keystore_password_env,
            output,
            hook,
            adb,
            device,
            install,
        } => {
            let options = cuts::android_gadget::GadgetOptions {
                abi,
                gadget,
                apktool_jar,
                zipalign,
                apksigner,
                keystore,
                keystore_password_env,
                output,
                hook,
                adb,
                device,
                install,
            };
            let report = cuts::android_gadget::inject_gadget(&path, &options)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::PlxeInspect { path } => {
            let report = cuts::plxe::inspect_plxe_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::PlxeUnpack { path, output } => {
            let report = cuts::plxe::decode_plxe_path(&path, &output)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::BlkUnpack {
            path,
            output,
            limit,
            webp,
            webp_quality,
            trim_fill,
            max_fx_dim,
            mirror_half_ribbons,
            full,
            json: _,
        } => {
            let flags = cuts::mobile_game_assets::ImageExportFlags {
                webp,
                webp_quality,
                trim_fill,
                max_dim: max_fx_dim,
                mirror_half_ribbons,
                full_json: full,
            };
            let rep = cuts::mobile_game_assets::unpack_blk_path_with_flags(
                &path,
                output.as_deref(),
                limit,
                &flags,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Bin1Decode {
            path,
            output,
            limit,
            webp,
            webp_quality,
            trim_fill,
            max_fx_dim,
            mirror_half_ribbons,
            full,
            json: _,
        } => {
            let flags = cuts::mobile_game_assets::ImageExportFlags {
                webp,
                webp_quality,
                trim_fill,
                max_dim: max_fx_dim,
                mirror_half_ribbons,
                full_json: full,
            };
            let rep = cuts::mobile_game_assets::decode_bin1_path_with_flags(
                &path,
                output.as_deref(),
                limit,
                &flags,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::FguiUnpack {
            path,
            output,
            limit,
            webp,
            webp_quality,
            trim_fill,
            max_fx_dim,
            mirror_half_ribbons,
            full,
            json: _,
        } => {
            let flags = cuts::mobile_game_assets::ImageExportFlags {
                webp,
                webp_quality,
                trim_fill,
                max_dim: max_fx_dim,
                mirror_half_ribbons,
                full_json: full,
            };
            let rep = cuts::mobile_game_assets::unpack_fgui_suite_path_with_flags(
                &path,
                output.as_deref(),
                limit,
                &flags,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::YpmDecode {
            path,
            output,
            limit,
            full,
            json: _,
        } => {
            let rep = cuts::mobile_game_assets::decode_ypm_path_with_flags(
                &path,
                output.as_deref(),
                limit,
                full,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::FmodUnpack {
            path,
            output,
            audio_format,
            limit,
            full,
            json: _,
        } => {
            let afmt = cuts::fmod_unpack::AudioOutputFormat::parse(&audio_format)?;
            let rep =
                cuts::fmod_unpack::unpack_fmod_path(&path, output.as_deref(), afmt, limit, full)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CocosUnpack {
            path,
            output,
            limit,
            webp,
            webp_quality,
            trim_fill,
            max_fx_dim,
            mirror_half_ribbons,
            full,
            json: _,
        } => {
            let flags = cuts::mobile_game_assets::ImageExportFlags {
                webp,
                webp_quality,
                trim_fill,
                max_dim: max_fx_dim,
                mirror_half_ribbons,
                full_json: full,
            };
            let rep = cuts::mobile_game_assets::unpack_cocos_path_with_flags(
                &path,
                output.as_deref(),
                limit,
                &flags,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::GdxUnpack {
            path,
            output,
            limit,
            webp,
            webp_quality,
            trim_fill,
            max_fx_dim,
            mirror_half_ribbons,
            full,
            json: _,
        } => {
            let flags = cuts::mobile_game_assets::ImageExportFlags {
                webp,
                webp_quality,
                trim_fill,
                max_dim: max_fx_dim,
                mirror_half_ribbons,
                full_json: full,
            };
            let rep = cuts::mobile_game_assets::unpack_gdx_atlas_path_with_flags(
                &path,
                output.as_deref(),
                limit,
                &flags,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::IfpsDump { path, json } => {
            let rep = cuts::ifps_ast::parse_ifps_path(&path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                print!("{}", rep.pascal_source);
            }
        }
        Command::AndroidAudit { path, json: _ } => {
            let rep = cuts::android_vuln_taint::audit_android_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PythonAst {
            path,
            output,
            include_stdlib,
            json: _,
        } => {
            let rep =
                cuts::python_ast::decompile_python_path(&path, output.as_deref(), include_stdlib)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PyinstallerUnpack {
            path,
            output,
            include_stdlib,
            json: _,
        } => {
            let rep = cuts::python_ast::unpack_and_decompile_pyinstaller(
                &path,
                Some(&output),
                include_stdlib,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PatchRecipe {
            mode,
            input,
            recipe,
            output,
            offset,
            len,
            replacement_hex,
            label,
        } => {
            if mode.eq_ignore_ascii_case("export") {
                let rec = cuts::semantic_patch::export_recipe_to_file(
                    &input,
                    offset,
                    len,
                    &replacement_hex,
                    &label,
                    &recipe,
                )?;
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                let out_path = output.unwrap_or_else(|| input.with_extension("patched"));
                let rep = cuts::semantic_patch::apply_recipe_file(&input, &recipe, &out_path)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::XexInspect {
            path,
            output,
            json: _,
        } => {
            let rep = cuts::xex2::inspect_xex2_path(&path, output.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::XnbUnpack {
            path,
            output,
            json: _,
        } => {
            let rep = cuts::xna_xnb::unpack_xnb_path(&path, output.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CheckRebuild {
            binary,
            rebuilt,
            why: _,
            json: _,
        } => {
            let rep = cuts::verify_equivalence::check_rebuild_project(
                &binary,
                &rebuilt,
                &cuts::verify_equivalence::EquivalenceOptions::default(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::GameTapeVerify {
            cases,
            actual_trace,
            runner,
            emit_spec,
            json: _,
        } => {
            let rep = cuts::game_tape::verify_tape_files(
                &cases,
                actual_trace.as_deref(),
                runner.as_deref(),
                emit_spec.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AiQuery {
            target,
            query,
            session_cache,
            json: _,
        } => {
            let rep = cuts::ai_query::run_ai_query(&target, &query, session_cache.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::ModelInspect { path, json: _ } => {
            let rep = cuts::ai_model_inspect::inspect_model_or_sbom_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::JsWebcrack {
            path,
            output,
            json: _,
        } => {
            let rep =
                cuts::js_deobf_unpack::deobfuscate_and_unpack_js_path(&path, output.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::GoResym {
            path,
            limit,
            json: _,
        } => {
            let rep = cuts::go_resym::inspect_go_resym_path(&path, limit)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::FlutterAudit { path, json: _ } => {
            let rep = cuts::flutter_audit::audit_flutter_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::UeSdkDump {
            path,
            output,
            limit,
            json: _,
        } => {
            let rep = cuts::ue_sdk_gen::dump_ue_sdk_path(&path, output.as_deref(), limit)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Il2cppDump {
            path,
            metadata,
            image_base,
            output,
            json: _,
        } => {
            let base_opt = match image_base {
                Some(raw) => {
                    let s = raw.trim();
                    let val = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                    {
                        u64::from_str_radix(h, 16)?
                    } else {
                        s.parse::<u64>()?
                    };
                    Some(val)
                }
                None => None,
            };
            let rep = cuts::il2cpp::export_il2cpp_dumper_bundle(
                &path,
                metadata.as_deref(),
                base_opt,
                &output,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::BinsyncIoExport {
            path,
            output,
            user,
            json: _,
        } => {
            let state = cuts::binsync_io::state_from_json_or_binary(&path, &user)?;
            let written = cuts::binsync_io::export_binsync_dir(&state, &output)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "complete",
                    "user": state.user,
                    "functions_exported": state.functions.len(),
                    "structs_exported": state.structs.len(),
                    "comments_exported": state.comments.len(),
                    "written_files": written,
                }))?
            );
        }
        Command::BinsyncIoImport {
            path,
            output,
            user,
            json: _,
        } => {
            let state = cuts::binsync_io::import_binsync_dir(&path, user.as_deref())?;
            let text = serde_json::to_string_pretty(&state)?;
            if let Some(out_path) = output {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &text)?;
            }
            println!("{text}");
        }
        Command::HexStruct {
            path,
            schema,
            offset,
            json: _,
        } => {
            let rep = cuts::hex_pattern::eval_hex_struct_path(&path, &schema, offset)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DexObfAudit { path, json: _ } => {
            let rep = cuts::dalvik_java::audit_dex_obfuscation_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::TraceGen {
            path,
            format,
            filter,
            limit,
            output,
            json: _,
        } => {
            let fmt = cuts::trace_gen::TraceScriptFormat::parse(&format)?;
            let rep = cuts::trace_gen::generate_trace_script_path(
                &path,
                fmt,
                filter.as_deref(),
                limit,
                output.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::ElectronUnpack {
            path,
            output,
            max_js,
            json: _,
        } => {
            let rep = cuts::electron_kit::unpack_electron_target(&path, &output, max_js)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::FfiStitch {
            path,
            output,
            limit,
            app_only,
            decompile_bodies,
            json: _,
        } => {
            let opts = cuts::ffi_stitcher::FfiStitchOptions {
                limit,
                app_only,
                decompile_bodies,
            };
            let rep =
                cuts::ffi_stitcher::stitch_ffi_path_with_opts(&path, output.as_deref(), &opts)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::StructSynth {
            path,
            output,
            max_functions,
            json: _,
        } => {
            let rep = cuts::struct_synth::synthesize_structs_path(
                &path,
                output.as_deref(),
                max_functions,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SemanticDiff {
            old_path,
            new_path,
            output,
            json: _,
        } => {
            let rep = cuts::semantic_diff::diff_artifacts_semantic(
                &old_path,
                &new_path,
                output.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::WxapkgUnpack {
            path,
            output,
            json: _,
        } => {
            let rep = cuts::wxapkg::unpack_wxapkg_path(&path, output.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::HarnessGen {
            path,
            output,
            lang,
            func,
            json: _,
        } => {
            let rep = cuts::harness_gen::generate_harness(&path, &output, &lang, func.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::IpaProjectUnpack {
            path,
            output,
            json: _,
        } => {
            let rep = cuts::apple_car_nib::unpack_ipa_project(&path, output.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DebugTypesExport {
            path,
            output,
            limit,
            json: _,
        } => {
            let rep =
                cuts::pdb_dwarf_bridge::export_debug_types_path(&path, output.as_deref(), limit)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::MbaSimplify {
            expr,
            bits,
            json: _,
        } => {
            let rep = cuts::bv_solver::simplify_mba_expression(&expr, bits)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SolveGuards {
            guards,
            bits,
            json: _,
        } => {
            let rep = cuts::bv_solver::solve_bv_constraints(&guards, bits)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SpineDecode {
            path,
            output,
            limit,
            json: _,
        } => {
            let rep = cuts::spine_skel::decode_spine_skel_path(&path, output.as_deref(), limit)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::MobileGameKit {
            path,
            output,
            limit,
            trim_fill,
            webp,
            webp_quality,
            max_fx_dim,
            audio_format,
            mirror_half_ribbons,
            full,
            json: _,
        } => {
            let afmt = cuts::fmod_unpack::AudioOutputFormat::parse(&audio_format)?;
            let opts = cuts::mobile_game_kit::MobileGameKitOptions {
                limit,
                image_flags: cuts::mobile_game_assets::ImageExportFlags {
                    webp,
                    webp_quality,
                    trim_fill,
                    max_dim: max_fx_dim,
                    mirror_half_ribbons,
                    full_json: full,
                },
                audio_format: afmt,
            };
            let rep = cuts::mobile_game_kit::build_mobile_game_kit(&path, &output, &opts)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AndroidRes { path, output, json } => {
            let rep = cuts::android_components::reconstruct_android_components(
                &path,
                Some(&output),
                &[],
                &[],
            )?;
            if json || true {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::WebUnbundle { path, output, json } => {
            let rep = cuts::web_components::unbundle_web_artifacts(&path, Some(&output))?;
            if json || true {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::ProtocolExtract {
            path,
            output_dir,
            json,
        } => {
            let rep = cuts::protocol_schema::extract_protocol_and_schemas(
                &path,
                &[],
                &[],
                &[],
                output_dir.as_deref(),
            )?;
            if json || true {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::MockServe {
            project_dir,
            host,
            port,
        } => {
            tokio::runtime::Runtime::new()?.block_on(cuts::behavioral_twin::serve_mock_http(
                &project_dir,
                &host,
                port,
            ))?;
        }
        Command::ArchDiagnose {
            path,
            output,
            max_functions,
            adversarial_ledger,
            json,
        } => {
            let rep = cuts::sar_diagnostics::diagnose_path_or_workspace(
                &path,
                output.as_deref(),
                max_functions,
            )?;
            let ledger_val = adversarial_ledger
                .as_deref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            if json {
                if let Some(lv) = ledger_val {
                    let mut v = serde_json::to_value(&rep)?;
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("adversarial_ledger".to_owned(), lv);
                    }
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                }
            } else {
                println!(
                    "{}",
                    cuts::sar_diagnostics::format_cuts_notification_banner(&rep)
                );
                if let Some(lv) = ledger_val {
                    let verdict = lv
                        .get("overall_verdict")
                        .and_then(|x| x.as_str())
                        .unwrap_or("unknown");
                    println!("Adversarial Ledger verdict: {verdict}");
                }
                if !rep.written_files.is_empty() {
                    println!("Written files:\n  {}", rep.written_files.join("\n  "));
                }
            }
        }
        Command::AppDossier {
            path,
            export_redesign,
            show_secrets,
            output,
            max_kotlin_classes,
            json: _,
        } => {
            let rep = cuts::app_dossier::build_app_dossier(
                &path,
                &cuts::app_dossier::AppDossierOptions {
                    export_redesign,
                    show_secrets,
                    output_dir: output,
                    max_kotlin_classes,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AdversarialAudit {
            source,
            rebuilt,
            brand_tokens,
            runtime_log,
            require_release_signing,
            strict,
            output,
            json: _,
        } => {
            let tokens: Vec<String> = brand_tokens
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_owned())
                        .filter(|t| !t.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let rep = cuts::adversarial_ledger::run_adversarial_audit(
                &source,
                &rebuilt,
                &cuts::adversarial_ledger::AdversarialAuditOptions {
                    brand_tokens: tokens,
                    runtime_log,
                    output_dir: output,
                    require_release_signing,
                    strict,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if strict && cuts::adversarial_ledger::has_failed_gate(&rep) {
                std::process::exit(2);
            }
        }
        Command::ApkProjectUnpack {
            path,
            output,
            json: _,
        } => {
            std::fs::create_dir_all(output.join("res/values"))?;
            std::fs::create_dir_all(output.join("src/main/java"))?;
            if let Ok(raw_axml) = cuts::android_axml::read_axml_from_path(&path, None)
                && let Ok(axml) = cuts::android_axml::decode(&raw_axml, false)
                && let Some(xml) = axml.xml
            {
                std::fs::write(output.join("AndroidManifest.xml"), xml)?;
            }
            let opts = cuts::dalvik_java::JavaDecompileOptions {
                app_only: true,
                max_classes: 128,
                ..Default::default()
            };
            let rep = cuts::dalvik_java::decompile_dex_or_apk_path(&path, &opts, None, &[])?;
            for cls in &rep.classes {
                let dst = output.join("src/main/java").join(&cls.relative_path);
                if let Some(p) = dst.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dst, &cls.source)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "complete",
                    "output_dir": output.display().to_string(),
                    "java_files_emitted": rep.classes.len(),
                }))?
            );
        }
        Command::DexJava {
            path,
            class_filter,
            method_filter,
            arsc,
            natives,
            max_classes,
            output_dir,
            hide_synthetic,
            app_only,
            mapping,
            normalize_names,
            oss_policy,
            json,
        } => {
            let _ = (&mapping, normalize_names);
            run_dex_java_cli(
                &path,
                class_filter,
                method_filter,
                arsc.as_deref(),
                &natives,
                max_classes,
                output_dir.as_deref(),
                hide_synthetic,
                app_only,
                &oss_policy,
                json,
            )?;
        }
        Command::KotlinAst {
            path,
            class_filter,
            max_classes,
            oss_policy,
            all_classes,
            app_only,
            no_semantic_names,
            no_parallel_dex,
            raw_compose,
            output_dir,
            json,
        } => run_kotlin_ast_cli(
            &path,
            class_filter,
            max_classes,
            &oss_policy,
            !all_classes,
            app_only,
            !no_semantic_names,
            !no_parallel_dex,
            !raw_compose,
            output_dir.as_deref(),
            json,
        )?,
        Command::CppAst {
            path,
            class_filter,
            max_functions,
            oss_policy,
            oss_cache,
            output_dir,
            store,
            compilable,
            style,
            neon_style,
            max_string_len,
            verify_compile,
            verify_link,
            verify_ndk,
            json,
        } => {
            if compilable {
                let out_dir = output_dir.unwrap_or_else(|| PathBuf::from("cuts_cpp17_out"));
                let level = if verify_link {
                    cuts::verify_syntax::CppVerifyLevel::SharedLink
                } else {
                    cuts::verify_syntax::CppVerifyLevel::ObjectCompile
                };
                let rep = cuts::cpp_compilable_emitter::emit_compilable_cpp17_project(
                    &path,
                    &out_dir,
                    &cuts::cpp_compilable_emitter::CompilableCppOptions {
                        max_functions,
                        class_filter,
                        handwritten_style: !style.eq_ignore_ascii_case("forensic"),
                        neon_style: cuts::decompile::float_expr::NeonStyle::parse(&neon_style),
                        max_string_len,
                        verify_compile: verify_compile || verify_link || verify_ndk,
                        verify_level: level,
                        verify_ndk,
                        store_dir: store,
                    },
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                run_cpp_ast_cli(
                    &path,
                    class_filter,
                    max_functions,
                    &oss_policy,
                    oss_cache,
                    output_dir.as_deref(),
                    json,
                )?;
            }
        }
        Command::CsharpAst {
            path,
            metadata,
            class_filter,
            max_types,
            max_native_methods,
            oss_policy,
            no_semantic_names,
            no_fold_properties,
            verify_syntax,
            output_dir,
            json,
        } => run_csharp_ast_cli(
            &path,
            metadata.as_deref(),
            class_filter,
            max_types,
            max_native_methods,
            &oss_policy,
            !no_semantic_names,
            !no_fold_properties,
            verify_syntax,
            output_dir.as_deref(),
            json,
        )?,
        Command::DartAst {
            path,
            package_filter,
            max_functions,
            oss_policy,
            app_only,
            output_dir,
            json,
        } => run_dart_ast_cli(
            &path,
            package_filter,
            max_functions,
            &oss_policy,
            app_only,
            output_dir.as_deref(),
            json,
        )?,
        Command::AppleApp {
            input,
            output,
            oss_strip,
            max_functions,
            repack_ipa,
        } => {
            let rep = cuts::apple_bundle::reconstruct_apple_app(
                &input,
                &output,
                None,
                cuts::oss_resolver::OssPolicy::Auto,
                &oss_strip,
                max_functions,
            )?;
            let repack_rep = if let Some(ref out_ipa) = repack_ipa {
                let plist_xml = std::fs::read_to_string(output.join("apple/Info.plist")).ok();
                Some(cuts::apple_bundle::repack_ipa_adhoc(
                    &input,
                    out_ipa,
                    &oss_strip,
                    plist_xml.as_deref(),
                )?)
            } else {
                None
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "apple_bundle": rep,
                    "ipa_repack": repack_rep,
                }))?
            );
        }
        Command::OssFetch {
            target,
            cache_dir,
            online,
        } => {
            let rep = cuts::oss_resolver::resolve_and_fetch_oss_packages(
                &target,
                cache_dir.as_deref(),
                online,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PqcCrypto { action } => run_pqc_crypto_cli(action)?,
        Command::VerifyBuild {
            workspace,
            adversarial_ledger,
        } => {
            let rep = cuts::verify_build::verify_workspace_build(&workspace)?;
            if let Some(lp) = adversarial_ledger
                && let Ok(txt) = std::fs::read_to_string(&lp)
                && let Ok(lv) = serde_json::from_str::<serde_json::Value>(&txt)
            {
                let mut v = serde_json::to_value(&rep)?;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("adversarial_ledger".to_owned(), lv);
                }
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::InstallerUnpack {
            path,
            out,
            list_only,
            inno_password,
            seven_z_password,
            rar_password,
        } => {
            let _ = (&seven_z_password, &rar_password);
            let rep = cuts::desktop_installer::inspect_or_unpack_installer_with_opts(
                &path,
                out.as_deref(),
                list_only || out.is_none(),
                inno_password.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::MsiInspect { path, extract_cabs } => {
            let rep = cuts::msi_cab::inspect_msi_path(&path, extract_cabs.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CabUnpack {
            path,
            out,
            list_only,
        } => {
            let rep = cuts::msi_cab::inspect_or_unpack_cab_path(
                &path,
                out.as_deref(),
                list_only || out.is_none(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::RarList { path, rar_password } => {
            let _ = rar_password;
            let rep = cuts::rar_inspect::inspect_rar_path(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CczUnpack { path, ccz_key, out } => {
            let raw = std::fs::read(&path)?;
            let (rep, decoded) =
                cuts::game_formats::inspect_or_unpack_ccz(&raw, ccz_key.as_deref())?;
            if let (Some(dest), Some(bytes)) = (out.as_deref(), decoded.as_deref()) {
                std::fs::write(dest, bytes)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Retype {
            target,
            decl,
            va,
            store,
            no_propagate,
        } => {
            let tp = Path::new(&target);
            let binary_id = if tp.exists() && tp.is_file() {
                cuts::store::snapshot_input(tp, &store, cuts::store::default_max_input_bytes())?
                    .binary_id
            } else {
                target
            };
            let req = cuts::types::live_retype::RetypeRequest {
                binary_id,
                c_declaration: decl,
                target_va: va,
                propagate_callers: !no_propagate,
            };
            let rep = cuts::types::live_retype::apply_live_retype(&store, &req)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SwiftAst {
            path,
            module,
            no_hide_arc,
            no_fold_async,
            verify_syntax,
            output_dir,
        } => {
            let opts = cuts::swift_ast::SwiftDecompileOptions {
                module_filter: module,
                hide_arc_runtime: !no_hide_arc,
                fold_async_tasks: !no_fold_async,
                verify_syntax,
                ..cuts::swift_ast::SwiftDecompileOptions::default()
            };
            let rep = cuts::swift_ast::decompile_swift_path(&path, &opts)?;
            if let Some(dir) = output_dir {
                std::fs::create_dir_all(&dir)?;
                for f in &rep.files {
                    let dst = dir.join(&f.relative_path);
                    if let Some(par) = dst.parent() {
                        std::fs::create_dir_all(par)?;
                    }
                    std::fs::write(&dst, &f.source)?;
                }
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DexDecryptStrings { path } => {
            let raw = if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("apk") || e.eq_ignore_ascii_case("zip"))
            {
                let mut z = zip::ZipArchive::new(std::fs::File::open(&path)?)?;
                let mut buf = Vec::new();
                if let Ok(mut e) = z.by_name("classes.dex") {
                    std::io::Read::read_to_end(&mut e, &mut buf)?;
                }
                buf
            } else {
                std::fs::read(&path)?
            };
            let rep = cuts::dalvik_decrypt::decrypt_strings_in_dex_or_source(&raw);
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::NodePkgUnpack {
            path,
            out,
            list_only,
        } => {
            let rep =
                cuts::node_sea_pkg::inspect_or_unpack_node_exe(&path, out.as_deref(), list_only)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AsarExtract {
            path,
            out,
            include_vendor,
        } => {
            let rep = cuts::asar::extract_asar_to_dir(&path, &out, !include_vendor)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::XamarinUnpack {
            path,
            out,
            list_only,
        } => {
            let rep =
                cuts::xamarin_blob::inspect_or_unpack_xamarin(&path, out.as_deref(), list_only)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Studio {
            workspace,
            host,
            port,
            export_html,
        } => {
            if let Some(export_path) = export_html {
                let rep = cuts::studio_server::export_studio_html(&workspace, &export_path)?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                tokio::runtime::Runtime::new()?.block_on(
                    cuts::studio_server::serve_studio_http(&workspace, &host, port),
                )?;
            }
        }
        Command::JsDeobf {
            path,
            output,
            unpack_dir,
        } => {
            let rep = cuts::js_deobf::deobfuscate_js_path_with_unpack(
                &path,
                output.as_deref(),
                unpack_dir.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::PakUnpack {
            path,
            output,
            list_only,
            max_entries,
        } => {
            let out_opt = if list_only { None } else { output.as_deref() };
            let rep = cuts::chromium_pak::unpack_chromium_pak_path(&path, out_opt, max_entries)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Remap {
            path,
            mapping,
            output,
            auto_unicode,
        } => {
            let rep = cuts::jvm_dex_deobf::remap_path_with_mapping(
                &path,
                mapping.as_deref(),
                output.as_deref(),
                auto_unicode,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::WasmAst {
            path,
            output_dir,
            max_functions,
        } => {
            let rep =
                cuts::wasm::decompile_wasm_file_to_ast(&path, output_dir.as_deref(), max_functions)?;
            if output_dir.is_some() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": rep.status,
                        "input_path": rep.input_path,
                        "was_compressed": rep.was_compressed,
                        "raw_wasm_bytes": rep.raw_wasm_bytes,
                        "function_count": rep.function_count,
                        "imported_count": rep.imported_count,
                        "exported_count": rep.exported_count,
                        "decompiled_count": rep.decompiled_count,
                        "written_files": rep.written_files,
                    }))?
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Command::Symexec {
            path,
            address,
            target,
        } => {
            let va = match address {
                Some(v) => v,
                None => artifact::inspect_page(&path, 0, 1)
                    .ok()
                    .and_then(|p| p.image.and_then(|i| i.entry))
                    .ok_or_else(|| {
                        anyhow::anyhow!("no --address provided and binary has no entry point")
                    })?,
            };
            let rep = cuts::symexec::run_symexec_on_binary(&path, va, target)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Hexpat {
            path,
            pattern,
            builtin,
        } => {
            let spec_arg = if let Some(b) = builtin {
                b
            } else if let Some(p) = pattern {
                p
            } else {
                anyhow::bail!(
                    "specify either --pattern <SPEC_OR_FILE> or --builtin <{}>",
                    cuts::hexpat::builtin_hexpat_names().join("|")
                );
            };
            let rep = cuts::hexpat::evaluate_hexpat_path(&path, &spec_arg)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::HookGen {
            path,
            target,
            filter,
            max_hooks,
            output,
        } => {
            let backend = cuts::hook_gen::HookBackend::parse(&target)?;
            let rep = cuts::hook_gen::generate_hooks_for_path(
                &path,
                backend,
                filter.as_deref(),
                max_hooks,
                output.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::UeSdk { path, output } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::unreal::dump_unreal_cpp_sdk(&bytes);
            if let Some(out) = output {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out, &rep.cpp_header)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::DotnetBundle {
            path,
            output,
            list_only,
        } => {
            let bytes = std::fs::read(&path)?;
            let out_opt = if list_only { None } else { output.as_deref() };
            let rep = cuts::dotnet_aot::unpack_dotnet_singlefile_bundle(&bytes, out_opt)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Il2cppPerfareExport {
            path,
            metadata,
            output_dir,
        } => {
            let (parsed, native_hint) = if let Some(meta_path) = metadata {
                let raw_meta = std::fs::read(&meta_path)?;
                let pm = cuts::il2cpp::recover_method_addresses(&path, &raw_meta)?;
                (pm, Some(path.display().to_string()))
            } else {
                cuts::il2cpp::recover_parsed_metadata_from_container(&path, None)?
            };
            let (methods_exported, strings_exported) =
                cuts::il2cpp::export_perfare_script_and_header(&parsed, &output_dir)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "ok",
                    "metadata_version": parsed.version,
                    "native_binary": native_hint,
                    "methods_exported": methods_exported,
                    "strings_exported": strings_exported,
                    "script_json": output_dir.join("script.json").display().to_string(),
                    "il2cpp_h": output_dir.join("il2cpp.h").display().to_string(),
                }))?
            );
        }
        Command::BinsyncExport {
            binary_id,
            store,
            user,
            output,
            toml,
        } => {
            let rep =
                cuts::binsync::export_binsync_state(&store, &binary_id, &user, &output, toml)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::BinsyncImport {
            binary_id,
            store,
            state,
        } => {
            let rep = cuts::binsync::import_binsync_state(&store, &binary_id, &state, None)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::ReaDossier {
            path,
            output_dir,
            game,
        } => {
            let rep = cuts::app_dossier::generate_rea_dossier(
                &path,
                &cuts::app_dossier::ReaDossierOptions {
                    output_dir,
                    game_mode: game,
                    max_items: 64,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::AndroidTaint { path } => {
            let rep = cuts::taint_audit::audit_android_dex_taint(&path)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SkillExport { output } => {
            let md = cuts::binsync::export_ai_skill_markdown(output.as_deref())?;
            if let Some(p) = output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "ok",
                        "output": p.display().to_string(),
                        "bytes": md.len(),
                    }))?
                );
            } else {
                print!("{md}");
            }
        }
        Command::McpInstall {
            client,
            store,
            import_root,
            tools,
            print_only,
        } => {
            let rep =
                cuts::binsync::install_mcp_config(&client, &store, &import_root, &tools, print_only)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CutsprojExport { workspace, output } => {
            let rep = cuts::studio_server::export_cutsproj(&workspace, &output)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::CutsprojImport {
            archive,
            output_dir,
        } => {
            let rep = cuts::studio_server::import_cutsproj(&archive, &output_dir)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::EspInspect { path, out, to_elf } => {
            let rep =
                cuts::esp_idf::inspect_esp_path(&path, out.as_deref(), to_elf.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::EspAssets { path, out } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::esp_idf::unpack_esp_assets_bytes(&bytes, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::EspPatch {
            path,
            replacements,
            out,
        } => {
            let bytes = std::fs::read(&path)?;
            let mut pairs = Vec::with_capacity(replacements.len());
            for item in &replacements {
                let (old_s, new_s) = item.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("invalid --replace '{item}' (expected OLD=NEW)")
                })?;
                pairs.push((old_s.to_owned(), new_s.to_owned()));
            }
            let (patched, mut rep) = cuts::esp_idf::patch_esp_image_strings(&bytes, &pairs)?;
            if let Some(p) = out.parent()
                && !p.as_os_str().is_empty()
            {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, patched)?;
            rep.output_path = Some(out.display().to_string());
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::HexConvert { path, out } => {
            let bytes = std::fs::read(&path)?;
            let (bin, mut rep) = cuts::mcu_formats::convert_mcu_image_bytes(&bytes)?;
            if let Some(dest) = out {
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, bin)?;
                rep.output_path = Some(dest.display().to_string());
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SvdApply { svd, input, out } => {
            let rep = cuts::mcu_formats::apply_svd_to_path(&svd, &input, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::MpyDecompile { path, out } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::iot_ecosystem::decompile_mpy_bytes(&bytes)?;
            if let Some(dest) = out {
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, &rep.python_source)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::LvglDecode { path, out } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::iot_ecosystem::decode_lvgl_binary_bytes(&bytes, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::EspAssetsPack { input_dir, out } => {
            let rep = cuts::esp_idf::pack_esp_assets_dir(&input_dir, &out)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::IotProfile {
            path,
            scaffold_pio,
            out,
        } => {
            let rep =
                cuts::iot_ecosystem::profile_iot_firmware_path(&path, scaffold_pio.as_deref())?;
            let json_out = serde_json::to_string_pretty(&rep)?;
            if let Some(dest) = out {
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, &json_out)?;
            }
            println!("{json_out}");
        }
        Command::McuReconstruct {
            path,
            arch,
            out,
            max_functions,
            filter,
            call_depth,
            extract_web_ui,
            libsig_files,
            no_recover_structs,
            verify_compile,
        } => {
            let opts = cuts::mcu_reconstruct::McuReconstructOptions {
                arch_hint: Some(arch),
                out_dir: out,
                max_functions,
                filter,
                call_depth,
                extract_web_ui,
                libsig_files,
                recover_structs: !no_recover_structs,
                verify_compile,
            };
            let rep = cuts::mcu_reconstruct::reconstruct_mcu_firmware_with_options(&path, &opts)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::RoboticsPacket { path, out } => {
            let input_s = path.to_string_lossy().into_owned();
            let rep = cuts::robotics_ai::decode_robotics_packets_input(&input_s, "auto")?;
            let json_out = serde_json::to_string_pretty(&rep)?;
            if let Some(dest) = out {
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, &json_out)?;
            }
            println!("{json_out}");
        }
        Command::McuNnExtract { path, out } => {
            let rep =
                cuts::robotics_ai::extract_embedded_nn_weights_path(&path, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::RoboticsInspect { path, out } => {
            let rep =
                cuts::robotics_ai::inspect_robotics_firmware_path(&path, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::LvglEncode {
            path,
            format,
            lvgl_version,
            out,
        } => {
            let png = std::fs::read(&path)?;
            let (bin, mut rep) =
                cuts::iot_modding::encode_png_to_lvgl_bytes(&png, &format, lvgl_version)?;
            if let Some(p) = out.parent()
                && !p.as_os_str().is_empty()
            {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, &bin)?;
            rep.output_path = Some(out.display().to_string());
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::LittlefsUnpack { path, out } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::iot_modding::unpack_littlefs_v2_bytes(&bytes, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::LittlefsPack {
            input_dir,
            out,
            block_size,
            block_count,
        } => {
            let rep = cuts::iot_modding::pack_littlefs_v2_dir(
                &input_dir,
                &out,
                block_size,
                block_count,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::SpiffsUnpack {
            path,
            page_size,
            out,
        } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::iot_modding::unpack_spiffs_bytes(&bytes, page_size, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::EspNvsEdit {
            path,
            set_ops,
            del_ops,
            out,
        } => {
            let bytes = std::fs::read(&path)?;
            let mut sets = Vec::new();
            for item in &set_ops {
                let (ns_key, val) = item.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("invalid --set '{item}' (expected NS:KEY=VAL)")
                })?;
                let (ns, key) = ns_key.split_once(':').ok_or_else(|| {
                    anyhow::anyhow!("invalid --set '{item}' (expected NS:KEY=VAL)")
                })?;
                sets.push((ns.to_owned(), key.to_owned(), val.to_owned()));
            }
            let mut dels = Vec::new();
            for item in &del_ops {
                let (ns, key) = item
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("invalid --del '{item}' (expected NS:KEY)"))?;
                dels.push((ns.to_owned(), key.to_owned()));
            }
            let (patched, mut rep) = cuts::iot_modding::edit_esp_nvs_bytes(&bytes, &sets, &dels)?;
            if let Some(p) = out.parent()
                && !p.as_os_str().is_empty()
            {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, patched)?;
            rep.output_path = Some(out.display().to_string());
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::EspSrInspect { path } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::iot_modding::inspect_esp_sr_models(&bytes)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::P3Audio {
            path,
            opus_out,
            wav_out,
            packets_out,
        } => {
            let bytes = std::fs::read(&path)?;
            let rep = cuts::iot_modding::inspect_p3_audio_bytes(
                &bytes,
                opus_out.as_deref(),
                wav_out.as_deref(),
                packets_out.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::P3Pack { path, out } => {
            let ogg = std::fs::read(&path)?;
            let (p3, rep) = cuts::iot_modding::pack_ogg_opus_to_p3_bytes(&ogg)?;
            if let Some(p) = out.parent()
                && !p.as_os_str().is_empty()
            {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, &p3)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::Mcs51Decompile { path, out } => {
            let rep = cuts::mcs51::decompile_mcs51_path(&path, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::FwDiff { old, new, out } => {
            let rep = cuts::fw_diff::diff_firmware_paths(&old, &new)?;
            let json_out = serde_json::to_string_pretty(&rep)?;
            if let Some(dest) = out {
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&dest, &json_out)?;
            }
            println!("{json_out}");
        }
        Command::HwProbe => {
            let rep = cuts::hw_bridge::probe_hardware_bridge();
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::HwDump {
            tool,
            port,
            chip,
            baud,
            offset,
            size,
            out,
            auto_reconstruct,
            confirm,
        } => {
            let params = cuts::hw_bridge::HwDumpParams {
                tool,
                port,
                chip,
                baud,
                offset: cuts::hw_bridge::parse_hex_or_dec_u64(&offset)?,
                size: cuts::hw_bridge::parse_hex_or_dec_u64(&size)?,
                out_path: out,
                auto_reconstruct,
                confirm,
            };
            let rep = cuts::hw_bridge::run_hw_dump(&params)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Command::HwFlash {
            tool,
            port,
            chip,
            baud,
            offset,
            input,
            confirm,
        } => {
            let params = cuts::hw_bridge::HwFlashParams {
                tool,
                port,
                chip,
                baud,
                offset: cuts::hw_bridge::parse_hex_or_dec_u64(&offset)?,
                input_path: input,
                confirm,
            };
            let rep = cuts::hw_bridge::run_hw_flash(&params)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
    }
    Ok(())
}

/// Arguments of `cuts diff`.
#[derive(Args)]
struct DiffArgs {
    /// The old build: a 64-digit binary ID or a path.
    old: String,
    /// The new build: a 64-digit binary ID or a path.
    new: String,
    /// summary (counts and the most changed pairs), changed, identical,
    /// added, removed, unmatched (ambiguous groups), or pair (with
    /// --function).
    #[arg(long, default_value = "summary")]
    view: String,
    /// For --view pair: a function name, or an address with 0x, of the
    /// build --side names.
    #[arg(long)]
    function: Option<String>,
    /// old (default; new for --view added): the build --function, --from
    /// and --to refer to.
    #[arg(long, value_parser = ["old", "new"])]
    side: Option<String>,
    /// Keep rows whose name on either side contains this text, ignoring case.
    #[arg(long)]
    name_contains: Option<String>,
    /// Keep rows whose address on --side is at or above this (0x...).
    #[arg(long)]
    from: Option<String>,
    /// Keep rows whose address on --side is below this (0x...).
    #[arg(long)]
    to: Option<String>,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Rows per page, 1 to 256 (default 32; pseudocode lines for pair, default 64).
    #[arg(long)]
    limit: Option<usize>,
    /// Match without symbol or export names, as for stripped builds.
    #[arg(long)]
    no_names: bool,
    #[command(flatten)]
    detail: DetailArgument,
    /// Milliseconds of preparation this call may spend before it returns
    /// status preparing. Defaults to 2000.
    #[arg(long)]
    budget_ms: Option<u64>,
    #[arg(long, default_value = ".cuts")]
    store: PathBuf,
    #[arg(long, default_value_t = store::default_max_input_bytes())]
    max_input_bytes: u64,
}

impl DiffArgs {
    fn run(self) -> Result<()> {
        let address = |text: &Option<String>| -> Result<Option<u64>> {
            text.as_deref()
                .map(|text| match onecall::parse_subject(text)? {
                    onecall::Subject::Address(address) => Ok(address),
                    onecall::Subject::Name(_) => anyhow::bail!("--from and --to take 0x addresses"),
                })
                .transpose()
        };
        let request = cuts::bindiff::Request {
            view: self.view.parse()?,
            function: self
                .function
                .as_deref()
                .map(onecall::parse_subject)
                .transpose()?,
            side: self.side.as_deref().map(str::parse).transpose()?,
            name_contains: self.name_contains.clone(),
            from: address(&self.from)?,
            to: address(&self.to)?,
            offset: self.offset,
            limit: self.limit,
            use_names: !self.no_names,
            detail: self.detail.detail()?,
        };
        let old = onecall::resolve_cli_target(&self.store, &self.old, self.max_input_bytes)?;
        let new = onecall::resolve_cli_target(&self.store, &self.new, self.max_input_bytes)?;
        let opener = |target: &onecall::Target| {
            let snapshot = target.snapshot.clone();
            let binary_id = target.binary_id.clone();
            let store = self.store.clone();
            move || {
                let snapshot = match &snapshot {
                    Some(snapshot) => snapshot.clone(),
                    None => store::open_snapshot(&store, &binary_id)?,
                };
                let image = lookup::open_image(&snapshot, |path| {
                    native_view::ImageSource::resolve_in_store(&store, path)
                })?;
                Ok((snapshot, image))
            }
        };
        let (open_old, open_new) = (opener(&old), opener(&new));
        let budget = onecall::Budget::new(self.budget_ms);
        let retry = serde_json::json!({
            "command": std::env::args().collect::<Vec<_>>(),
            "note": "Run the same command again. Passing binary IDs instead of paths skips the path check.",
        });
        let mut old_session = onecall::Session::new(&self.store, &old.binary_id, &open_old);
        old_session.budget = budget;
        old_session.retry = retry.clone();
        let mut new_session = onecall::Session::new(&self.store, &new.binary_id, &open_new);
        new_session.budget = budget;
        new_session.retry = retry;
        let mut result = cuts::bindiff::diff(&old_session, &new_session, &request)?;
        if old.path.is_some() || new.path.is_some() {
            result["input"] = serde_json::json!({ "old": old, "new": new });
        }
        println!("{result}");
        Ok(())
    }
}

fn validate_sweep_export_output(output: &Path) -> Result<()> {
    anyhow::ensure!(
        output.file_name().is_some() && !output.try_exists()?,
        "export requires a new file at {}",
        output.display()
    );
    anyhow::ensure!(
        output
            .parent()
            .is_some_and(|path| path.as_os_str().is_empty() || path.is_dir()),
        "export directory does not exist for {}",
        output.display()
    );
    Ok(())
}

#[cfg(cuts_linux)]
fn try_automatic_bootstrap(
    source: &str,
    root: &Path,
    output: &Path,
    limits: discovery::DiscoveryLimits,
    options: &sweep::SweepRunOptions,
) -> Result<Option<capsule::ColdReceipt>> {
    // Preserve explicit worker requests. The ordinary route still receives
    // the original options if the compact draft declines.
    let workers = match options.workers {
        Some(workers @ 1..=2) => capsule::BootstrapWorkers::Explicit(workers),
        Some(_) => return Ok(None),
        None => capsule::BootstrapWorkers::Automatic(sweep::default_sweep_workers()),
    };
    if onecall::is_binary_id(source)
        || limits != discovery::DiscoveryLimits::default()
        || options.time_budget.is_some()
        || options.max_candidates.is_some()
        || options.candidate_deadline != Some(std::time::Duration::from_secs(120))
        || root.file_name().is_none()
        || !root
            .parent()
            .is_some_and(|parent| parent.as_os_str().is_empty() || parent.is_dir())
        || !std::fs::symlink_metadata(root)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        || !capsule::supports_cold_capsule_source(Path::new(source))
    {
        return Ok(None);
    }
    match capsule::cold_bootstrap_store_with_workers(
        source,
        root,
        output,
        workers,
        &mut report_sweep_update,
    ) {
        Ok(receipt) => Ok(Some(receipt)),
        Err(error)
            if error.is::<capsule::ColdCapsuleCandidateBound>()
                || error.is::<capsule::ColdCapsulePreinstallDecline>() =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn benchmark_cold_capsule(
    source: &str,
    store: &Path,
    output: &Path,
    limits: discovery::DiscoveryLimits,
    options: &sweep::SweepRunOptions,
) -> Result<Option<capsule::ColdReceipt>> {
    let workers = options.workers.unwrap_or_else(sweep::default_sweep_workers);
    let two_worker = workers == 2
        && std::env::var_os("CUTS_BENCH_TWO_WORKER_CAPSULE").is_some_and(|value| value == "1");
    if !cfg!(cuts_linux)
        || std::env::var_os("CUTS_BENCH_AUTO_CAPSULE_STORE").as_deref()
            != Some(std::ffi::OsStr::new("1"))
        || onecall::is_binary_id(source)
        || limits != discovery::DiscoveryLimits::default()
        || (workers != 1 && !two_worker)
        || options.candidate_deadline != Some(std::time::Duration::from_secs(120))
        || store.file_name().is_none()
        || !store
            .parent()
            .is_some_and(|parent| parent.as_os_str().is_empty() || parent.is_dir())
        || !std::fs::symlink_metadata(store)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        || !capsule::supports_cold_capsule_source(Path::new(source))
    {
        return Ok(None);
    }
    match capsule::cold_capsule_store_with_progress(
        source,
        store,
        output,
        workers,
        &mut report_sweep_update,
    ) {
        Ok(receipt) => Ok(Some(receipt)),
        // A private draft discovered this plan cannot use capsule
        // publication. The ordinary route still handles the whole input.
        Err(error) if error.is::<capsule::ColdCapsuleCandidateBound>() => Ok(None),
        Err(error) => Err(error),
    }
}

fn canonical_export_destination(output: &Path) -> Result<PathBuf> {
    // Open the output beneath the parent the authority checked.
    let parent = output.parent().expect("validated output has a parent");
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(parent
        .canonicalize()?
        .join(output.file_name().expect("validated output has a name")))
}

fn export_packed_sweep(args: &SweepExportArgs, packed: capsule::PackedStore) -> Result<()> {
    let started = std::time::Instant::now();
    validate_sweep_export_output(&args.output)?;
    let options = whole_sweep_options(args.workers, None, args.candidate_deadline_ms)?;
    let lease = packed.open()?;
    let output = canonical_export_destination(&args.output)?;
    lease.check_export_destination(&output)?;
    let binary_id = lease.binary_id();
    let sweep_id = lease.sweep_id();
    anyhow::ensure!(
        args.binary_id.eq_ignore_ascii_case(binary_id),
        "capsule-backed store does not hold binary {}",
        args.binary_id
    );
    let prepared = sweep::sweep_progress(lease.root(), binary_id, sweep_id)?;
    anyhow::ensure!(
        prepared.discovery_limits
            == (discovery::DiscoveryLimits {
                max_candidates: args.max_candidates,
                max_instructions: args.max_instructions,
                max_scan_bytes: args.max_scan_bytes,
            }),
        "requested limits differ from the completed capsule sweep. Use a separate ordinary store to prepare a new sweep"
    );
    anyhow::ensure!(
        finalized_sweep(&prepared, lease.receipt().rows),
        "capsule sweep is not a finalized native export"
    );
    replay_finalized_export(lease.root(), &output, &prepared, &options, started)
}

fn finalized_sweep(prepared: &sweep::SweepProgress, rows: usize) -> bool {
    prepared.pending == 0
        && prepared.candidate_count == rows
        && matches!(
            prepared.discovery_status,
            discovery::DiscoveryStatus::Complete | discovery::DiscoveryStatus::Partial
        )
}

fn replay_finalized_export(
    root: &Path,
    output: &Path,
    prepared: &sweep::SweepProgress,
    options: &sweep::SweepRunOptions,
    started: std::time::Instant,
) -> Result<()> {
    let prepare_ms = started.elapsed().as_millis();
    let mut progress = prepared.to_owned();
    progress.processed_this_call = Some(0);
    let report = sweep::SweepRunReport {
        progress,
        stop_reason: sweep::SweepStopReason::Finished,
        workers: options.workers.unwrap_or_else(sweep::default_sweep_workers),
        published: 0,
        panicked: 0,
        deadline_expired: 0,
        transient_retries: 0,
        retries_exhausted: 0,
        abandoned_workers: 0,
        elapsed_ms: 0,
    };
    report_sweep_update(&sweep::SweepRunUpdate {
        progress: report.progress.clone(),
        published: 0,
        in_flight: 0,
        elapsed_ms: 0,
    });
    let exporting = std::time::Instant::now();
    let exported = sweep::export_pseudocode(root, &prepared.binary_id, &prepared.sweep_id, output)?;
    print_sweep_export(
        prepared,
        &report,
        Some(exported),
        prepare_ms,
        0,
        exporting.elapsed().as_millis(),
    );
    Ok(())
}

fn print_sweep_export(
    prepared: &sweep::SweepProgress,
    report: &sweep::SweepRunReport,
    exported: Option<usize>,
    prepare_ms: u128,
    sweep_ms: u128,
    export_ms: u128,
) {
    println!(
        "{}",
        serde_json::json!({
            "binary_id": prepared.binary_id,
            "sweep_id": prepared.sweep_id,
            "candidate_count": prepared.candidate_count,
            "prepared_pending": prepared.pending,
            "prepare": prepared,
            "sweep": report,
            "exported": exported,
            "prepare_ms": prepare_ms,
            "sweep_ms": sweep_ms,
            "export_ms": export_ms,
        })
    );
}

/// Run a prepared native sweep to completion in this process. Progress goes
/// to stderr so stdout stays one JSON document.
fn run_whole_sweep(
    store_path: &Path,
    binary_id: &str,
    sweep_id: &str,
    workers: Option<usize>,
    time_budget: Option<f64>,
    candidate_deadline_ms: Option<u64>,
) -> Result<sweep::SweepRunReport> {
    let options = whole_sweep_options(workers, time_budget, candidate_deadline_ms)?;
    sweep::run_sweep_to_completion(
        store_path,
        binary_id,
        sweep_id,
        &options,
        &mut report_sweep_update,
    )
}

fn whole_sweep_options(
    workers: Option<usize>,
    time_budget: Option<f64>,
    candidate_deadline_ms: Option<u64>,
) -> Result<sweep::SweepRunOptions> {
    if let Some(workers) = workers {
        anyhow::ensure!(
            (1..=sweep::MAX_SWEEP_WORKERS).contains(&workers),
            "workers must be between 1 and {}",
            sweep::MAX_SWEEP_WORKERS
        );
    }
    let time_budget = match time_budget {
        Some(seconds) => {
            anyhow::ensure!(
                seconds.is_finite() && (0.0..=31_536_000.0).contains(&seconds),
                "time-budget must be between 0 and 31536000 seconds"
            );
            Some(std::time::Duration::from_secs_f64(seconds))
        }
        None => None,
    };
    if let Some(deadline) = candidate_deadline_ms {
        anyhow::ensure!(deadline > 0, "candidate-deadline-ms must be positive");
    }
    Ok(sweep::SweepRunOptions {
        workers,
        time_budget,
        // A run always finishes: a candidate that never returns is recorded
        // as failed at the default deadline instead of being waited for.
        candidate_deadline: Some(candidate_deadline_ms.map_or(
            std::time::Duration::from_secs(120),
            std::time::Duration::from_millis,
        )),
        ..sweep::SweepRunOptions::default()
    })
}

fn report_sweep_update(update: &sweep::SweepRunUpdate) {
    use std::io::Write;

    let progress = serde_json::json!({
        "event": "sweep_progress",
        "published": update.published,
        "in_flight": update.in_flight,
        "pending": update.progress.pending,
        "candidate_count": update.progress.candidate_count,
        "elapsed_ms": update.elapsed_ms,
    });
    if std::env::var_os("CUTS_BENCH_LEGACY_PROGRESS").is_some_and(|value| value == "1") {
        eprintln!("{progress}");
        return;
    }
    let mut line = serde_json::to_vec(&progress).expect("serialize sweep progress");
    line.push(b'\n');
    std::io::stderr()
        .lock()
        .write_all(&line)
        .expect("failed printing to stderr");
}

/// The binary ID a sweep command's argument denotes: a 64-digit ID, or an
/// existing file, which is imported on first use. Anything else is an error
/// that says what is accepted.
fn sweep_binary_id(store_path: &Path, text: &str) -> Result<String> {
    Ok(sweep_target(store_path, text)?.binary_id)
}

fn sweep_target(store_path: &Path, text: &str) -> Result<onecall::Target> {
    anyhow::ensure!(
        onecall::is_binary_id(text) || Path::new(text).is_file(),
        "{text:?} is neither a 64-digit binary ID nor an existing file; pass the binary_id \
         printed by `cuts import`, or a file path to import"
    );
    onecall::resolve_cli_target(store_path, text, store::default_max_input_bytes())
}

/// The binary ID a navigation command's first argument denotes: an ID as
/// given, or a local file path, which is imported on first use.
fn navigation_id(store_path: &Path, target: &str) -> Result<String> {
    Ok(
        onecall::resolve_cli_target(store_path, target, store::default_max_input_bytes())?
            .binary_id,
    )
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum SelectedAnalysis {
    Saved(store::SavedFunction),
    Unsupported {
        status: &'static str,
        binary_id: String,
        address: String,
        message: String,
    },
}

fn analyze_saved(
    snapshot_path: &Path,
    store_path: &Path,
    binary_id: &str,
    address: u64,
    limits: analysis::Limits,
) -> Result<SelectedAnalysis> {
    if let Some(saved) = store::cached_function(store_path, binary_id, address, limits)? {
        return Ok(SelectedAnalysis::Saved(saved));
    }
    let image = native_view::ImageSource::resolve_in_store(store_path, snapshot_path)?.open()?;
    let address = lookup::canonical_native_entry(&image, address);
    if let Some(encryption) = image.encryption_at(address) {
        return Ok(SelectedAnalysis::Unsupported {
            status: "unsupported",
            binary_id: binary_id.to_owned(),
            address: onecall::hex(address),
            message: encryption.target_message(address),
        });
    }
    if let Some(message) = lookup::armv7_macho_entry_issue(&image, address) {
        return Ok(SelectedAnalysis::Unsupported {
            status: "unsupported",
            binary_id: binary_id.to_owned(),
            address: onecall::hex(address),
            message,
        });
    }
    let graph = analysis::analyze_function(&image, address, limits)?;
    Ok(SelectedAnalysis::Saved(store::save_function(
        store_path, binary_id, &graph,
    )?))
}

#[cfg(all(test, cuts_linux))]
mod bootstrap_dispatch_tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(|word| OsString::from(*word)).collect()
    }

    #[test]
    fn bootstrap_rebinds_the_selected_path_after_clap_validates_defaults() {
        let native = Path::new("native-generation");
        for words in [
            vec!["cuts", "strings", "sample"],
            vec![
                "cuts",
                "strings",
                "sample",
                "--store",
                "wrapper with spaces",
            ],
            vec!["cuts", "strings", "sample", "--store=wrapper"],
        ] {
            let args = argv(&words);
            let (command, original_store) = parse_command(&args);
            assert!(matches!(command, Command::Strings { .. }));
            let original_store = original_store.expect("typed flattened store");
            let (rebound, rebound_store) = parse_native_store_command(&args, native);
            assert_eq!(rebound_store.as_deref(), Some(native));
            assert_ne!(original_store, native);
            match rebound {
                Command::Strings { filter, .. } => assert_eq!(filter.store, native),
                _ => panic!("expected the same subcommand"),
            }
        }
    }

    #[test]
    fn focused_export_and_non_store_inspect_keep_their_own_parser() {
        let (fresh, store) = parse_command(&argv(&[
            "cuts",
            "sweep-export",
            "binary",
            "--output",
            "pseudocode.tsv",
            "--store",
            "wrapper",
        ]));
        assert!(store.is_none());
        match fresh {
            Command::SweepExport(options) => assert_eq!(options.store, Path::new("wrapper")),
            _ => panic!("expected focused sweep-export"),
        }
        let (inspect, store) = parse_command(&argv(&["cuts", "inspect", "binary"]));
        assert!(store.is_none() && matches!(inspect, Command::Inspect(_)));
    }
}

#[allow(clippy::too_many_arguments)]
fn run_pyc_dump(
    store_path: &Path,
    target_arg: &str,
    max_input_bytes: u64,
    module_filter: Option<&str>,
    scripts_only: bool,
    code_filter: Option<usize>,
    max_modules: usize,
    output_dir: Option<&Path>,
    text: bool,
) -> Result<()> {
    let target = onecall::resolve_cli_target(store_path, target_arg, max_input_bytes)?;
    let path = store::open_snapshot(store_path, &target.binary_id)?;
    let cache = pyc_store::PycInputCache::default();
    let mut progress =
        pyc_sweep::prepare_with_snapshot(&cache, store_path, &target.binary_id, &path)?;
    let runner = pyc_sweep::Runner::open(store_path, &target.binary_id, &progress.sweep_id)?;
    while progress.pending > 0 {
        progress = runner.run(&cache, pyc_sweep::MAX_SLICE, |id| {
            store::open_snapshot(store_path, id)
        })?;
        if progress.processed_this_call == Some(0) {
            break;
        }
    }

    let mut modules_meta = Vec::new();
    let mut mod_off = 0usize;
    while mod_off < progress.module_count {
        let page = runner.read_modules(mod_off, pyc_sweep::MAX_MODULE_PAGE)?;
        let len = page.entries.len();
        modules_meta.extend_from_slice(page.entries);
        match page.next_offset {
            Some(next) if len > 0 => mod_off = next,
            _ => break,
        }
    }

    let mut page_entries = Vec::new();
    let mut res_off = 0usize;
    while res_off < progress.code_object_count {
        let page = runner.read_page(res_off, pyc_sweep::MAX_PAGE)?;
        let len = page.entries.len();
        page_entries.extend(page.entries);
        match page.next_offset {
            Some(next) if len > 0 => res_off = next,
            _ => break,
        }
    }

    let mut selected_ordinals = Vec::new();
    for (ord, m) in modules_meta.iter().enumerate() {
        if scripts_only && m.source_kind != "carchive_script" {
            continue;
        }
        if let Some(sub) = module_filter
            && !m.module_name.contains(sub)
        {
            continue;
        }
        selected_ordinals.push(ord);
        if selected_ordinals.len() >= max_modules.max(1) {
            break;
        }
    }

    let mut output_modules = Vec::new();
    let mut rendered_text = String::new();
    let mut written_py_files = Vec::new();
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
    }
    for ord in selected_ordinals {
        let m = &modules_meta[ord];
        let mut codes_json = Vec::new();
        let mut codes_for_py: Vec<(usize, Vec<cuts::pyc_pseudocode::PycPseudocodeLine>)> = Vec::new();
        if text {
            rendered_text.push_str(&format!(
                "# ================================================================\n# Module: {} ({}) [code_objects: {}]\n# ================================================================\n",
                m.module_name, m.source_kind, m.code_object_count
            ));
        }
        for entry in page_entries
            .iter()
            .filter(|e| e.module_ordinal == ord && code_filter.is_none_or(|c| c == e.code_index))
        {
            let mut lines_all = Vec::new();
            let mut status = "pending".to_owned();
            if let Some(res) = &entry.result
                && let Some(artifact_id) = &res.artifact_id
            {
                let mut loff = 0usize;
                loop {
                    let p = pyc_store::page(
                        store_path,
                        &entry.module_binary_id,
                        entry.code_index,
                        artifact_id,
                        loff,
                        pyc_store::MAX_PAGE,
                    )?;
                    status = p.artifact.metadata.status.clone();
                    lines_all.extend(p.lines);
                    match p.next_offset {
                        Some(next) => loff = next,
                        None => break,
                    }
                }
            }
            if output_dir.is_some() {
                codes_for_py.push((entry.code_index, lines_all));
            } else if text {
                if entry.code_index > 0 {
                    rendered_text.push('\n');
                }
                for line in &lines_all {
                    rendered_text.push_str(&line.text);
                    rendered_text.push('\n');
                }
            } else {
                codes_json.push(serde_json::json!({
                    "code_index": entry.code_index,
                    "status": status,
                    "lines": lines_all,
                }));
            }
        }
        if let Some(dir) = output_dir {
            let py_source = cuts::pyc_pseudocode::render_standalone_python_file(&codes_for_py);
            let raw_name = if m.module_name.contains(':') {
                m.module_name
                    .rsplit(['/', '\\', ':'])
                    .next()
                    .unwrap_or("module")
            } else {
                m.module_name.as_str()
            };
            let stem: String = raw_name
                .replace('\\', "/")
                .trim_matches('/')
                .trim_end_matches(".pyc")
                .trim_end_matches(".py")
                .replace("..", "_")
                .chars()
                .map(|c| match c {
                    '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
                    _ => c,
                })
                .collect();
            let stem = stem.trim_matches('_');
            let rel = if stem.is_empty() {
                format!("module_{ord}.py")
            } else {
                format!("{stem}.py")
            };
            write_rel_output(dir, &rel, &py_source, &mut written_py_files)?;
        } else if !text {
            output_modules.push(serde_json::json!({
                "module_ordinal": ord,
                "module_name": m.module_name,
                "source_kind": m.source_kind,
                "binary_id": m.binary_id,
                "issue": m.issue,
                "codes": codes_json,
            }));
        } else {
            rendered_text.push('\n');
        }
    }

    if output_dir.is_some() {
        let report = serde_json::json!({
            "binary_id": progress.binary_id,
            "sweep_id": progress.sweep_id,
            "status": progress.status,
            "module_count": progress.module_count,
            "code_object_count": progress.code_object_count,
            "written_files": written_py_files,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if text {
        print!("{rendered_text}");
    } else {
        let report = serde_json::json!({
            "binary_id": progress.binary_id,
            "sweep_id": progress.sweep_id,
            "status": progress.status,
            "module_count": progress.module_count,
            "code_object_count": progress.code_object_count,
            "modules": output_modules,
        });
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}

fn parse_cli_key_bytes(raw: &str) -> Result<Vec<u8>> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        anyhow::ensure!(
            hex.len() % 2 == 0,
            "hex key must have an even number of digits"
        );
        let mut out = Vec::with_capacity(hex.len() / 2);
        for chunk in hex.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(chunk)?;
            out.push(u8::from_str_radix(s, 16)?);
        }
        return Ok(out);
    }
    Ok(raw.as_bytes().to_vec())
}

fn parse_aes256_key(raw: &str) -> Result<[u8; 32]> {
    let bytes = parse_cli_key_bytes(raw)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("AES-256 key must be 32 bytes (got {})", v.len()))?;
    Ok(arr)
}

fn resolve_cli_function_va(path: &Path, func: &str) -> Result<u64> {
    if let Some(hex) = func.strip_prefix("0x").or_else(|| func.strip_prefix("0X")) {
        return Ok(u64::from_str_radix(hex, 16)?);
    }
    let img = cuts::image::Image::open(path)?;
    if func.eq_ignore_ascii_case("entry") {
        if let Some(entry) = img.info.entry {
            return Ok(entry);
        }
    }
    let raw = std::fs::read(path)?;
    if let Ok(obj) = object::File::parse(&*raw) {
        use object::{Object, ObjectSymbol};
        for sym in obj.symbols().chain(obj.dynamic_symbols()) {
            if let Ok(name) = sym.name() {
                let trimmed = name.strip_prefix('_').unwrap_or(name);
                if (name == func || trimmed == func) && sym.address() != 0 {
                    return Ok(sym.address());
                }
            }
        }
    }
    anyhow::bail!("function '{func}' not found in {}", path.display());
}

fn print_pseudocode_lines(val: &serde_json::Value) {
    if let Some(code) = val.get("pseudocode").and_then(|v| v.as_str()) {
        print!("{code}");
        if !code.ends_with('\n') {
            println!();
        }
        return;
    }
    let arr = val
        .get("lines")
        .or_else(|| val.get("pseudocode").and_then(|p| p.get("lines")))
        .and_then(|v| v.as_array());
    if let Some(lines) = arr {
        for l in lines {
            if let Some(t) = l
                .as_str()
                .or_else(|| l.get("text").and_then(|v| v.as_str()))
            {
                println!("{t}");
            }
        }
    } else {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
    }
}

fn run_lua_dump(
    path: &Path,
    proto: Option<usize>,
    xxtea_key: Option<&str>,
    xxtea_sign: Option<&str>,
    inspect_only: bool,
    json: bool,
) -> Result<()> {
    let bytes = std::fs::read(path)?;
    let opts = cuts::lua_bc::LuaOptions {
        xxtea_key: xxtea_key.map(parse_cli_key_bytes).transpose()?,
        xxtea_sign: xxtea_sign.map(parse_cli_key_bytes).transpose()?,
    };
    if inspect_only {
        let rep = cuts::lua_bc::inspect(&bytes, &opts);
        println!("{}", serde_json::to_string_pretty(&rep)?);
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
        return Ok(());
    }
    let dec = cuts::lua_bc::decompile(&bytes, proto, &opts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.source);
    }
    Ok(())
}

fn run_hermes_dump(
    path: &Path,
    function: Option<u32>,
    inspect_only: bool,
    app_only: bool,
    json: bool,
) -> Result<()> {
    let bytes = cuts::hermes::load_hermes_bytes_from_path(path)?;
    if inspect_only {
        let rep = cuts::hermes::inspect(&bytes, 0, 128);
        println!("{}", serde_json::to_string_pretty(&rep)?);
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
        return Ok(());
    }
    let mut dec = cuts::hermes::decompile(&bytes, function)?;
    if app_only {
        let filtered: String = dec
            .javascript
            .lines()
            .filter(|l| !l.contains("node_modules/") && !l.contains("react-native/Libraries/"))
            .map(|l| format!("{l}\n"))
            .collect();
        dec.javascript = filtered;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.javascript);
    }
    Ok(())
}

fn resolve_store_snapshot_or_path(store: &Path, input: &Path) -> Result<PathBuf> {
    if input.exists() {
        return Ok(input.to_path_buf());
    }
    if let Some(raw) = input.to_str() {
        if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return cuts::store::open_snapshot(store, &raw.to_ascii_lowercase());
        }
    }
    Ok(input.to_path_buf())
}

#[allow(clippy::too_many_arguments)]
fn run_il2cpp_inspect(
    metadata: &Path,
    binary: Option<&Path>,
    assembly: Option<&str>,
    types_mode: bool,
    store: &Path,
    offset: usize,
    limit: usize,
    json: bool,
) -> Result<()> {
    let metadata_path = resolve_store_snapshot_or_path(store, metadata)?;
    let meta_bytes = cuts::unity_webgl::load_il2cpp_metadata_from_path(&metadata_path)?;
    if types_mode {
        let parsed = if let Some(bin_input) = binary {
            let bin_path = resolve_store_snapshot_or_path(store, bin_input)?;
            cuts::il2cpp::recover_method_addresses(&bin_path, &meta_bytes)?
        } else {
            cuts::il2cpp::parse_metadata(&meta_bytes)?
        };
        let mut idx = cuts::il2cpp::build_assembly_script_index(&parsed, assembly);
        if offset > 0 || idx.types.len() > limit {
            idx.types = idx.types.into_iter().skip(offset).take(limit).collect();
        }
        if json {
            println!("{}", serde_json::to_string_pretty(&idx)?);
        } else {
            println!(
                "IL2CPP v{} [filter={}]: {} types, {}/{} methods resolved across {:?}",
                idx.metadata_version,
                idx.assembly_filter,
                idx.total_types,
                idx.resolved_methods,
                idx.total_methods,
                idx.assemblies
            );
            for ty in &idx.types {
                println!(
                    "  class {} [{}] ({} fields, {} methods)",
                    ty.full_name,
                    ty.image,
                    ty.fields.len(),
                    ty.methods.len()
                );
                if !ty.fields.is_empty() {
                    println!("    fields: {}", ty.fields.join(", "));
                }
                for m in ty.methods.iter().take(16) {
                    let loc = m
                        .wasm_func_index
                        .map(|f| format!("func#{f}"))
                        .or_else(|| m.va.clone())
                        .unwrap_or_else(|| "unresolved".to_owned());
                    println!("    {loc}  {}({})", m.name, m.parameters.join(", "));
                }
            }
        }
        return Ok(());
    }

    if let Some(bin_input) = binary {
        let bin_path = resolve_store_snapshot_or_path(store, bin_input)?;
        let parsed = cuts::il2cpp::recover_method_addresses(&bin_path, &meta_bytes)?;
        let filtered: Vec<&cuts::il2cpp::MethodRecord> = parsed
            .methods
            .iter()
            .filter(|m| {
                assembly.is_none_or(|f| cuts::il2cpp::matches_assembly_filter(&m.image_name, f))
            })
            .collect();
        let resolved: Vec<cuts::il2cpp::Il2CppMethodInfo> = filtered
            .iter()
            .skip(offset)
            .take(limit)
            .map(|m| m.to_info())
            .collect();
        let resolved_count = filtered.iter().filter(|m| m.is_resolved()).count();
        let report = cuts::il2cpp::Il2CppRecoveryReport {
            status: "complete",
            metadata_version: parsed.version,
            total_methods: filtered.len(),
            resolved_methods: resolved_count,
            matched_modules: parsed.images.len(),
            applied_annotations: 0,
            methods: resolved,
            message: None,
        };
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "IL2CPP v{}: {}/{} methods recovered across {} assemblies",
                report.metadata_version,
                report.resolved_methods,
                report.total_methods,
                report.matched_modules
            );
            for m in &report.methods {
                let loc = if let Some(fidx) = m.wasm_func_index {
                    match m.wasm_table_slot {
                        Some(slot) => format!("func#{fidx} (slot {slot})"),
                        None => format!("func#{fidx}"),
                    }
                } else {
                    m.va.as_deref().unwrap_or("unresolved").to_owned()
                };
                println!("  {loc}  {} ({})", m.full_name, m.parameters.join(", "));
            }
        }
    } else if let Some(asm_filter) = assembly {
        let parsed = cuts::il2cpp::parse_metadata(&meta_bytes)?;
        let filtered: Vec<&cuts::il2cpp::MethodRecord> = parsed
            .methods
            .iter()
            .filter(|m| cuts::il2cpp::matches_assembly_filter(&m.image_name, asm_filter))
            .collect();
        let methods: Vec<cuts::il2cpp::Il2CppMethodInfo> = filtered
            .iter()
            .skip(offset)
            .take(limit)
            .map(|m| m.to_info())
            .collect();
        let out = serde_json::json!({
            "status": "complete",
            "version": parsed.version,
            "assembly_filter": asm_filter,
            "method_count": filtered.len(),
            "methods": methods,
        });
        if json {
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            println!(
                "IL2CPP metadata v{} [filter={}]: {} methods",
                parsed.version,
                asm_filter,
                filtered.len()
            );
            for m in &methods {
                println!(
                    "  [{}] {} ({})",
                    m.index,
                    m.full_name,
                    m.parameters.join(", ")
                );
            }
        }
    } else {
        let rep = cuts::il2cpp::inspect_metadata(&meta_bytes, offset, limit);
        if json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!(
                "IL2CPP metadata v{}: {} images, {} types, {} methods, {} strings",
                rep.version,
                rep.image_count,
                rep.type_count,
                rep.method_count,
                rep.string_literal_count
            );
            for m in &rep.methods {
                println!(
                    "  [{}] {} ({})",
                    m.index,
                    m.full_name,
                    m.parameters.join(", ")
                );
            }
        }
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
    }
    Ok(())
}

fn run_il2cpp_decompile(
    binary: &Path,
    metadata: &Path,
    method: &str,
    _apply_annotations: bool,
    store: &Path,
    json: bool,
) -> Result<()> {
    let bin_path = resolve_store_snapshot_or_path(store, binary)?;
    let meta_path = resolve_store_snapshot_or_path(store, metadata)?;
    let val = cuts::il2cpp::decompile_method(store, &bin_path, &meta_path, method)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        if let Some(meta) = val.get("il2cpp") {
            println!(
                "// IL2CPP {} [{} @ {}]",
                meta.get("full_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(method),
                meta.get("image").and_then(|v| v.as_str()).unwrap_or(""),
                meta.get("va").and_then(|v| v.as_str()).unwrap_or("")
            );
        }
        print_pseudocode_lines(&val);
    }
    Ok(())
}

fn run_dart_inspect(path: &Path, decompile: Option<&str>, store: &Path, json: bool) -> Result<()> {
    if let Some(target) = decompile {
        let val = cuts::dart_aot::decompile_dart_function(store, path, target)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&val)?);
        } else {
            print_pseudocode_lines(&val);
        }
        return Ok(());
    }
    let rep = if let Some(found) = cuts::dart_aot::probe_flutter_image(path)? {
        found
    } else {
        let bytes = std::fs::read(path)?;
        cuts::dart_aot::inspect_standalone_snapshot(&bytes)
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "Dart AOT ({}): {} discovered functions, {} strings",
            rep.architecture,
            rep.discovered_functions,
            rep.strings.len()
        );
        for f in &rep.functions {
            println!("  {}  {}", f.address, f.name);
        }
    }
    if rep.status != "complete" {
        anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_unreal_dump(
    path: &Path,
    export: Option<usize>,
    extract: Option<&str>,
    output: Option<&Path>,
    aes_key: Option<&str>,
    offset: usize,
    limit: usize,
    json: bool,
) -> Result<()> {
    let aes = aes_key.map(parse_aes256_key).transpose()?;
    let mut file = std::fs::File::open(path)?;
    let file_len = file.metadata()?.len();
    if cuts::unreal::probe_pak(&mut file, file_len)? {
        if let Some(sel) = extract {
            let mut buf = Vec::new();
            let entry = cuts::unreal::extract_pak_entry(
                &mut file,
                file_len,
                sel,
                crate::store::default_max_input_bytes(),
                aes.as_ref(),
                &mut buf,
            )?;
            let out_path = output.map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(Path::new(&entry.path).file_name().unwrap_or_default())
            });
            std::fs::write(&out_path, &buf)?;
            let summary = serde_json::json!({
                "status": "complete",
                "extracted": entry.path,
                "size": buf.len(),
                "output": out_path,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            return Ok(());
        }
        let rep = cuts::unreal::inspect_pak(&mut file, file_len, offset, limit, aes.as_ref());
        if json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!(
                "Unreal .pak v{} ({} entries, mount='{}'):",
                rep.version, rep.total_entries, rep.mount_point
            );
            for e in &rep.entries {
                println!(
                    "  [{}] {} ({}B, {})",
                    e.index, e.path, e.uncompressed_size, e.compression
                );
            }
        }
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
        return Ok(());
    }

    let bytes = std::fs::read(path)?;
    let dec = cuts::unreal::decompile_uasset_export(&bytes, export)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.code);
    }
    Ok(())
}

fn run_upx_unpack(
    path: &Path,
    output: Option<&Path>,
    inspect_only: bool,
    json: bool,
) -> Result<()> {
    if inspect_only {
        let rep = cuts::upx::probe_image(path)?.ok_or_else(|| {
            anyhow::anyhow!("{} does not contain a UPX signature", path.display())
        })?;
        println!("{}", serde_json::to_string_pretty(&rep)?);
        return Ok(());
    }
    let raw = std::fs::read(path)?;
    let (unpacked, summary) = cuts::upx::unpack_binary(&raw)?;
    let out_path = output.map(PathBuf::from).unwrap_or_else(|| {
        let mut s = path.as_os_str().to_os_string();
        s.push(".unpacked");
        PathBuf::from(s)
    });
    std::fs::write(&out_path, &unpacked)?;
    if json {
        let val = serde_json::json!({
            "status": "complete",
            "container": summary.container,
            "method": summary.method,
            "block_count": summary.block_count,
            "unpacked_size": summary.unpacked_size,
            "adler_verified": summary.adler_verified,
            "output": out_path,
        });
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!(
            "Unpacked {} ({}, method={}, blocks={}, adler_verified={}) -> {}",
            path.display(),
            summary.container,
            summary.method,
            summary.block_count,
            summary.adler_verified,
            out_path.display()
        );
    }
    Ok(())
}

fn run_deobfuscate(
    path: &Path,
    function: &str,
    emulate_init: bool,
    dse: bool,
    store: &Path,
    json: bool,
) -> Result<()> {
    let va = resolve_cli_function_va(path, function)?;
    let mut rep = cuts::deobfuscate::deobfuscate_function(store, path, va, emulate_init)?;
    let mut dse_removed = 0usize;
    if dse {
        let (cleaned, removed) = cuts::deobfuscate_dse::eliminate_dead_c_assignments(&rep.clean_c);
        rep.clean_c = cleaned;
        dse_removed = removed;
    }
    if json {
        let mut val = serde_json::to_value(&rep)?;
        if dse && let Some(obj) = val.as_object_mut() {
            obj.insert(
                "dse_removed_assignments".to_owned(),
                serde_json::json!(dse_removed),
            );
        }
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!(
            "// Deobfuscated {} (CFF unflattened={}, states={}, MBA simplified={}, DSE removed={}, strings decrypted={})",
            rep.function,
            rep.cff_unflattened,
            rep.recovered_states,
            rep.mba_expressions_simplified,
            dse_removed,
            rep.decrypted_strings.len()
        );
        for ds in &rep.decrypted_strings {
            println!(
                "//   {} -> \"{}\" (from {})",
                ds.address, ds.value, ds.init_function
            );
        }
        print!("{}", rep.clean_c);
    }
    Ok(())
}

fn run_spirv_dump(path: &Path, inspect_only: bool, json: bool) -> Result<()> {
    let bytes = std::fs::read(path)?;
    if inspect_only {
        let rep = cuts::spirv::inspect(&bytes);
        println!("{}", serde_json::to_string_pretty(&rep)?);
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
        return Ok(());
    }
    let dec = cuts::spirv::decompile(&bytes)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.glsl);
    }
    Ok(())
}

fn run_evm_dump(path: &Path, function: Option<&str>, inspect_only: bool, json: bool) -> Result<()> {
    let bytes = std::fs::read(path)?;
    if inspect_only {
        let rep = cuts::evm::inspect(&bytes);
        println!("{}", serde_json::to_string_pretty(&rep)?);
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
        return Ok(());
    }
    let dec = cuts::evm::decompile(&bytes, function)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.solidity);
    }
    Ok(())
}

fn run_ebpf_dump(path: &Path, section: Option<&str>, inspect_only: bool, json: bool) -> Result<()> {
    let bytes = std::fs::read(path)?;
    if inspect_only {
        let rep = cuts::ebpf::inspect(&bytes);
        println!("{}", serde_json::to_string_pretty(&rep)?);
        if rep.status != "complete" {
            anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
        }
        return Ok(());
    }
    let dec = cuts::ebpf::decompile(&bytes, section)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.c_code);
    }
    Ok(())
}

fn run_legacy_dump(path: &Path, function: Option<&str>, json: bool) -> Result<()> {
    let bytes = std::fs::read(path)?;
    let dec = cuts::legacy_x86::decompile_bytes(&bytes, function)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        print!("{}", dec.c_code);
    }
    Ok(())
}

fn run_axml_dump(path: &Path, member: Option<&str>, inspect_only: bool, json: bool) -> Result<()> {
    let bytes = cuts::android_axml::read_axml_from_path(path, member)?;
    let report = cuts::android_axml::decode(&bytes, !inspect_only)?;
    if json || inspect_only {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if let Some(xml) = report.xml {
        print!("{xml}");
    }
    Ok(())
}

fn run_unityfs_inspect(
    path: &Path,
    member: Option<&str>,
    offset: usize,
    limit: usize,
    extract: Option<&str>,
    output: Option<&Path>,
) -> Result<()> {
    if let Some(selector) = extract {
        let out_path = output
            .ok_or_else(|| anyhow::anyhow!("--output <path> is required when using --extract"))?;
        let node = cuts::unity_fs::extract_path(
            path,
            member,
            selector,
            cuts::unity_fs::MAX_EXTRACT_NODE_BYTES,
            out_path,
        )?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "complete",
                "extracted": node,
                "output": out_path.display().to_string(),
            }))?
        );
        return Ok(());
    }
    let rep = cuts::unity_fs::inspect_path(path, member, offset, limit)?;
    println!("{}", serde_json::to_string_pretty(&rep)?);
    if rep.status != "complete" {
        anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
    }
    Ok(())
}

fn run_webgl_unpack(
    path: &Path,
    output: Option<&Path>,
    inspect_only: bool,
    offset: usize,
    limit: usize,
) -> Result<()> {
    if !inspect_only && let Some(out_dir) = output {
        let rep = cuts::unity_webgl::unpack_path_to_dir(path, out_dir)?;
        println!("{}", serde_json::to_string_pretty(&rep)?);
        return Ok(());
    }
    let rep = cuts::unity_webgl::inspect_path(path, offset, limit);
    println!("{}", serde_json::to_string_pretty(&rep)?);
    if rep.status != "complete" {
        anyhow::bail!("{}", rep.message.unwrap_or_else(|| rep.status.to_owned()));
    }
    Ok(())
}

fn run_unity_assets(
    path: &Path,
    output: Option<&Path>,
    kind: &str,
    limit: usize,
    raw_fallback: bool,
    json: bool,
) -> Result<()> {
    let filter = cuts::unity_media::MediaKindFilter::parse(kind)?;
    let opts = cuts::unity_media::ExtractMediaOptions {
        kind: filter,
        limit,
        raw_fallback,
    };
    let rep = cuts::unity_media::extract_unity_media(path, output, &opts)?;
    if json || output.is_some() {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "Unity {} ({}): {} serialized files, {} streams | Tex2D: {} (unsup {}) | Sprites: {} | Audio: {} | Text: {} | Fonts: {} | Meshes: {}",
            rep.unity_version,
            rep.source_kind,
            rep.serialized_files_scanned,
            rep.streams_loaded,
            rep.textures_found,
            rep.textures_unsupported,
            rep.sprites_found,
            rep.audio_found,
            rep.text_assets_found,
            rep.fonts_found,
            rep.meshes_found
        );
        for t in &rep.textures {
            println!(
                "  [TEX] {} {}x{} {} ({} bytes) -> {}",
                t.name, t.width, t.height, t.format_name, t.byte_size, t.status
            );
        }
        for s in &rep.sprites {
            println!(
                "  [SPR] {} {}x{} @({},{}) atlas={} -> {}",
                s.name, s.width, s.height, s.x, s.y, s.atlas_texture, s.status
            );
        }
        for a in &rep.audio {
            println!(
                "  [AUD] {} {:.2}s {}ch {}Hz {} ({} bytes) -> {} [{}]",
                a.name,
                a.length_seconds,
                a.channels,
                a.frequency,
                a.detected_format,
                a.byte_size,
                a.status,
                a.media_type
            );
        }
        for ta in &rep.text_assets {
            println!(
                "  [TXT] {}.{} ({} bytes) -> {}",
                ta.name, ta.extension, ta.byte_size, ta.status
            );
        }
        for f in &rep.fonts {
            println!(
                "  [FNT] {}.{} ({} bytes) -> {}",
                f.name, f.format, f.byte_size, f.status
            );
        }
        for m in &rep.meshes {
            println!(
                "  [MSH] {} {} verts, {} tris ({} submeshes) -> {}",
                m.name, m.vertex_count, m.triangle_count, m.submesh_count, m.status
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_unity_html5_kit(
    path: &Path,
    wasm: Option<&Path>,
    output: Option<&Path>,
    assembly: &str,
    limit: usize,
    decompile_user: usize,
    raw_fallback: bool,
    bake_spine: bool,
    html_preview: bool,
    store: &Path,
    json: bool,
) -> Result<()> {
    let opts = cuts::unity_kit::UnityHtml5KitOptions {
        wasm_path: wasm.map(Path::to_path_buf),
        assembly_filter: assembly.to_owned(),
        asset_limit: limit,
        raw_fallback,
        decompile_user_limit: decompile_user,
        store_root: Some(store.to_path_buf()),
        bake_spine,
        html_preview,
    };
    let summary = cuts::unity_kit::build_unity_html5_kit(path, output, &opts)?;
    if json || output.is_some() {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Unity HTML5 Kit (Unity {}, IL2CPP v{}): tex={}/{} (unsup {}), sprites={}/{}, audio={}/{}, text={}/{}, fonts={}/{}, meshes={}/{}, scenes={}, GOs={}, user_types={}, user_methods={}/{}",
            summary.unity_version,
            summary.il2cpp_metadata_version,
            summary.textures_exported,
            summary.textures_found,
            summary.textures_unsupported,
            summary.sprites_exported,
            summary.sprites_found,
            summary.audio_exported,
            summary.audio_found,
            summary.text_assets_exported,
            summary.text_assets_found,
            summary.fonts_exported,
            summary.fonts_found,
            summary.meshes_exported,
            summary.meshes_found,
            summary.scenes_emitted,
            summary.game_objects_recovered,
            summary.user_types,
            summary.user_methods_resolved,
            summary.user_methods_total
        );
    }
    Ok(())
}

fn run_hash_cli(
    path: Option<&Path>,
    text: Option<&str>,
    hex: Option<&str>,
    algo: &str,
    bits: Option<usize>,
    hmac_key_hex: Option<&str>,
) -> Result<()> {
    let data = match (path, text, hex) {
        (Some(p), None, None) => std::fs::read(p)?,
        (None, Some(t), None) => t.as_bytes().to_vec(),
        (None, None, Some(h)) => cuts::crypto_hash::hex_decode(h)?,
        _ => {
            anyhow::bail!("provide exactly one input source: <PATH>, --text <TEXT>, or --hex <HEX>")
        }
    };
    let hmac_key = hmac_key_hex
        .map(cuts::crypto_hash::hex_decode)
        .transpose()?;
    let rep = cuts::crypto_hash::compute_hashes(&data, algo, bits, hmac_key.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&rep)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_reconstruct_opts(
    path: &Path,
    output: &Path,
    mode: &str,
    entry: Option<String>,
    max_functions: usize,
    verify_crypto: bool,
    xxtea_key: Option<&str>,
    store: &Path,
    oss_policy: &str,
    oss_cache: Option<PathBuf>,
    semantic_names: bool,
    emit_docker: bool,
    oss_catalog: Option<PathBuf>,
    oss_strip: Vec<String>,
    oss_fetch: bool,
    clean_unpacked: bool,
) -> Result<cuts::reconstruct::ReconstructOptions> {
    let mut opts = cuts::reconstruct::ReconstructOptions::new(
        path.to_path_buf(),
        output.to_path_buf(),
        store.to_path_buf(),
    );
    opts.mode = cuts::reconstruct::BuildMode::parse(mode)?;
    opts.entry = entry;
    opts.max_functions = max_functions;
    opts.verify_crypto = verify_crypto;
    opts.oss_policy = cuts::oss_resolver::OssPolicy::parse(oss_policy)?;
    opts.oss_cache = oss_cache;
    opts.oss_catalog = oss_catalog;
    opts.oss_strip = oss_strip;
    opts.oss_fetch = oss_fetch;
    opts.clean_unpacked = clean_unpacked;
    opts.semantic_names = semantic_names;
    opts.emit_docker = emit_docker;
    opts.xxtea_key = match xxtea_key {
        Some(k) => {
            let trimmed = k.trim();
            if trimmed.len().is_multiple_of(2)
                && trimmed.len() >= 16
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            {
                Some(cuts::crypto_hash::hex_decode(trimmed)?)
            } else {
                Some(k.as_bytes().to_vec())
            }
        }
        None => None,
    };
    Ok(opts)
}

#[allow(clippy::too_many_arguments)]
fn run_reconstruct_cli(
    path: &Path,
    output: &Path,
    mode: &str,
    entry: Option<String>,
    max_functions: usize,
    verify_crypto: bool,
    xxtea_key: Option<&str>,
    store: &Path,
    oss_policy: &str,
    oss_cache: Option<PathBuf>,
    semantic_names: bool,
    emit_docker: bool,
    oss_catalog: Option<PathBuf>,
    oss_strip: Vec<String>,
    oss_fetch: bool,
    clean_unpacked: bool,
) -> Result<()> {
    let opts = parse_reconstruct_opts(
        path,
        output,
        mode,
        entry,
        max_functions,
        verify_crypto,
        xxtea_key,
        store,
        oss_policy,
        oss_cache,
        semantic_names,
        emit_docker,
        oss_catalog,
        oss_strip,
        oss_fetch,
        clean_unpacked,
    )?;
    let rep = cuts::reconstruct::reconstruct_project(&opts)?;
    if let Ok(raw) =
        std::fs::read_to_string(output.join("diagnostics/reconstruction-diagnostics.json"))
        && let Ok(diag) = serde_json::from_str::<cuts::sar_diagnostics::SarDiagnosticsReport>(&raw)
    {
        eprintln!(
            "{}",
            cuts::sar_diagnostics::format_cuts_notification_banner(&diag)
        );
    }
    println!("{}", serde_json::to_string_pretty(&rep)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_pipeline_cli(
    path: &Path,
    output: &Path,
    mode: &str,
    entry: Option<String>,
    max_functions: usize,
    verify_crypto: bool,
    xxtea_key: Option<&str>,
    store: &Path,
    oss_policy: &str,
    oss_cache: Option<PathBuf>,
    semantic_names: bool,
    emit_docker: bool,
    oss_catalog: Option<PathBuf>,
    oss_strip: Vec<String>,
    oss_fetch: bool,
    clean_unpacked: bool,
) -> Result<()> {
    let opts = parse_reconstruct_opts(
        path,
        output,
        mode,
        entry,
        max_functions,
        verify_crypto,
        xxtea_key,
        store,
        oss_policy,
        oss_cache,
        semantic_names,
        emit_docker,
        oss_catalog,
        oss_strip,
        oss_fetch,
        clean_unpacked,
    )?;
    let rep = cuts::reconstruct::run_full_pipeline(&opts)?;
    if let Ok(raw) =
        std::fs::read_to_string(output.join("diagnostics/reconstruction-diagnostics.json"))
        && let Ok(diag) = serde_json::from_str::<cuts::sar_diagnostics::SarDiagnosticsReport>(&raw)
    {
        eprintln!(
            "{}",
            cuts::sar_diagnostics::format_cuts_notification_banner(&diag)
        );
    }
    println!("{}", serde_json::to_string_pretty(&rep)?);
    Ok(())
}

fn run_pqc_crypto_cli(action: PqcCryptoAction) -> Result<()> {
    match action {
        PqcCryptoAction::Scan { path } => {
            let pqc = cuts::pqc_crypto::scan_modern_and_pqc_binary(&path)?;
            let sec = cuts::secp256k1_audit::scan_crypto_path(&path, false)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "pqc_scan": pqc,
                    "classical_scan": sec,
                }))?
            );
        }
        PqcCryptoAction::MlKemTest { variant } => {
            let param = cuts::pqc_crypto::MlKemParam::parse(&variant)?;
            let (ek, dk) = cuts::pqc_crypto::ml_kem_keygen(param, &[0x12u8; 32], &[0x34u8; 32]);
            let (ss_enc, ct) = cuts::pqc_crypto::ml_kem_encaps(param, &ek, &[0x56u8; 32])?;
            let ss_dec = cuts::pqc_crypto::ml_kem_decaps(param, &dk, &ct)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "algorithm": param.name(),
                    "ek_bytes": ek.len(),
                    "dk_bytes": dk.len(),
                    "ct_bytes": ct.len(),
                    "roundtrip_ok": ss_enc == ss_dec,
                    "shared_secret_sha256": cuts::crypto_hash::hex_encode(&ss_enc),
                }))?
            );
        }
        PqcCryptoAction::MlDsaTest { variant, message } => {
            let param = cuts::pqc_crypto::MlDsaParam::parse(&variant)?;
            let (pk, sk) = cuts::pqc_crypto::ml_dsa_keygen(param, &[0x7bu8; 32])?;
            let sig = cuts::pqc_crypto::ml_dsa_sign(param, &sk, message.as_bytes(), &[0x01u8; 32])?;
            let ok = cuts::pqc_crypto::ml_dsa_verify(param, &pk, message.as_bytes(), &sig);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "algorithm": param.name(),
                    "pk_bytes": pk.len(),
                    "sk_bytes": sk.len(),
                    "sig_bytes": sig.len(),
                    "verified": ok,
                }))?
            );
        }
        PqcCryptoAction::SlhDsaTest { variant, message } => {
            let param = cuts::pqc_crypto::SlhDsaParam::parse(&variant)?;
            let (pk, sk) = cuts::pqc_crypto::slh_dsa_keygen(
                param,
                &[0x11u8; 32],
                &[0x22u8; 32],
                &[0x33u8; 32],
            )?;
            let sig =
                cuts::pqc_crypto::slh_dsa_sign(param, &sk, message.as_bytes(), &[0x44u8; 32])?;
            let ok = cuts::pqc_crypto::slh_dsa_verify(param, &pk, message.as_bytes(), &sig);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "algorithm": format!("{param:?}"),
                    "pk_bytes": pk.len(),
                    "sig_bytes": sig.len(),
                    "verified": ok,
                }))?
            );
        }
        PqcCryptoAction::HybridTest => {
            let (comb_pk, comb_dk) = cuts::pqc_crypto::hybrid_x25519_mlkem768_keygen(
                &[0x1au8; 32],
                &[0x2bu8; 32],
                &[0x3cu8; 32],
            );
            let (ss_a, ct) = cuts::pqc_crypto::hybrid_x25519_mlkem768_encaps(
                &comb_pk,
                &[0x4du8; 32],
                &[0x5eu8; 32],
            )?;
            let ss_b = cuts::pqc_crypto::hybrid_x25519_mlkem768_decaps(&comb_dk, &ct)?;
            let (comp_sig, comp_ok) = cuts::pqc_crypto::composite_mldsa65_ed25519_sign_and_verify(
                &[0x21u8; 32],
                &[0x32u8; 32],
                b"cuts-hybrid-test",
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "x25519_mlkem768_ok": ss_a == ss_b,
                    "x25519_mlkem768_ct_bytes": ct.len(),
                    "composite_mldsa65_ed25519_ok": comp_ok,
                    "composite_sig_bytes": comp_sig.len(),
                }))?
            );
        }
        PqcCryptoAction::RsaAudit { path } => {
            let raw = std::fs::read(&path)?;
            let pk = cuts::modern_crypto::parse_rsa_public_key_der_or_pem(&raw)?;
            let rep = cuts::modern_crypto::audit_rsa_parameters(&[pk]);
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
    }
    Ok(())
}

fn write_rel_output(
    dir: &Path,
    rel_path: &str,
    content: &str,
    written: &mut Vec<String>,
) -> Result<()> {
    let mut safe = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        if let std::path::Component::Normal(seg) = comp {
            safe.push(seg);
        }
    }
    let dest = dir.join(safe);
    if let Some(p) = dest.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(&dest, content)?;
    written.push(dest.display().to_string());
    Ok(())
}

fn looks_like_jvm_class_or_jar(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        return true;
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let cur = std::io::Cursor::new(bytes);
        if let Ok(mut arch) = zip::ZipArchive::new(cur) {
            let mut has_class = false;
            let mut has_dex = false;
            for i in 0..arch.len().min(2048) {
                if let Ok(e) = arch.by_index(i)
                    && let Ok(n) = e.name()
                {
                    if n.starts_with("classes") && n.ends_with(".dex") {
                        has_dex = true;
                        break;
                    }
                    if n.ends_with(".class") {
                        has_class = true;
                    }
                }
            }
            return has_class && !has_dex;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn run_dex_java_cli(
    path: &Path,
    class_filter: Option<String>,
    method_filter: Option<String>,
    arsc: Option<&Path>,
    natives: &[PathBuf],
    max_classes: usize,
    output_dir: Option<&Path>,
    hide_synthetic: bool,
    app_only: bool,
    oss_policy: &str,
    json: bool,
) -> Result<()> {
    let policy = cuts::oss_resolver::OssPolicy::parse(oss_policy)?;
    if looks_like_jvm_class_or_jar(path) {
        let rep = cuts::jvm_java_ast::decompile_jvm_path(
            path,
            &cuts::jvm_java_ast::JvmJavaDecompileOptions {
                max_classes: Some(max_classes),
                class_filter,
                oss_policy: policy,
                semantic_names: true,
            },
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        if let Some(dir) = output_dir {
            std::fs::create_dir_all(dir)?;
            let mut written = Vec::new();
            for cls in &rep.files {
                write_rel_output(dir, &cls.relative_path, &cls.java_source, &mut written)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": rep.status,
                    "classes_emitted": rep.classes_emitted,
                    "oss_classes_skipped": rep.oss_classes_skipped,
                    "methods_lifted": rep.methods_lifted,
                    "written_files": written,
                }))?
            );
        } else if json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            for cls in &rep.files {
                println!("{}", cls.java_source);
            }
        }
        return Ok(());
    }

    let opts = cuts::dalvik_java::JavaDecompileOptions {
        class_filter,
        method_filter,
        max_classes,
        max_methods_per_class: 256,
        hide_synthetic,
        app_only,
        allow_fqns: None,
    };
    let rep = cuts::dalvik_java::decompile_dex_or_apk_path(path, &opts, arsc, natives)?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        let mut written = Vec::new();
        if !app_only && let (Some(r_rel), Some(r_src)) = (&rep.r_java_path, &rep.r_java_source) {
            write_rel_output(dir, r_rel, r_src, &mut written)?;
        }
        for cls in &rep.classes {
            write_rel_output(dir, &cls.relative_path, &cls.source, &mut written)?;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": rep.status,
                "app_package": rep.app_package,
                "dex_count": rep.dex_count,
                "classes_emitted": rep.classes_emitted,
                "methods_emitted": rep.methods_emitted,
                "jni_links_annotated": rep.jni_links_annotated,
                "resource_refs_resolved": rep.resource_refs_resolved,
                "crypto_annotations": rep.crypto_annotations,
                "fallback_dispatch_methods": rep.fallback_dispatch_methods,
                "written_files": written,
            }))?
        );
    } else if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        if !app_only && let Some(ref r_src) = rep.r_java_source {
            println!("{r_src}");
        }
        for cls in &rep.classes {
            println!("{}", cls.source);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_kotlin_ast_cli(
    path: &Path,
    class_filter: Option<String>,
    max_classes: Option<usize>,
    oss_policy: &str,
    only_kotlin: bool,
    app_only: bool,
    semantic_names: bool,
    parallel_dex: bool,
    compose_clean: bool,
    output_dir: Option<&Path>,
    json: bool,
) -> Result<()> {
    let policy = cuts::oss_resolver::OssPolicy::parse(oss_policy)?;
    let rep = cuts::kotlin_ast::decompile_kotlin_path_with_parallel(
        path,
        &cuts::kotlin_ast::KotlinDecompileOptions {
            max_classes,
            class_filter,
            oss_policy: policy,
            only_kotlin,
            semantic_names,
            app_only,
            compose_clean,
        },
        parallel_dex,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        let mut written = Vec::new();
        for f in &rep.files {
            write_rel_output(dir, &f.relative_path, &f.kotlin_source, &mut written)?;
        }
        if !rep.compose_screens.is_empty() {
            let ct = serde_json::to_string_pretty(&rep.compose_screens)?;
            write_rel_output(dir, "compose-tree.json", &ct, &mut written)?;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": rep.status,
                "metadata_classes_found": rep.metadata_classes_found,
                "classes_emitted": rep.classes_emitted,
                "functions_lifted": rep.functions_lifted,
                "compose_screens_count": rep.compose_screens.len(),
                "written_files": written,
            }))?
        );
    } else if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        for f in &rep.files {
            println!("{}", f.kotlin_source);
        }
    }
    Ok(())
}

fn run_cpp_ast_cli(
    path: &Path,
    class_filter: Option<String>,
    max_functions: usize,
    oss_policy: &str,
    oss_cache: Option<PathBuf>,
    output_dir: Option<&Path>,
    json: bool,
) -> Result<()> {
    let policy = cuts::oss_resolver::OssPolicy::parse(oss_policy)?;
    let rep = cuts::cpp_ast::decompile_cpp_path(
        path,
        None,
        &cuts::cpp_ast::CppDecompileOptions {
            max_functions,
            class_filter,
            oss_policy: policy,
            oss_cache,
            normalize_stl: true,
        },
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        let mut written = Vec::new();
        for f in rep.headers.iter().chain(rep.sources.iter()) {
            write_rel_output(dir, &f.relative_path, &f.source, &mut written)?;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": rep.status,
                "abi": rep.abi,
                "classes_recovered": rep.classes_recovered,
                "scopes_recovered": rep.scopes_recovered,
                "fields_inferred": rep.fields_inferred,
                "vtable_overrides_resolved": rep.vtable_overrides_resolved,
                "functions_total": rep.functions_total,
                "functions_lifted": rep.functions_lifted,
                "functions_complete": rep.functions_complete,
                "functions_partial": rep.functions_partial,
                "functions_not_decompiled": rep.functions_not_decompiled,
                "functions_over_budget": rep.functions_over_budget,
                "written_files": written,
            }))?
        );
    } else if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        for f in rep.headers.iter().chain(rep.sources.iter()) {
            println!("// === {} ===\n{}", f.relative_path, f.source);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn run_csharp_ast_cli(
    path: &Path,
    metadata: Option<&Path>,
    class_filter: Option<String>,
    max_types: Option<usize>,
    max_native_methods: usize,
    oss_policy: &str,
    semantic_names: bool,
    fold_properties: bool,
    verify_syntax: bool,
    output_dir: Option<&Path>,
    json: bool,
) -> Result<()> {
    let policy = cuts::oss_resolver::OssPolicy::parse(oss_policy)?;
    let rep = cuts::csharp_ast::decompile_csharp_path(
        path,
        metadata,
        None,
        &cuts::csharp_ast::CSharpDecompileOptions {
            max_types,
            max_native_methods,
            class_filter,
            oss_policy: policy,
            oss_cache: None,
            semantic_names,
            fold_properties,
            verify_syntax,
        },
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        let mut written = Vec::new();
        for f in &rep.files {
            write_rel_output(dir, &f.relative_path, &f.csharp_source, &mut written)?;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": rep.status,
                "mode": rep.mode,
                "types_found": rep.types_found,
                "files_emitted": rep.files_emitted,
                "methods_lifted": rep.methods_lifted,
                "syntax_report": rep.syntax_report,
                "written_files": written,
            }))?
        );
    } else if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        for f in &rep.files {
            println!("{}", f.csharp_source);
        }
    }
    Ok(())
}

fn run_dart_ast_cli(
    path: &Path,
    package_filter: Option<String>,
    max_functions: usize,
    oss_policy: &str,
    app_only: bool,
    output_dir: Option<&Path>,
    json: bool,
) -> Result<()> {
    let policy = cuts::oss_resolver::OssPolicy::parse(oss_policy)?;
    let rep = cuts::dart_ast::decompile_dart_bytes_or_path(
        path,
        None,
        &cuts::dart_ast::DartDecompileOptions {
            max_functions,
            package_filter,
            oss_policy: policy,
            oss_cache: None,
            app_only,
        },
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)?;
        let mut written = Vec::new();
        for f in &rep.files {
            write_rel_output(dir, &f.relative_path, &f.dart_source, &mut written)?;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": rep.status,
                "architecture": rep.architecture,
                "packages_detected": rep.packages_detected,
                "files_emitted": rep.files_emitted,
                "functions_lifted": rep.functions_lifted,
                "method_channels": rep.method_channels,
                "written_files": written,
            }))?
        );
    } else if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        for f in &rep.files {
            println!("{}", f.dart_source);
        }
    }
    Ok(())
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn the_version_shortcut_prints_what_clap_prints() {
        // The debug build of the command tree needs more than a test
        // thread's default stack on Windows (as in `parse_command`).
        let rendered = std::thread::Builder::new()
            .stack_size(32 << 20)
            .spawn(|| Cli::command().render_version())
            .expect("spawn")
            .join()
            .expect("render");
        assert_eq!(rendered, format!("cuts {VERSION}\n"));
    }
}

#[cfg(test)]
mod dex_sweep_cli_tests {
    use super::*;

    #[test]
    fn full_dex_sweep_flags_preserve_the_bounded_default() {
        std::thread::Builder::new()
            .stack_size(32 << 20)
            .spawn(|| {
                let parse = |options: &[&str]| {
                    Cli::try_parse_from(
                        ["cuts", "dex-sweep-run", "binary", "sweep"]
                            .into_iter()
                            .chain(options.iter().copied()),
                    )
                };
                let Command::DexSweepRun(slice) = parse(&[]).expect("bounded route").command else {
                    panic!("expected DEX sweep command");
                };
                assert_eq!(slice.slice.max_methods, 8);
                assert!(!slice.all && !slice.result_pages);

                let Command::DexSweepRun(full) =
                    parse(&["--all", "--workers", "4", "--result-pages"])
                        .expect("full route")
                        .command
                else {
                    panic!("expected DEX sweep command");
                };
                assert_eq!(full.workers, 4);
                assert!(full.all && full.result_pages);

                assert!(parse(&["--workers", "4"]).is_err());
                assert!(parse(&["--result-pages"]).is_err());
                assert!(parse(&["--all", "--max-methods", "4"]).is_err());
            })
            .expect("spawn")
            .join()
            .expect("parse");
    }
}
