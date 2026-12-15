//! Immutable, paged pseudocode store for Python `.pyc` code objects.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::pyc_pseudocode::PycPseudocodeLine;
use crate::{
    dex_store::{checked_file, digest},
    pyc::{
        self, IndexedPyc, MAX_PYC_BYTES, PycCodeSummary, PycError, PycExceptionEntry, PycStatus,
    },
    pyc_pseudocode, semantic_pack,
    store::{
        Materialization, default_max_input_bytes, object_directory, trust, validate_binary_id,
    },
    sweep_results::{Isolated, MAX_BATCH_ROWS, isolate, isolate_member, open_checked_lock},
};

pub(crate) const FORMAT: &str = "pyc_pseudocode";
const COVERAGE: &str =
    "Python bytecode pseudocode with symbolic operand stack and structured blocks";
const MAX_LINES: usize = 16_384;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_PAGE_BYTES: usize = 32 * 1024;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MANIFEST_DIGEST_BYTES: u64 = 32;
const PYC_BUDGET_MESSAGE: &str = "Python .pyc module exceeds the 64 MiB pseudocode budget";
pub const MAX_PAGE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    V1,
}

impl Profile {
    pub(crate) const CURRENT: Self = Self::V1;

    pub(crate) fn version(self) -> u32 {
        match self {
            Self::V1 => 1,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::V1 => "pyc_pseudocode-v1",
        }
    }

    pub(crate) fn from_name(name: &str) -> Result<Self> {
        [Self::V1]
            .into_iter()
            .find(|profile| profile.name() == name)
            .context("unrecognized Python bytecode sweep profile")
    }
}

#[derive(Debug, Serialize)]
pub struct PycArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: PycMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PycMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    pub coverage: String,
    pub binary_id: String,
    pub code_index: usize,
    pub input_size: u64,
    pub status: String,
    pub diagnostics: Vec<String>,
    pub python_version: String,
    pub code: Option<PycCodeSummary>,
    pub exception_table: Vec<PycExceptionEntry>,
    pub decoded_bytes: usize,
    pub line_count: usize,
}

#[derive(Debug, Serialize)]
pub struct PycPseudocodePage {
    pub artifact: PycArtifact,
    pub lines: Vec<PycPseudocodeLine>,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    metadata: PycMetadata,
    chunks: Vec<Chunk>,
}

#[derive(Serialize, Deserialize)]
struct Chunk {
    first: usize,
    count: usize,
    offset: u64,
    length: u64,
    sha256: String,
}

/// Reuses one bounded immutable `.pyc` snapshot among targeted builds and sweep slices.
#[derive(Default)]
pub struct PycInputCache(Mutex<Option<CachedPyc>>);

struct CachedPyc {
    binary_id: String,
    path: PathBuf,
    modified: SystemTime,
    bytes: Arc<Vec<u8>>,
}

impl PycInputCache {
    pub fn build_with_snapshot(
        &self,
        root: &Path,
        binary_id: &str,
        code_index: usize,
        path: &Path,
    ) -> Result<PycArtifact> {
        build(root, binary_id, code_index, path, Some(self))
    }

    pub(crate) fn verified_bytes(
        &self,
        input: File,
        size: u64,
        binary_id: &str,
        path: &Path,
    ) -> Result<Arc<Vec<u8>>> {
        let modified = input.metadata()?.modified()?;
        let mut cached = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Python .pyc snapshot cache lock poisoned"))?;
        if let Some(previous) = cached.as_ref().filter(|previous| {
            previous.binary_id == binary_id
                && previous.path == path
                && previous.modified == modified
                && previous.bytes.len() as u64 == size
        }) {
            return Ok(previous.bytes.clone());
        }
        let bytes = Arc::new(read_verified(input, size, binary_id)?);
        *cached = Some(CachedPyc {
            binary_id: binary_id.to_owned(),
            path: path.to_owned(),
            modified,
            bytes: bytes.clone(),
        });
        Ok(bytes)
    }
}

pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    code_index: usize,
    path: &Path,
) -> Result<PycArtifact> {
    build(root, binary_id, code_index, path, None)
}

fn build(
    root: &Path,
    binary_id: &str,
    code_index: usize,
    path: &Path,
    cache: Option<&PycInputCache>,
) -> Result<PycArtifact> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let profile = Profile::CURRENT;
    build_code(
        root,
        &directory,
        binary_id,
        code_index,
        profile,
        |metadata| {
            let (input, size) = open_snapshot(&directory, path)?;
            metadata.input_size = size;
            if size > MAX_PYC_BYTES {
                verify_large_snapshot(input, size, binary_id)?;
                metadata.diagnostics.push(PYC_BUDGET_MESSAGE.into());
                return Ok(Vec::new());
            }
            let cached;
            let loaded;
            let bytes = match cache {
                Some(cache) => {
                    cached = cache.verified_bytes(input, size, binary_id, path)?;
                    cached.as_slice()
                }
                None => {
                    loaded = read_verified(input, size, binary_id)?;
                    loaded.as_slice()
                }
            };
            let parsed = IndexedPyc::parse(bytes);
            Ok(render_parsed(metadata, parsed, code_index))
        },
    )
}

pub(crate) fn sweep_code_count(
    cache: &PycInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Result<usize, PycError>> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let (input, size) = open_snapshot(&directory, path)?;
    if size > MAX_PYC_BYTES {
        verify_large_snapshot(input, size, binary_id)?;
        return Ok(Err(PycError::Unsupported(PYC_BUDGET_MESSAGE.into())));
    }
    let bytes = cache.verified_bytes(input, size, binary_id, path)?;
    Ok(IndexedPyc::parse(&bytes).map(|parsed| parsed.code_count()))
}

pub(crate) fn build_sweep_batch(
    cache: &PycInputCache,
    root: &Path,
    binary_id: &str,
    code_indices: &[usize],
    path: &Path,
    profile: Profile,
) -> Result<Vec<Isolated<PycArtifact>>> {
    ensure!(
        code_indices.len() <= MAX_BATCH_ROWS,
        "Python sweep batch exceeds the {MAX_BATCH_ROWS} code object limit"
    );
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let (input, size) = open_snapshot(&directory, path)?;
    let bytes = if size > MAX_PYC_BYTES {
        verify_large_snapshot(input, size, binary_id)?;
        None
    } else {
        Some(cache.verified_bytes(input, size, binary_id, path)?)
    };
    let parsed = match bytes
        .as_deref()
        .map(|bytes| isolate(|| IndexedPyc::parse(bytes)))
        .transpose()
    {
        Ok(parsed) => parsed,
        Err(diagnostic) => {
            return Ok(code_indices
                .iter()
                .map(|_| Isolated::Panicked(diagnostic.clone()))
                .collect());
        }
    };
    code_indices
        .iter()
        .map(|&code_index| {
            let built = isolate_member(|| {
                build_code(
                    root,
                    &directory,
                    binary_id,
                    code_index,
                    profile,
                    |metadata| {
                        metadata.input_size = size;
                        let Some(parsed) = &parsed else {
                            metadata.diagnostics.push(PYC_BUDGET_MESSAGE.into());
                            return Ok(Vec::new());
                        };
                        Ok(render_parsed(metadata, parsed.clone(), code_index))
                    },
                )
            });
            match built {
                Isolated::Built(artifact) => artifact.map(Isolated::Built),
                Isolated::Panicked(diagnostic) => Ok(Isolated::Panicked(diagnostic)),
            }
        })
        .collect()
}

fn build_code(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    code_index: usize,
    profile: Profile,
    analyze: impl FnOnce(&mut PycMetadata) -> Result<Vec<PycPseudocodeLine>>,
) -> Result<PycArtifact> {
    ensure!(code_index < 65_535, "Python code_index out of range");
    let pack = pack_path(directory, code_index, profile);
    if let Some(saved) = existing(root, &pack, binary_id, code_index, profile)? {
        return Ok(saved);
    }
    let lock = open_checked_lock(&pack.with_extension("lock"))?;
    lock.lock()?;
    if let Some(saved) = existing(root, &pack, binary_id, code_index, profile)? {
        return Ok(saved);
    }
    let mut metadata = PycMetadata {
        schema_version: profile.version(),
        semantic_format: FORMAT.to_owned(),
        coverage: COVERAGE.to_owned(),
        binary_id: binary_id.to_owned(),
        code_index,
        input_size: 0,
        status: "unsupported".to_owned(),
        diagnostics: Vec::new(),
        python_version: "unknown".to_owned(),
        code: None,
        exception_table: Vec::new(),
        decoded_bytes: 0,
        line_count: 0,
    };
    let lines = analyze(&mut metadata)?;
    publish(root, &pack, metadata, lines)
}

fn render_parsed(
    metadata: &mut PycMetadata,
    parsed: Result<IndexedPyc, PycError>,
    code_index: usize,
) -> Vec<PycPseudocodeLine> {
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            metadata.status = match error {
                PycError::Unsupported(_) => "unsupported",
                PycError::Malformed(_) => "failed",
            }
            .to_owned();
            metadata.diagnostics.push(error.to_string());
            return Vec::new();
        }
    };
    metadata.python_version = parsed.header.version_label();
    let Some(flat) = parsed.codes.get(code_index) else {
        metadata.status = PycStatus::Failed.as_str().to_owned();
        metadata.diagnostics.push(format!(
            "code index {code_index} out of range (total {})",
            parsed.codes.len()
        ));
        return Vec::new();
    };
    // Map each nested Code const inside flat.object to its flattened code_index.
    let mut next_child_idx = code_index + 1;
    let mut child_indices = vec![None; flat.object.consts.len()];
    for (ci, constant) in flat.object.consts.iter().enumerate() {
        if let pyc::MarshalValue::Code(child_co) = constant {
            child_indices[ci] = Some(next_child_idx);
            next_child_idx += count_nested_codes(child_co);
        }
    }
    let result = pyc_pseudocode::render(parsed.header.version(), &flat.object, &child_indices);
    metadata.status = result.status.as_str().to_owned();
    metadata.diagnostics = result.diagnostics;
    metadata.decoded_bytes = result.decoded_bytes;
    metadata.code = Some(flat.summary());
    metadata.exception_table = flat.object.exception_table.clone();
    result.lines
}

fn count_nested_codes(co: &pyc::PycCodeObject) -> usize {
    let mut total = 1usize;
    for c in &co.consts {
        if let pyc::MarshalValue::Code(child) = c {
            total += count_nested_codes(child);
        }
    }
    total
}

fn open_snapshot(directory: &Path, path: &Path) -> Result<(File, u64)> {
    let parent = path
        .parent()
        .context("Python snapshot path has no parent")?;
    ensure!(
        parent.canonicalize()? == directory.canonicalize()?,
        "invalid Python snapshot path"
    );
    let input = checked_file(path, OpenOptions::new().read(true))?;
    let size = input.metadata()?.len();
    ensure!(
        size <= default_max_input_bytes(),
        "Python snapshot exceeds the store limit"
    );
    Ok((input, size))
}

fn verify_large_snapshot(input: File, size: u64, binary_id: &str) -> Result<()> {
    let mut reader = input.take(size + 1);
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut hasher)?;
    ensure!(
        reader.limit() == 1 && format!("{:x}", hasher.finalize()) == binary_id,
        "Python snapshot digest or size mismatch"
    );
    Ok(())
}

fn read_verified(input: File, size: u64, binary_id: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(size as usize);
    input.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size && digest(&bytes) == binary_id,
        "Python snapshot digest or size mismatch"
    );
    Ok(bytes)
}

fn publish(
    root: &Path,
    path: &Path,
    mut metadata: PycMetadata,
    lines: Vec<PycPseudocodeLine>,
) -> Result<PycArtifact> {
    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("artifact");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?,
    );
    let mut payload_bytes = 0;
    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    let mut count = 0;
    for line in lines {
        let row = serde_json::to_vec(&line)?;
        if row.len() > MAX_LINE_BYTES {
            if metadata.status == "complete" {
                metadata.status = "partial".into();
            }
            metadata.diagnostics.insert(
                0,
                "Python pseudocode row exceeds the persistence budget".into(),
            );
            break;
        }
        if count == MAX_PAGE || chunk.len() + row.len() + 1 > MAX_PAGE_BYTES {
            let first = metadata.line_count - count;
            chunks.push(write_chunk(
                &mut output,
                &chunk,
                first,
                count,
                payload_bytes,
            )?);
            payload_bytes += chunk.len() as u64;
            chunk.clear();
            count = 0;
        }
        chunk.extend_from_slice(&row);
        chunk.push(b'\n');
        count += 1;
        metadata.line_count += 1;
    }
    if count != 0 {
        chunks.push(write_chunk(
            &mut output,
            &chunk,
            metadata.line_count - count,
            count,
            payload_bytes,
        )?);
        payload_bytes += chunk.len() as u64;
    }
    metadata.diagnostics.truncate(16);
    for message in &mut metadata.diagnostics {
        message.truncate(message.floor_char_boundary(512));
    }
    let manifest = Manifest { metadata, chunks };
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST_BYTES,
        "Python manifest exceeds its size limit"
    );
    let checksum = Sha256::digest(&encoded);
    output.write_all(&checksum)?;
    semantic_pack::append_manifest(&mut output, payload_bytes + MANIFEST_DIGEST_BYTES, &encoded)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);
    fs::hard_link(&temporary, path).context("publishing the Python pseudocode pack")?;
    Ok(PycArtifact {
        artifact_id: format!("{checksum:x}"),
        metadata: manifest.metadata,
    })
}

fn write_chunk(
    output: &mut impl Write,
    bytes: &[u8],
    first: usize,
    count: usize,
    offset: u64,
) -> Result<Chunk> {
    output.write_all(bytes)?;
    Ok(Chunk {
        first,
        count,
        offset,
        length: bytes.len() as u64,
        sha256: digest(bytes),
    })
}

pub fn page(
    root: &Path,
    binary_id: &str,
    code_index: usize,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<PycPseudocodePage> {
    validate_binary_id(binary_id)?;
    validate_binary_id(artifact_id)?;
    ensure!(limit != 0, "Python pseudocode page limit must be positive");
    let directory = object_directory(root, binary_id, false)?;
    let (mut file, manifest, actual_id) =
        open_pinned_pack(root, &directory, binary_id, code_index, artifact_id)?;
    let limit = limit.min(MAX_PAGE);
    let end = offset
        .saturating_add(limit)
        .min(manifest.metadata.line_count);
    let mut lines = Vec::new();
    let mut encoded_bytes = 1;
    'chunks: for chunk in &manifest.chunks {
        if offset >= end || chunk.first >= end {
            break;
        }
        if chunk.first + chunk.count <= offset {
            continue;
        }
        file.seek(SeekFrom::Start(chunk.offset))?;
        let mut encoded = vec![0; chunk.length as usize];
        file.read_exact(&mut encoded)?;
        ensure!(
            digest(&encoded) == chunk.sha256,
            "Python pseudocode chunk digest mismatch"
        );
        let framed = encoded
            .strip_suffix(b"\n")
            .context("invalid Python pseudocode chunk framing")?;
        let rows = framed.split(|byte| *byte == b'\n');
        ensure!(
            rows.clone().count() == chunk.count,
            "invalid Python pseudocode chunk row count"
        );
        let start = offset.saturating_sub(chunk.first);
        for row in rows.skip(start).take(end - chunk.first - start) {
            ensure!(
                (1..=MAX_LINE_BYTES).contains(&row.len()),
                "invalid Python pseudocode row size"
            );
            encoded_bytes += row.len() + 1;
            if encoded_bytes > MAX_PAGE_BYTES {
                break 'chunks;
            }
            let line: PycPseudocodeLine = serde_json::from_slice(row)?;
            lines.push(line);
        }
    }
    let next = offset.saturating_add(lines.len());
    let next_offset = (next < manifest.metadata.line_count).then_some(next);
    Ok(PycPseudocodePage {
        artifact: PycArtifact {
            artifact_id: actual_id,
            metadata: manifest.metadata,
        },
        lines,
        offset,
        limit,
        next_offset,
    })
}

fn open_pinned_pack(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    code_index: usize,
    artifact_id: &str,
) -> Result<(File, Manifest, String)> {
    let mut mismatch = false;
    let mut missing = None;
    for profile in [Profile::V1] {
        let path = pack_path(directory, code_index, profile);
        match open_pack(root, &path, binary_id, code_index, profile) {
            Ok(pack) if pack.2 == artifact_id => return Ok(pack),
            Ok(_) => mismatch = true,
            Err(error) if is_missing(&error) => missing = Some(error),
            Err(error) => return Err(error),
        }
    }
    ensure!(!mismatch, "Python pseudocode artifact pin does not match");
    Err(missing.unwrap_or_else(|| anyhow::anyhow!("Python pseudocode artifact is missing")))
}

fn is_missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|source| source.kind() == io::ErrorKind::NotFound)
}

fn existing(
    root: &Path,
    path: &Path,
    binary_id: &str,
    code_index: usize,
    profile: Profile,
) -> Result<Option<PycArtifact>> {
    match open_pack(root, path, binary_id, code_index, profile) {
        Ok((_, manifest, artifact_id)) => Ok(Some(PycArtifact {
            artifact_id,
            metadata: manifest.metadata,
        })),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn open_pack(
    root: &Path,
    path: &Path,
    binary_id: &str,
    code_index: usize,
    profile: Profile,
) -> Result<(File, Manifest, String)> {
    let mut file = checked_file(path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, path, &file)?;
    let (manifest_offset, bytes) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
    let payload = manifest_offset
        .checked_sub(MANIFEST_DIGEST_BYTES)
        .context("Python pseudocode pack has no manifest digest")?;
    let mut saved_digest = [0; MANIFEST_DIGEST_BYTES as usize];
    file.seek(SeekFrom::Start(payload))?;
    file.read_exact(&mut saved_digest)?;
    let checksum = Sha256::digest(&bytes);
    ensure!(
        checksum[..] == saved_digest,
        "Python pseudocode manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let meta = &manifest.metadata;
    ensure!(
        meta.schema_version == profile.version()
            && meta.semantic_format == FORMAT
            && meta.coverage == COVERAGE
            && meta.binary_id == binary_id
            && meta.code_index == code_index
            && meta.input_size <= default_max_input_bytes()
            && meta.diagnostics.len() <= 16
            && meta.diagnostics.iter().all(|message| message.len() <= 512)
            && meta.line_count <= MAX_LINES
            && matches!(
                meta.status.as_str(),
                "complete" | "partial" | "failed" | "unsupported"
            ),
        "invalid Python pseudocode metadata"
    );
    let (mut rows, mut extent) = (0usize, 0u64);
    for chunk in &manifest.chunks {
        ensure!(
            chunk.first == rows
                && (1..=MAX_PAGE).contains(&chunk.count)
                && chunk.offset == extent
                && (1..=MAX_PAGE_BYTES as u64).contains(&chunk.length),
            "invalid Python pseudocode chunk index"
        );
        validate_binary_id(&chunk.sha256)?;
        rows = rows
            .checked_add(chunk.count)
            .context("Python row count overflows")?;
        extent = extent
            .checked_add(chunk.length)
            .context("Python payload extent overflows")?;
    }
    ensure!(
        rows == meta.line_count && extent == payload,
        "Python pseudocode manifest extent mismatch"
    );
    Ok((file, manifest, format!("{checksum:x}")))
}

fn pack_path(directory: &Path, code_index: usize, profile: Profile) -> PathBuf {
    directory.join(format!(
        "pyc-pseudocode-v{}-{code_index}.bin",
        profile.version()
    ))
}
