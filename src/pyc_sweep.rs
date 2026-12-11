//! Resumable Python bytecode sweeps for `.pyc`, `.pyz`, and PyInstaller executables/PKGs.

use std::{
    fs::OpenOptions,
    io::{self, Cursor, Read},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    artifact::{self, ArtifactKind},
    dex_store::{checked_file, digest},
    pyc::{MAX_PYC_BYTES, PycError},
    pyc_store::{FORMAT, Profile, PycInputCache, build_sweep_batch, sweep_code_count},
    pyinstaller::{
        MAX_EXTRACTED_MEMBER_BYTES, discover_carchive_pyc_magic, extract_pyz_member_from_slice,
        extract_raw_carchive_entry, parse_carchive, parse_pyz_from_slice,
    },
    store::{self, Materialization, object_directory, trust, validate_binary_id},
    sweep::{SweepResultStatus, SweepStatus, publish_json},
    sweep_results::{
        self, BatchRecord, Isolated, checked_directory, claim_batch, isolate_batch,
        open_checked_lock,
    },
};

const MAX_CODE_OBJECTS_TOTAL: usize = 1_000_000;
const MAX_MODULES: usize = 8_192;
const MAX_EXPANDED_PYC_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRY_NAME_BYTES: usize = 4_096;
const MAX_TOTAL_NAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_PLAN_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SLICE: usize = sweep_results::MAX_BATCH_ROWS;
pub const MAX_PAGE: usize = 128;
pub const MAX_MODULE_PAGE: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PycModuleMember {
    pub source_kind: String,
    pub entry_index: Option<usize>,
    pub pyz_entry_index: Option<usize>,
    pub module_name: String,
    pub binary_id: Option<String>,
    pub code_object_count: usize,
    pub issue: Option<ModuleIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleIssue {
    Unsupported(String),
    Failed(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    binary_id: String,
    profile: String,
    modules: Vec<PycModuleMember>,
}

impl Plan {
    fn id(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(self)?))
    }

    fn inventory(&self) -> Result<Inventory> {
        ensure!(
            self.modules.len() <= MAX_MODULES,
            "too many Python modules in sweep"
        );
        let mut inventory = Inventory::default();
        let mut name_bytes = 0usize;
        for member in &self.modules {
            ensure!(
                member.module_name.len() <= MAX_ENTRY_NAME_BYTES,
                "Python module name exceeds {MAX_ENTRY_NAME_BYTES} bytes"
            );
            name_bytes += member.module_name.len();
            ensure!(
                name_bytes <= MAX_TOTAL_NAME_BYTES,
                "Python sweep module names exceed budget"
            );
            if let Some(id) = &member.binary_id {
                validate_binary_id(id)?;
            }
            if let Some(issue) = &member.issue {
                ensure!(
                    member.code_object_count == 0,
                    "failed Python module member has code objects"
                );
                let msg = match issue {
                    ModuleIssue::Unsupported(m) => {
                        inventory.unsupported_modules += 1;
                        m
                    }
                    ModuleIssue::Failed(m) => {
                        inventory.failed_modules += 1;
                        m
                    }
                };
                ensure!(msg.len() <= 512, "Python module diagnostic exceeds limit");
            } else {
                ensure!(
                    member.binary_id.is_some() && member.code_object_count <= usize::from(u16::MAX),
                    "invalid Python module code_object_count or pin"
                );
            }
            inventory.code_objects = inventory
                .code_objects
                .checked_add(member.code_object_count)
                .context("Python code object count overflow")?;
            ensure!(
                inventory.code_objects <= MAX_CODE_OBJECTS_TOTAL,
                "Python sweep exceeds one-million-code-object limit"
            );
            inventory.ends.push(inventory.code_objects);
        }
        Ok(inventory)
    }
}

#[derive(Default)]
struct Inventory {
    ends: Vec<usize>,
    code_objects: usize,
    failed_modules: usize,
    unsupported_modules: usize,
}

#[derive(Debug, Serialize)]
pub struct Progress {
    pub binary_id: String,
    pub sweep_id: String,
    pub status: SweepStatus,
    pub module_count: usize,
    pub failed_modules: usize,
    pub unsupported_modules: usize,
    pub code_object_count: usize,
    pub pending: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed_this_call: Option<usize>,
    pub complete: usize,
    pub partial: usize,
    pub unsupported: usize,
    pub failed: usize,
}

#[derive(Debug, Serialize)]
pub struct ModulePage<'a> {
    pub binary_id: &'a str,
    pub sweep_id: &'a str,
    pub offset: usize,
    pub entries: &'a [PycModuleMember],
    pub next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub binary_id: String,
    pub sweep_id: String,
    pub offset: usize,
    pub entries: Vec<Entry>,
    pub next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub module_ordinal: usize,
    pub module_name: String,
    pub module_binary_id: String,
    pub code_index: usize,
    pub result: Option<CodeResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

impl CodeStatus {
    fn parse(status: &str) -> Result<Self> {
        match status {
            "complete" => Ok(Self::Complete),
            "partial" => Ok(Self::Partial),
            "unsupported" => Ok(Self::Unsupported),
            "failed" => Ok(Self::Failed),
            _ => bail!("unknown Python code coverage status"),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeResult {
    pub status: CodeStatus,
    pub artifact_id: Option<String>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredResult {
    sweep_id: String,
    module_ordinal: usize,
    code_index: usize,
    result: CodeResult,
}

impl BatchRecord for StoredResult {
    fn status(&self) -> SweepResultStatus {
        match self.result.status {
            CodeStatus::Complete => SweepResultStatus::Complete,
            CodeStatus::Partial => SweepResultStatus::Partial,
            CodeStatus::Unsupported => SweepResultStatus::Unsupported,
            CodeStatus::Failed => SweepResultStatus::Failed,
        }
    }
}

pub fn prepare_with_snapshot(
    cache: &PycInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Progress> {
    let profile = Profile::CURRENT;
    let parent = plans_directory(root, binary_id, true)?;
    let version = profile.version();
    let pointer = parent.join(format!("current-v{version}.json"));
    let prepared = || -> Result<Option<Progress>> {
        match read_checked::<String>(root, &pointer, 1024) {
            Ok(id) => {
                let runner = Runner::open(root, binary_id, &id)?;
                ensure!(
                    runner.profile == profile,
                    "Python sweep current pointer profile mismatch"
                );
                Ok(Some(runner.progress()?))
            }
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|source| source.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    };
    if let Some(progress) = prepared()? {
        return Ok(progress);
    }
    let lock = open_checked_lock(&parent.join(format!("prepare-v{version}.lock")))?;
    lock.lock()?;
    if let Some(progress) = prepared()? {
        return Ok(progress);
    }
    let modules = build_inventory(cache, root, binary_id, path)?;
    let plan = Plan {
        binary_id: binary_id.to_owned(),
        profile: profile.name().into(),
        modules,
    };
    let inventory = plan.inventory()?;
    let sweep_id = plan.id()?;
    let directory = checked_directory(&parent, &sweep_id, true)?;
    checked_directory(&directory, "claims", true)?;
    checked_directory(&directory, "results", true)?;
    let manifest = directory.join("plan.json");
    let runner = if manifest.try_exists()? {
        Runner::open(root, binary_id, &sweep_id)?
    } else {
        publish_json(&manifest, &plan, MAX_PLAN_BYTES)?;
        Runner {
            root: root.to_owned(),
            plan,
            profile,
            inventory,
            directory,
            sweep_id: sweep_id.clone(),
        }
    };
    publish_json(&pointer, &sweep_id, 1024)?;
    runner.progress()
}

fn build_inventory(
    cache: &PycInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Vec<PycModuleMember>> {
    let kind = artifact::kind(path)?;
    match kind {
        ArtifactKind::Pyc => {
            let mut member = PycModuleMember {
                source_kind: "standalone".to_owned(),
                entry_index: None,
                pyz_entry_index: None,
                module_name: "<module>".to_owned(),
                binary_id: None,
                code_object_count: 0,
                issue: None,
            };
            inspect_pyc_member(&mut member, cache, root, binary_id, path)?;
            Ok(vec![member])
        }
        ArtifactKind::Pyz => {
            let file = checked_file(path, OpenOptions::new().read(true))?;
            let file_len = file.metadata()?.len();
            let mut pyz_bytes = Vec::with_capacity(file_len.min(8 * 1024 * 1024) as usize);
            file.take(MAX_EXPANDED_PYC_BYTES).read_to_end(&mut pyz_bytes)?;
            let parsed = parse_pyz_from_slice(&pyz_bytes)?;
            let mut modules = Vec::new();
            let mut total_expanded = 0u64;
            for entry in &parsed.entries {
                if modules.len() >= MAX_MODULES {
                    break;
                }
                let mut member = PycModuleMember {
                    source_kind: "pyz".to_owned(),
                    entry_index: None,
                    pyz_entry_index: Some(entry.index),
                    module_name: entry.name.clone(),
                    binary_id: None,
                    code_object_count: 0,
                    issue: None,
                };
                match extract_pyz_member_from_slice(
                    &pyz_bytes,
                    &parsed,
                    entry.index,
                    MAX_PYC_BYTES,
                ) {
                    Ok(bytes) => {
                        total_expanded = total_expanded.saturating_add(bytes.len() as u64);
                        if total_expanded > MAX_EXPANDED_PYC_BYTES {
                            return Err(unsupported(
                                "PYZ expanded modules exceed the 512 MiB sweep budget",
                            ));
                        }
                        adopt_and_inspect_pyc(&mut member, cache, root, &bytes)?;
                    }
                    Err(error) => {
                        record_issue(&mut member, error);
                    }
                }
                modules.push(member);
            }
            if modules.is_empty() {
                return Err(unsupported("PYZ archive contains no Python module entries"));
            }
            Ok(modules)
        }
        ArtifactKind::PyInstallerPkg | ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO => {
            let mut file = checked_file(path, OpenOptions::new().read(true))?;
            let file_len = file.metadata()?.len();
            let archive = parse_carchive(&mut file, file_len).map_err(|_| {
                unsupported("executable does not contain a PyInstaller CArchive (MEI) payload")
            })?;
            let pyc_magic = discover_carchive_pyc_magic(&mut file, &archive).ok_or_else(|| {
                unsupported(format!(
                    "cannot determine .pyc magic for PyInstaller Python {}.{}",
                    archive.py_major, archive.py_minor
                ))
            })?;
            let mut modules = Vec::new();
            let mut total_expanded = 0u64;

            // Prioritize entry scripts ('s') and CArchive modules ('m'/'M') first, then embedded PYZ archives ('z'/'Z').
            for entry in &archive.entries {
                if !matches!(entry.typecode.as_str(), "s" | "m" | "M") {
                    continue;
                }
                if modules.len() >= MAX_MODULES {
                    break;
                }
                let source_kind = if entry.typecode == "s" {
                    "carchive_script"
                } else {
                    "carchive_module"
                };
                let mut member = PycModuleMember {
                    source_kind: source_kind.to_owned(),
                    entry_index: Some(entry.index),
                    pyz_entry_index: None,
                    module_name: entry.name.clone(),
                    binary_id: None,
                    code_object_count: 0,
                    issue: None,
                };
                match extract_raw_carchive_entry(&mut file, entry, MAX_PYC_BYTES) {
                    Ok(raw) => {
                        let pyc_bytes = crate::pyc::synthesize_pyc(pyc_magic, &raw);
                        total_expanded = total_expanded.saturating_add(pyc_bytes.len() as u64);
                        if total_expanded > MAX_EXPANDED_PYC_BYTES {
                            return Err(unsupported(
                                "PyInstaller Python modules exceed the 512 MiB sweep budget",
                            ));
                        }
                        adopt_and_inspect_pyc(&mut member, cache, root, &pyc_bytes)?;
                    }
                    Err(error) => {
                        record_issue(&mut member, error);
                    }
                }
                modules.push(member);
            }

            for entry in &archive.entries {
                if !matches!(entry.typecode.as_str(), "z" | "Z") {
                    continue;
                }
                if modules.len() >= MAX_MODULES {
                    break;
                }
                let pyz_bytes =
                    match extract_raw_carchive_entry(&mut file, entry, MAX_EXTRACTED_MEMBER_BYTES) {
                        Ok(b) => b,
                        Err(error) => {
                            let mut member = PycModuleMember {
                                source_kind: "carchive_pyz".to_owned(),
                                entry_index: Some(entry.index),
                                pyz_entry_index: None,
                                module_name: entry.name.clone(),
                                binary_id: None,
                                code_object_count: 0,
                                issue: None,
                            };
                            record_issue(&mut member, error);
                            modules.push(member);
                            continue;
                        }
                    };
                let parsed = match parse_pyz_from_slice(&pyz_bytes) {
                    Ok(p) => p,
                    Err(error) => {
                        let mut member = PycModuleMember {
                            source_kind: "carchive_pyz".to_owned(),
                            entry_index: Some(entry.index),
                            pyz_entry_index: None,
                            module_name: entry.name.clone(),
                            binary_id: None,
                            code_object_count: 0,
                            issue: None,
                        };
                        record_issue(&mut member, error);
                        modules.push(member);
                        continue;
                    }
                };
                for pyz_entry in &parsed.entries {
                    if modules.len() >= MAX_MODULES {
                        break;
                    }
                    let mut member = PycModuleMember {
                        source_kind: "carchive_pyz".to_owned(),
                        entry_index: Some(entry.index),
                        pyz_entry_index: Some(pyz_entry.index),
                        module_name: pyz_entry.name.clone(),
                        binary_id: None,
                        code_object_count: 0,
                        issue: None,
                    };
                    match extract_pyz_member_from_slice(
                        &pyz_bytes,
                        &parsed,
                        pyz_entry.index,
                        MAX_PYC_BYTES,
                    ) {
                        Ok(pyc_bytes) => {
                            total_expanded = total_expanded.saturating_add(pyc_bytes.len() as u64);
                            if total_expanded > MAX_EXPANDED_PYC_BYTES {
                                return Err(unsupported(
                                    "PyInstaller PYZ modules exceed the 512 MiB sweep budget",
                                ));
                            }
                            adopt_and_inspect_pyc(&mut member, cache, root, &pyc_bytes)?;
                        }
                        Err(error) => record_issue(&mut member, error),
                    }
                    modules.push(member);
                }
            }

            if modules.is_empty() {
                return Err(unsupported(
                    "PyInstaller archive contains no Python bytecode scripts or PYZ modules",
                ));
            }
            Ok(modules)
        }
        _ => Err(unsupported(
            "input is outside Python .pyc, .pyz, and PyInstaller executable formats",
        )),
    }
}

fn adopt_and_inspect_pyc(
    member: &mut PycModuleMember,
    cache: &PycInputCache,
    root: &Path,
    pyc_bytes: &[u8],
) -> Result<()> {
    let staging = Materialization::new(root)?;
    let size = pyc_bytes.len() as u64;
    let (_, _, digest) =
        artifact::persist_stream(&mut Cursor::new(pyc_bytes), staging.directory(), size)?;
    let snapshot = store::adopt_materialized(staging, &digest, size)?;
    inspect_pyc_member(member, cache, root, &snapshot.binary_id, &snapshot.path)
}

fn inspect_pyc_member(
    member: &mut PycModuleMember,
    cache: &PycInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<()> {
    match sweep_code_count(cache, root, binary_id, path)? {
        Ok(count) => {
            member.binary_id = Some(binary_id.to_owned());
            member.code_object_count = count;
        }
        Err(error) => {
            member.issue = Some(match error {
                PycError::Unsupported(message) => ModuleIssue::Unsupported(truncate_diag(message)),
                PycError::Malformed(message) => ModuleIssue::Failed(truncate_diag(message)),
            });
        }
    }
    Ok(())
}

fn record_issue(member: &mut PycModuleMember, error: anyhow::Error) {
    let msg = truncate_diag(format!("{error:#}"));
    member.issue = Some(
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::Unsupported)
        {
            ModuleIssue::Unsupported(msg)
        } else {
            ModuleIssue::Failed(msg)
        },
    );
}

fn truncate_diag(mut message: String) -> String {
    message.truncate(message.floor_char_boundary(512));
    message
}

fn unsupported(message: impl Into<String>) -> anyhow::Error {
    io::Error::new(io::ErrorKind::Unsupported, message.into()).into()
}

pub struct Runner {
    root: PathBuf,
    plan: Plan,
    profile: Profile,
    inventory: Inventory,
    directory: PathBuf,
    sweep_id: String,
}

impl Runner {
    pub fn open(root: &Path, binary_id: &str, sweep_id: &str) -> Result<Self> {
        validate_binary_id(sweep_id)?;
        let parent = plans_directory(root, binary_id, false)?;
        let directory = checked_directory(&parent, sweep_id, false)?;
        let plan: Plan = read_checked(root, &directory.join("plan.json"), MAX_PLAN_BYTES)?;
        ensure!(
            plan.binary_id == binary_id && plan.id()? == sweep_id,
            "Python sweep plan pin mismatch"
        );
        let profile = Profile::from_name(&plan.profile)?;
        let inventory = plan.inventory()?;
        Ok(Self {
            root: root.to_owned(),
            plan,
            profile,
            inventory,
            directory,
            sweep_id: sweep_id.to_owned(),
        })
    }

    pub fn progress(&self) -> Result<Progress> {
        let directory = checked_directory(&self.directory, "results", false)?;
        Ok(self.summarize(&self.statuses(&directory)?, None))
    }

    pub fn run(
        &self,
        cache: &PycInputCache,
        limit: usize,
        mut resolve: impl FnMut(&str) -> Result<PathBuf>,
    ) -> Result<Progress> {
        ensure!(
            (1..=MAX_SLICE).contains(&limit),
            "invalid Python sweep slice limit"
        );
        let directory = checked_directory(&self.directory, "results", true)?;
        let claims_path = checked_directory(&self.directory, "claims", true)?;
        let claims = claim_batch(&claims_path, 0, limit, || self.statuses(&directory))?;
        let selected: Vec<_> = claims
            .iter()
            .map(|(row, _)| {
                let (module_ordinal, code_index) = self.selector(*row);
                (*row, module_ordinal, code_index)
            })
            .collect();
        let mut saved = Vec::with_capacity(selected.len());
        for group in selected.chunk_by(|left, right| left.1 == right.1) {
            let module_ordinal = group[0].1;
            let binary_id = self.module_id(module_ordinal)?;
            let path = resolve(binary_id)?;
            let codes: Vec<_> = group.iter().map(|(_, _, code)| *code).collect();
            let artifacts = isolate_batch(&codes, |codes| {
                build_sweep_batch(cache, &self.root, binary_id, codes, &path, self.profile)
            })?;
            for ((row, ordinal, code_index), artifact) in group.iter().copied().zip(artifacts) {
                let artifact = match artifact {
                    Isolated::Built(artifact) => artifact,
                    Isolated::Panicked(diagnostic) => {
                        saved.push((
                            row,
                            StoredResult {
                                sweep_id: self.sweep_id.clone(),
                                module_ordinal: ordinal,
                                code_index,
                                result: CodeResult {
                                    status: CodeStatus::Failed,
                                    artifact_id: None,
                                    diagnostic: Some(diagnostic),
                                },
                            },
                        ));
                        continue;
                    }
                };
                let metadata = &artifact.metadata;
                ensure!(
                    metadata.binary_id == binary_id
                        && metadata.code_index == code_index
                        && metadata.schema_version == self.profile.version()
                        && metadata.semantic_format == FORMAT,
                    "Python decompilation does not match claimed code object"
                );
                validate_binary_id(&artifact.artifact_id)?;
                saved.push((
                    row,
                    StoredResult {
                        sweep_id: self.sweep_id.clone(),
                        module_ordinal: ordinal,
                        code_index,
                        result: CodeResult {
                            status: CodeStatus::parse(&metadata.status)?,
                            artifact_id: Some(artifact.artifact_id),
                            diagnostic: metadata.diagnostics.first().cloned(),
                        },
                    },
                ));
            }
        }
        if !saved.is_empty() {
            sweep_results::publish_batch(&directory, &saved)?;
        }
        drop(claims);
        Ok(self.summarize(&self.statuses(&directory)?, Some(saved.len())))
    }

    pub fn read_modules(&self, offset: usize, limit: usize) -> Result<ModulePage<'_>> {
        let count = self.plan.modules.len();
        let end = page_end(count, offset, limit, MAX_MODULE_PAGE)?;
        Ok(ModulePage {
            binary_id: &self.plan.binary_id,
            sweep_id: &self.sweep_id,
            offset,
            entries: &self.plan.modules[offset..end],
            next_offset: (end < count).then_some(end),
        })
    }

    pub fn read_page(&self, offset: usize, limit: usize) -> Result<Page> {
        let count = self.inventory.code_objects;
        let end = page_end(count, offset, limit, MAX_PAGE)?;
        let mut entries = Vec::with_capacity(end - offset);
        for index in offset..end {
            let (module_ordinal, code_index) = self.selector(index);
            let m = &self.plan.modules[module_ordinal];
            entries.push(Entry {
                module_ordinal,
                module_name: m.module_name.clone(),
                module_binary_id: m.binary_id.clone().unwrap_or_default(),
                code_index,
                result: None,
            });
        }
        let directory = checked_directory(&self.directory, "results", false)?;
        let index = sweep_results::scan_batches_for_store(&self.root, &directory, count, 0)?;
        index.visit_records(&directory, offset..end, |row, saved: StoredResult| {
            let entry = &mut entries[row - offset];
            ensure!(
                saved.sweep_id == self.sweep_id
                    && saved.module_ordinal == entry.module_ordinal
                    && saved.code_index == entry.code_index,
                "Python sweep result does not match plan"
            );
            entry.result = Some(saved.result);
            Ok(())
        })?;
        Ok(Page {
            binary_id: self.plan.binary_id.clone(),
            sweep_id: self.sweep_id.clone(),
            offset,
            entries,
            next_offset: (end < count).then_some(end),
        })
    }

    fn module_id(&self, module_ordinal: usize) -> Result<&str> {
        self.plan.modules[module_ordinal]
            .binary_id
            .as_deref()
            .context("missing Python module snapshot pin")
    }

    fn selector(&self, ordinal: usize) -> (usize, usize) {
        let module = self.inventory.ends.partition_point(|end| *end <= ordinal);
        let start = module
            .checked_sub(1)
            .map_or(0, |prev| self.inventory.ends[prev]);
        (module, ordinal - start)
    }

    fn statuses(&self, directory: &Path) -> Result<Vec<Option<SweepResultStatus>>> {
        sweep_results::scan_batch_statuses_for_store(
            &self.root,
            directory,
            self.inventory.code_objects,
            0,
        )
    }

    fn summarize(
        &self,
        statuses: &[Option<SweepResultStatus>],
        processed_this_call: Option<usize>,
    ) -> Progress {
        let code_object_count = self.inventory.code_objects;
        let module_count = self.plan.modules.len();
        let mut value = Progress {
            binary_id: self.plan.binary_id.clone(),
            sweep_id: self.sweep_id.clone(),
            status: SweepStatus::Pending,
            module_count,
            failed_modules: self.inventory.failed_modules,
            unsupported_modules: self.inventory.unsupported_modules,
            code_object_count,
            pending: 0,
            processed_this_call,
            complete: 0,
            partial: 0,
            unsupported: 0,
            failed: 0,
        };
        for status in statuses {
            match status {
                None => value.pending += 1,
                Some(SweepResultStatus::Complete) => value.complete += 1,
                Some(SweepResultStatus::Partial) => value.partial += 1,
                Some(SweepResultStatus::Unsupported) => value.unsupported += 1,
                Some(SweepResultStatus::Failed) => value.failed += 1,
            }
        }
        let modules_valid = value.failed_modules == 0 && value.unsupported_modules == 0;
        value.status = match value.pending {
            0 if value.complete == code_object_count && modules_valid => SweepStatus::Complete,
            0 if value.failed == code_object_count
                && (modules_valid || value.failed_modules == module_count) =>
            {
                SweepStatus::Failed
            }
            0 if value.unsupported == code_object_count
                && (modules_valid || value.unsupported_modules == module_count) =>
            {
                SweepStatus::Unsupported
            }
            0 => SweepStatus::Partial,
            pending if pending == code_object_count => SweepStatus::Pending,
            _ => SweepStatus::InProgress,
        };
        value
    }
}

fn page_end(count: usize, offset: usize, limit: usize, max_limit: usize) -> Result<usize> {
    ensure!(
        offset <= count && (1..=max_limit).contains(&limit),
        "invalid Python sweep page range"
    );
    Ok((offset + limit).min(count))
}

fn plans_directory(root: &Path, binary_id: &str, create: bool) -> Result<PathBuf> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    checked_directory(&directory, "pyc-sweeps", create)
}

fn read_checked<T: DeserializeOwned>(root: &Path, path: &Path, limit: u64) -> Result<T> {
    let input = checked_file(path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, path, &input)?;
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "Python sweep metadata exceeds its size limit"
    );
    Ok(serde_json::from_slice(&bytes)?)
}
