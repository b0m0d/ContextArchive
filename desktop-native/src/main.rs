#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::cell::{Cell, RefCell};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Stdio};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use slint::{Model, ModelRc, SharedString, VecModel, Weak};

mod graph_view;
mod i18n;
mod platform_ui;
mod queue_tree;
mod single_instance;
use queue_tree::{QueueItem, QueueTree, ID_PREFIX};
use platform_ui::{clean_path, path_key};

slint::include_modules!();

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
fn hide_console(command: &mut Command) {
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_command: &mut Command) {}

// ========================================================================== //
// Engine adapter                                                             //
// ========================================================================== //

#[derive(Debug, Clone)]
struct Engine {
    path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GraphUse { chain: String, #[serde(default)] chunks: u64, #[serde(default)] bytes: u64 }

fn graph_summary(graphs: &[GraphUse]) -> String {
    let mut graphs: Vec<_> = graphs.iter().filter(|g| g.chunks > 0).collect();
    graphs.sort_by_key(|g| std::cmp::Reverse(g.bytes));
    if graphs.is_empty() { return i18n::tr("引擎未报告已用计算图"); }
    graphs.iter().map(|g| graph_view::describe(&g.chain, g.chunks, &format_bytes(g.bytes)))
        .collect::<Vec<_>>().join("\n\n")
}

fn graph_ports_label(ports: &[String]) -> (String, i32) {
    let mapped: Vec<String> = ports
        .iter()
        .map(|port| match port.as_str() {
            "in" => i18n::tr("输入"),
            "out" => i18n::tr("输出"),
            other => other.to_string(),
        })
        .collect();
    let terminal = ports.len() == 1 && (ports[0] == "in" || ports[0] == "out");
    let label = if terminal { mapped[0].clone() } else { mapped.join(" + ") };
    (label, if terminal { 2 } else { 0 })
}

fn graph_chip_pixel_width(label: &str, detail: &str) -> i32 {
    let text_width = |text: &str, cjk: f32, ascii: f32| -> f32 {
        text.chars().map(|ch| if ch.is_ascii() { ascii } else { cjk }).sum()
    };
    let mut width = 16.0 + text_width(label, 11.8, 6.8);
    if !detail.is_empty() {
        width += 4.0 + text_width(detail, 9.8, 5.9);
    }
    (width.ceil() as i32 + 8).clamp(32, 340)
}

fn graph_token(label: String, detail: String, tone: i32) -> GraphToken {
    let chipwidth = graph_chip_pixel_width(&label, &detail);
    GraphToken {
        label: label.into(),
        detail: detail.into(),
        tone,
        chipwidth,
    }
}

fn graph_step_row(index: usize, step: &graph_view::ParsedStep) -> GraphStepRow {
    let (kind, kind_tone) = if step.join {
        (i18n::tr("合流"), 2)
    } else if step.split {
        (i18n::tr("拆流"), 0)
    } else {
        (i18n::tr("编码"), 1)
    };
    let (source, source_tone) = graph_ports_label(&step.sources);
    let (target, target_tone) = graph_ports_label(&step.targets);
    let ops: Vec<GraphToken> = step
        .ops
        .iter()
        .map(|op| graph_token(op.name.clone(), op.detail.clone(), 1))
        .collect();
    GraphStepRow {
        index: format!("{index:02}").into(),
        kind: kind.into(),
        kind_tone,
        source: graph_token(source, String::new(), source_tone),
        ops: ModelRc::new(VecModel::from(ops)),
        target: graph_token(target, String::new(), target_tone),
    }
}

fn graph_nodes_label(count: usize) -> String {
    if count == 1 {
        i18n::tr("1 个节点")
    } else {
        i18n::tf("{count} 个节点", &[("count", count.to_string())])
    }
}

fn graph_stages_label(count: usize) -> String {
    if count == 1 {
        i18n::tr("1 个阶段")
    } else {
        i18n::tf("{count} 个阶段", &[("count", count.to_string())])
    }
}

fn graph_chunks_label(count: u64) -> String {
    if count == 1 {
        i18n::tr("1 块")
    } else {
        i18n::tf("{count} 块", &[("count", count.to_string())])
    }
}

fn graph_chain_row(
    parsed: &graph_view::ParsedChain,
    chunks: Option<u64>,
    payload: Option<String>,
    raw_block: Option<&str>,
) -> GraphChainRow {
    let chunks_text = chunks.map(graph_chunks_label).unwrap_or_default();
    let payload_text = payload
        .map(|bytes| i18n::tf("载荷 {bytes}", &[("bytes", bytes)]))
        .unwrap_or_default();
    match parsed.kind {
        graph_view::ChainKind::Dag => GraphChainRow {
            kind: 0,
            title: "DAG v1".into(),
            summary: parsed
                .node_count
                .map(graph_nodes_label)
                .unwrap_or_default()
                .into(),
            chunks: chunks_text.into(),
            payload: payload_text.into(),
            steps: ModelRc::new(VecModel::from(
                parsed
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(index, step)| graph_step_row(index + 1, step))
                    .collect::<Vec<_>>(),
            )),
            raw: SharedString::default(),
        },
        graph_view::ChainKind::Linear => GraphChainRow {
            kind: 0,
            title: i18n::tr("直连编码链").into(),
            summary: parsed
                .node_count
                .map(graph_stages_label)
                .unwrap_or_default()
                .into(),
            chunks: chunks_text.into(),
            payload: payload_text.into(),
            steps: ModelRc::new(VecModel::from(
                parsed
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(index, step)| graph_step_row(index + 1, step))
                    .collect::<Vec<_>>(),
            )),
            raw: SharedString::default(),
        },
        graph_view::ChainKind::Unparsed => {
            let raw_text = raw_block.unwrap_or(&parsed.raw).to_string();
            let is_dag = raw_text.contains("dag.v1") || raw_text.contains("DAG");
            GraphChainRow {
                kind: 1,
                title: if is_dag {
                    i18n::tr("无法展开该 DAG")
                } else {
                    i18n::tr("原始计算图描述")
                }
                .into(),
                summary: if is_dag { i18n::tr("未知或无效描述") } else { String::new() }.into(),
                chunks: chunks_text.into(),
                payload: payload_text.into(),
                steps: ModelRc::new(VecModel::from(Vec::<GraphStepRow>::new())),
                raw: raw_text.into(),
            }
        }
    }
}

/// Build the visual chain cards for a task/archive/result. Raw measurement
/// data is preferred; older history entries are parsed from their saved text
/// so they get the same cards without recomputing the archive.
fn build_graph_chains(graph_uses: &[GraphUse], legacy: &str) -> Vec<GraphChainRow> {
    let mut uses: Vec<&GraphUse> = graph_uses.iter().filter(|graph| graph.chunks > 0).collect();
    if !uses.is_empty() {
        uses.sort_by_key(|graph| std::cmp::Reverse(graph.bytes));
        return uses
            .into_iter()
            .map(|graph| {
                graph_chain_row(
                    &graph_view::parse_chain(&graph.chain),
                    Some(graph.chunks),
                    Some(format_bytes(graph.bytes)),
                    None,
                )
            })
            .collect();
    }
    if graph_uses.is_empty() && !legacy.trim().is_empty() {
        return graph_view::parse_legacy_graphs(legacy)
            .into_iter()
            .map(|item| {
                let raw_block = item.raw_block.clone();
                graph_chain_row(&item.chain, item.chunks, item.payload, Some(&raw_block))
            })
            .collect();
    }
    Vec::new()
}

fn set_graph_modal(ui: &MainWindow, graph_uses: &[GraphUse], legacy: &str) {
    let chains = build_graph_chains(graph_uses, legacy);
    let raw = if graph_uses.iter().any(|graph| graph.chunks > 0) {
        graph_summary(graph_uses)
    } else {
        legacy.to_string()
    };
    ui.set_shown_graphs(SharedString::from(raw));
    ui.set_graph_chains(ModelRc::new(VecModel::from(chains)));
    ui.set_graph_open(true);
}

impl LiveJob {
    // V9 counters describe one pass, not a whole job. Layout trials may
    // restart at byte zero. Reserve the final range for verified publication.
    fn advance_progress(&mut self) {
        if self.requested { return; }
        let ratio = if self.total_bytes > 0 {
            self.processed_bytes as f64 / self.total_bytes as f64
        } else if self.files_total > 0 {
            self.files_done as f64 / self.files_total as f64
        } else { 0.0 }.clamp(0.0, 1.0) as f32;
        let estimate = match self.stage.as_str() {
            "compress" => 0.60 * ratio,
            "optimize" => 0.60 + 0.35 * ratio,
            "finalize" => 0.96,
            "done" => 0.99,
            _ => return,
        };
        self.display_fraction = self.display_fraction.max(estimate);
    }
}

#[derive(Default)]
struct LiveJob {
    stdin: Option<ChildStdin>,
    requested: bool,
    processed_bytes: u64,
    total_bytes: u64,
    files_done: u64,
    files_total: u64,
    stage: String,
    current: String,
    display_fraction: f32,
}

#[derive(Debug, Clone, Deserialize)]
struct CompressReport {
    #[serde(default)]
    raw_bytes: u64,
    #[serde(default)]
    archive_bytes: u64,
    #[serde(default)]
    files: u64,
    #[serde(default)]
    chunks: u64,
    #[serde(default)]
    elapsed_ms: f64,
    #[serde(default)] graphs: Vec<GraphUse>,
}

#[derive(Debug, Clone, Deserialize)]
struct ArchiveInfo {
    #[serde(default)] solid_groups: Vec<SolidGroupInfo>,
    #[serde(default)] container_recipes: Vec<ContainerRecipeInfo>,
    #[serde(default)] graphs: Vec<GraphUse>,
    #[serde(default)]
    version: u32,
    #[serde(default)]
    entries: u64,
    #[serde(default)]
    files: u64,
    #[serde(default)]
    raw_bytes: u64,
    #[serde(default)]
    archive_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct SolidGroupInfo {
    #[serde(default)] members: Vec<String>,
    #[serde(default)] raw_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ContainerRecipeInfo {
    path: String,
    #[serde(default)] physical_raw_bytes: u64,
    #[serde(default)] slices: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ListEntry {
    #[serde(default)]
    path: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ListReport {
    #[serde(default)]
    entries: Vec<ListEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct TestReport {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    checksum: bool,
    #[serde(default)]
    chunks: u64,
    #[serde(default)]
    files: u64,
    #[serde(default)]
    raw_bytes: u64,
}

impl Engine {
    fn locate(cli: Option<PathBuf>) -> Option<Engine> {
        let executable = env::current_exe().ok();
        platform_ui::locate_engine(cli, executable.as_deref().and_then(Path::parent))
            .map(|path| Self { path })
    }

    fn run_bytes(&self, args: &[String]) -> Result<Vec<u8>, String> {
        let mut command = Command::new(&self.path);
        command.args(args).stdin(std::process::Stdio::null());
        hide_console(&mut command);
        let output = command
            .output()
            .map_err(|error| i18n::tf("无法启动压缩引擎：{error}", &[("error", error.to_string())]))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let message = last_meaningful_line(&stderr)
                .or_else(|| last_meaningful_line(&stdout))
                .unwrap_or_else(|| {
                    i18n::tf(
                        "引擎退出码 {code}",
                        &[("code", output.status.code().unwrap_or(-1).to_string())],
                    )
                });
            return Err(message);
        }
        Ok(output.stdout)
    }

    fn run_json<T: for<'de> Deserialize<'de>>(&self, args: &[String]) -> Result<T, String> {
        let bytes = self.run_bytes(args)?;
        let text = String::from_utf8_lossy(&bytes);
        serde_json::from_str(text.trim()).map_err(|error| {
            let preview: String = text.chars().take(160).collect();
            i18n::tf(
                "无法解析引擎返回：{error}（{preview}）",
                &[("error", error.to_string()), ("preview", preview)],
            )
        })
    }

    fn compress_args(
        &self,
        inputs: &[PathBuf],
        output: &Path,
        settings: &CompressionSettings,
    ) -> Vec<String> {
        let mode = PRESET_MODES[normalize_preset(settings.preset)];
        let mut args: Vec<String> = vec!["compress".into()];
        for input in inputs {
            args.push(input.to_string_lossy().into_owned());
        }
        args.extend([
            "-o".into(),
            output.to_string_lossy().into_owned(),
            "--mode".into(), mode.into(),
            "--routes".into(), "unified".into(),
            "--mature-backend".into(),
            "--archive-budget".into(), "auto".into(),
            "--decode-tolerance-bp".into(), if settings.strict_size { "0" } else { "100" }.into(),
            "--threads".into(), thread_argument(settings.threads),
        ]);
        if settings.frame_mib > 0 {
            args.extend(["-C".into(), format!("{}M", settings.frame_mib)]);
        }
        match settings.solid_kib {
            -1 => args.extend(["--solid".into(), "0".into(), "--no-auto-layout".into()]),
            1.. => args.extend(["--solid".into(), format!("{}K", settings.solid_kib)]),
            _ => {}
        }
        if settings.solid_kib != -1 && settings.solid_group_mib > 0 {
            args.extend(["--solid-group-size".into(), format!("{}M", settings.solid_group_mib)]);
        }
        if platform_ui::HARD_MEMORY_LIMIT && settings.memory_mib > 0 {
            args.extend(["--memory".into(), format!("{}M", settings.memory_mib)]);
        }
        if settings.max_seconds > 0 {
            args.extend(["--max-ms".into(), (u64::from(settings.max_seconds) * 1000).to_string()]);
        }
        if settings.overwrite {
            args.push("--force".into());
        }
        args.push("--progress-jsonl".into());
        // Frozen RC1 implements cooperative cancellation only on Windows.
        // Sending the flag on Unix would fail every compression invocation.
        if platform_ui::COOPERATIVE_CANCEL { args.push("--compress-cancel-on-stdin".into()); }
        args
    }

    fn compress(&self, inputs: &[PathBuf], output: &Path, settings: &CompressionSettings,
                live: &Arc<Mutex<LiveJob>>) -> Result<CompressReport, String> {
        let mut command = Command::new(&self.path);
        command.args(self.compress_args(inputs, output, settings))
            .stdin(if platform_ui::COOPERATIVE_CANCEL { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        hide_console(&mut command);
        let mut child = command
            .spawn()
            .map_err(|e| i18n::tf("引擎启动失败：{error}", &[("error", e.to_string())]))?;
        {
            let mut job = live.lock().unwrap();
            job.stdin = child.stdin.take();
            if job.requested { if let Some(pipe) = &mut job.stdin { let _ = pipe.write_all(b"cancel\n"); } }
        }
        let mut stderr = child.stderr.take().unwrap();
        let err_reader = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        let mut final_report = None;
        let mut parse_error = None;
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = match line { Ok(line) => line, Err(e) => { parse_error = Some(e.to_string()); break } };
            match serde_json::from_str::<serde_json::Value>(&line) {
                Ok(v) => match v["event"].as_str() {
                    Some("progress") => {
                        let done = v["processed_bytes"].as_u64().unwrap_or(0);
                        let total = v["total_bytes"].as_u64().unwrap_or(0);
                        let mut job = live.lock().unwrap();
                        job.processed_bytes = done;
                        job.total_bytes = total;
                        job.files_done = v["files_done"].as_u64().unwrap_or(0);
                        job.files_total = v["files_total"].as_u64().unwrap_or(0);
                        job.stage = v["stage"].as_str().unwrap_or("").to_string();
                        job.current = v["current"].as_str().unwrap_or("").to_string();
                        job.advance_progress();
                    }
                    Some("result") => match serde_json::from_value(v) {
                        Ok(report) => final_report = Some(report), Err(e) => parse_error = Some(e.to_string())
                    },
                    _ => (),
                },
                Err(e) => parse_error = Some(e.to_string()),
            }
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        live.lock().unwrap().stdin = None;
        let stderr = err_reader.join().unwrap_or_default();
        if !status.success() {
            return Err(last_meaningful_line(&stderr)
                .unwrap_or_else(|| i18n::tf("引擎退出：{status}", &[("status", status.to_string())])));
        }
        final_report.ok_or_else(|| parse_error.unwrap_or_else(|| i18n::tr("引擎未返回完整结果")))
    }

    fn info(&self, archive: &Path) -> Result<ArchiveInfo, String> {
        self.run_json(&[
            "info".into(),
            archive.to_string_lossy().into_owned(),
            "--json".into(),
        ])
    }

    fn list(&self, archive: &Path) -> Result<ListReport, String> {
        self.run_json(&[
            "list".into(),
            archive.to_string_lossy().into_owned(),
            "--json".into(),
        ])
    }

    fn test(&self, archive: &Path) -> Result<TestReport, String> {
        self.run_json(&[
            "test".into(),
            archive.to_string_lossy().into_owned(),
            "--json".into(),
        ])
    }

    fn decompress(&self, archive: &Path, out: &Path, force: bool, threads: i32, member: Option<&str>) -> Result<(), String> {
        let mut args = vec![
            "decompress".into(),
            archive.to_string_lossy().into_owned(),
            "-o".into(),
            out.to_string_lossy().into_owned(),
            "--json".into(),
        ];
        args.extend(["--threads".into(), thread_argument(threads)]);
        if let Some(member) = member { args.extend(["--entry".into(), member.into()]); }
        if force {
            args.push("--force".into());
        }
        let _: serde_json::Value = self.run_json(&args)?;
        Ok(())
    }

    fn cat(&self, archive: &Path, entry: &str, max_bytes: usize) -> Result<String, String> {
        let args = vec![
            "cat".into(),
            archive.to_string_lossy().into_owned(),
            "--entry".into(),
            entry.to_string(),
            "--max-bytes".into(),
            max_bytes.to_string(),
        ];
        let bytes = self.run_bytes(&args)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn last_meaningful_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .next_back()
        .map(|line| line.trim_start_matches("错误:").trim_start_matches("错误：").trim().to_string())
}

// ========================================================================== //
// State and helpers                                                          //
// ========================================================================== //

// Keep the historical integer IDs for saved preferences: 0 balanced, 1 fast,
// 2 high. Older "extreme" (3) migrates to high; "store" (4) to balanced.
const PRESET_NAMES: [&str; 3] = ["平衡", "快速", "高压缩"];
const PRESET_MODES: [&str; 3] = ["balanced", "fast", "extreme"];
const MEMORY_OPTIONS: [u32; 6] = [0, 512, 1024, 2048, 4096, 8192];
const TIME_OPTIONS: [u32; 6] = [0, 60, 180, 300, 480, 600];
const FRAME_OPTIONS: [u32; 6] = [0, 1, 4, 8, 16, 32];
const SOLID_OPTIONS: [i32; 5] = [0, -1, 64, 256, 1024];
const GROUP_OPTIONS: [u32; 5] = [0, 4, 8, 16, 32];
fn normalized_solid(value: i32) -> i32 {
    if SOLID_OPTIONS.contains(&value) { value } else { 0 }
}
fn normalize_preset(value: usize) -> usize {
    match value { 0 | 1 | 2 => value, 3 => 2, _ => 0 }
}
fn normalized_choice(value: u32, choices: &[u32]) -> u32 {
    if choices.contains(&value) { value } else { 0 }
}
fn thread_argument(threads: i32) -> String {
    if threads == 0 { "auto".into() } else { threads.clamp(1, 32).to_string() }
}
const CHUNK_OPTIONS: [&str; 4] = ["1M", "2M", "4M", "8M"];
const HISTORY_LIMIT_OPTIONS: [usize; 3] = [50, 100, 200];
const START_MODE_OPTIONS: [&str; 2] = ["last", "home"];
/// Folder sizes are measured in the background. Cached values are reused for a
/// short window while the next listing starts a refresh scan.
const FOLDER_SIZE_TTL: Duration = Duration::from_secs(30);
const FOLDER_SIZE_WORKERS: usize = 3;
const FOLDER_SIZE_CACHE_LIMIT: usize = 2048;

#[derive(Debug, Clone)]
struct CompressionSettings {
    preset: usize,
    level: i32,
    chunk: usize,
    threads: i32,
    memory_mib: u32,
    max_seconds: u32,
    frame_mib: u32,
    solid_kib: i32,
    solid_group_mib: u32,
    strict_size: bool,
    dedup: bool,
    overwrite: bool,
}

impl Default for CompressionSettings {
    fn default() -> Self {
        Self {
            preset: 0,
            level: 6,
            chunk: 0,
            threads: 0,
            memory_mib: 0,
            max_seconds: 0,
            frame_mib: 0,
            solid_kib: 0,
            solid_group_mib: 0,
            strict_size: true,
            dedup: false,
            overwrite: false,
        }
    }
}

impl CompressionSettings {
    fn from_draft(draft: DraftSettings) -> Self {
        Self {
            preset: normalize_preset(draft.preset.max(0) as usize),
            level: draft.level.clamp(1, 9),
            chunk: draft.chunk.clamp(0, CHUNK_OPTIONS.len() as i32 - 1) as usize,
            threads: draft.threads.clamp(0, 32),
            memory_mib: if platform_ui::HARD_MEMORY_LIMIT { normalized_choice(draft.memory_mib.max(0) as u32, &MEMORY_OPTIONS) } else { 0 },
            max_seconds: normalized_choice(draft.max_seconds.max(0) as u32, &TIME_OPTIONS),
            frame_mib: normalized_choice(draft.frame_mib.max(0) as u32, &FRAME_OPTIONS),
            solid_kib: normalized_solid(draft.solid_kib),
            solid_group_mib: normalized_choice(draft.solid_group_mib.max(0) as u32, &GROUP_OPTIONS),
            strict_size: draft.strict_size,
            dedup: draft.dedup,
            overwrite: draft.overwrite,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Preferences {
    language: String,
    theme: String,
    start_mode: String,
    last_dir: String,
    history_limit: usize,
    preset: usize,
    level: i32,
    chunk: usize,
    threads: i32,
    memory_mib: u32,
    max_seconds: u32,
    frame_mib: u32,
    solid_kib: i32,
    solid_group_mib: u32,
    strict_size: bool,
    dedup: bool,
    overwrite: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        let compression = CompressionSettings::default();
        Self {
            language: "zh".into(),
            theme: "light".into(),
            start_mode: "last".into(),
            last_dir: String::new(),
            history_limit: 100,
            preset: compression.preset,
            level: compression.level,
            chunk: compression.chunk,
            threads: compression.threads,
            memory_mib: compression.memory_mib,
            max_seconds: compression.max_seconds,
            frame_mib: compression.frame_mib,
            solid_kib: compression.solid_kib,
            solid_group_mib: compression.solid_group_mib,
            strict_size: compression.strict_size,
            dedup: compression.dedup,
            overwrite: compression.overwrite,
        }
    }
}

fn normalized_history_limit(value: usize) -> usize {
    HISTORY_LIMIT_OPTIONS
        .iter()
        .copied()
        .find(|option| *option >= value)
        .unwrap_or(*HISTORY_LIMIT_OPTIONS.last().unwrap())
}

impl Preferences {
    fn compression(&self) -> CompressionSettings {
        CompressionSettings {
            preset: normalize_preset(self.preset),
            level: self.level.clamp(1, 9),
            chunk: self.chunk.min(CHUNK_OPTIONS.len() - 1),
            threads: self.threads.clamp(0, 32),
            memory_mib: if platform_ui::HARD_MEMORY_LIMIT { normalized_choice(self.memory_mib, &MEMORY_OPTIONS) } else { 0 },
            max_seconds: normalized_choice(self.max_seconds, &TIME_OPTIONS),
            frame_mib: normalized_choice(self.frame_mib, &FRAME_OPTIONS),
            solid_kib: normalized_solid(self.solid_kib),
            solid_group_mib: normalized_choice(self.solid_group_mib, &GROUP_OPTIONS),
            strict_size: self.strict_size,
            dedup: self.dedup,
            overwrite: self.overwrite,
        }
    }

    fn sync_compression(&mut self, settings: &CompressionSettings) {
        self.preset = normalize_preset(settings.preset);
        self.level = settings.level.clamp(1, 9);
        self.chunk = settings.chunk.min(CHUNK_OPTIONS.len() - 1);
        self.threads = settings.threads.clamp(0, 32);
        self.memory_mib = if platform_ui::HARD_MEMORY_LIMIT { normalized_choice(settings.memory_mib, &MEMORY_OPTIONS) } else { 0 };
        self.max_seconds = normalized_choice(settings.max_seconds, &TIME_OPTIONS);
        self.frame_mib = normalized_choice(settings.frame_mib, &FRAME_OPTIONS);
        self.solid_kib = normalized_solid(settings.solid_kib);
        self.solid_group_mib = normalized_choice(settings.solid_group_mib, &GROUP_OPTIONS);
        self.strict_size = settings.strict_size;
        self.dedup = settings.dedup;
        self.overwrite = settings.overwrite;
    }

    fn normalize(&mut self) {
        self.language = i18n::find_locale(&self.language)
            .map(i18n::locale_code)
            .unwrap_or("zh")
            .to_string();
        if self.start_mode != "home" {
            self.start_mode = "last".into();
        }
        if self.theme != "dark" {
            self.theme = "light".into();
        }
        self.history_limit = normalized_history_limit(self.history_limit);
        let compression = self.compression();
        self.sync_compression(&compression);
    }

    fn resolve_start(&self) -> PathBuf {
        if self.start_mode == "home" {
            if let Some(home) = platform_ui::home_dir() {
                if home.is_dir() {
                    return clean_path(&home);
                }
            }
            return default_start_directory();
        }
        if !self.last_dir.is_empty() {
            let last = PathBuf::from(&self.last_dir);
            if last.is_dir() {
                return clean_path(&last);
            }
        }
        default_start_directory()
    }
}

fn preferences_path() -> Option<PathBuf> { platform_ui::data_file(true) }

fn load_preferences() -> Preferences {
    let Some(path) = preferences_path() else {
        return Preferences::default();
    };
    let mut preferences = fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Preferences>(&text).ok())
        .unwrap_or_default();
    preferences.normalize();
    preferences
}

fn save_preferences(preferences: &Preferences) -> Result<(), String> {
    let path = preferences_path().ok_or_else(|| i18n::tr("无法确定设置文件路径"))?;
    let text = serde_json::to_string_pretty(preferences).map_err(|error| error.to_string())?;
    platform_ui::write_atomic(&path, text.as_bytes()).map_err(|error| error.to_string())
}

fn save_preferences_notice(state: &mut AppState) {
    if let Err(error) = save_preferences(&state.preferences) {
        toast_state(state, i18n::tf("本次设置已应用，但未保存到磁盘：{error}", &[("error", error)]), true);
    }
}

struct DraftSettings {
    preset: i32,
    level: i32,
    chunk: i32,
    threads: i32,
    memory_mib: i32,
    max_seconds: i32,
    frame_mib: i32,
    solid_kib: i32,
    solid_group_mib: i32,
    strict_size: bool,
    dedup: bool,
    overwrite: bool,
    output: String,
    start_mode: i32,
    history_limit: i32,
}

#[derive(Debug, Clone)]
struct Drive {
    path: String,
    name: String,
}

#[derive(Debug, Clone)]
struct QuickLink {
    label: String,
    path: String,
    kind: i32,
}

#[derive(Debug, Clone)]
struct FsEntry {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
}

#[derive(Debug, Clone)]
struct ArchiveEntryItem {
    path: String,
    name: String,
    is_dir: bool,
    size: u64,
}

#[derive(Debug, Clone)]
struct FolderSizeEntry {
    /// `None` means the folder itself could not be read (permission or it
    /// disappeared); empty folders are `Some(0)`.
    size: Option<u64>,
    fetched_at: Instant,
}

struct FolderSizeUpdate {
    generation: u64,
    key: String,
    size: Option<u64>,
}

#[derive(Debug, Clone)]
struct ResultInfo {
    name: String,
    dir: String,
    raw: String,
    archive: String,
    saving: String,
    ratio: String,
    elapsed: String,
    files: String,
    blocks: String,
    graphs: String,
    graph_uses: Vec<GraphUse>,
}

struct AppState {
    engine: Option<Engine>,
    current_dir: PathBuf,
    entries: Vec<FsEntry>,
    history: Vec<PathBuf>,
    history_index: usize,
    selected: String,
    selection_label: String,
    search_query: String,

    drives: Vec<Drive>,
    quick_links: Vec<QuickLink>,
    tree_expanded: HashSet<String>,
    tree_cache: HashMap<String, Vec<(String, String)>>,
    folder_sizes: HashMap<String, FolderSizeEntry>,
    folder_sizes_pending: HashSet<String>,
    folder_scan_revision: u64,
    folder_scan_started_revision: u64,

    queue: QueueTree,
    queue_selection: String,
    settings: CompressionSettings,
    preferences: Preferences,
    history_limit: usize,
    persist_preferences: bool,
    output_path: String,
    output_custom: bool,
    preset_label: String,

    archive_mode: bool,
    archive_path: Option<String>,
    archive_info: Option<ArchiveInfo>,
    archive_entries: Vec<ArchiveEntryItem>,
    extract_path: String,

    last_archive: Option<String>,
    last_result: Option<ResultInfo>,

    log: std::collections::VecDeque<String>,
    history_tasks: Vec<HistoryTask>,
    active_extract_plans: HashMap<u64, platform_ui::ExtractionPlan>,
    active_compress_inputs: HashMap<u64, Vec<PathBuf>>,
    history_open: bool,
    history_selected: Option<u64>,
    next_task_id: u64,
    dark: bool,
    toast: String,
    toast_error: bool,
    toast_until: Option<Instant>,
}

impl AppState {
    #[cfg(test)]
    fn new(start: PathBuf, engine: Option<Engine>, dark: bool) -> Self {
        let mut state = Self::new_with_preferences(start, engine, dark, Preferences::default());
        state.persist_preferences = false;
        state
    }

    fn new_with_preferences(
        start: PathBuf,
        engine: Option<Engine>,
        dark: bool,
        preferences: Preferences,
    ) -> Self {
        let history_tasks = load_history();
        let settings = preferences.compression();
        let preset_label = i18n::tr(PRESET_NAMES[settings.preset]);
        let history_limit = preferences.history_limit;
        let next_task_id = history_tasks
            .iter()
            .map(|task| task.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut state = Self {
            engine,
            current_dir: start.clone(),
            entries: Vec::new(),
            history: vec![start.clone()],
            history_index: 0,
            selected: String::new(),
            selection_label: i18n::tr("未选择项目"),
            search_query: String::new(),
            drives: list_drives(),
            quick_links: list_quick_access(),
            tree_expanded: HashSet::new(),
            tree_cache: HashMap::new(),
            folder_sizes: HashMap::new(),
            folder_sizes_pending: HashSet::new(),
            folder_scan_revision: 1,
            folder_scan_started_revision: 0,
            queue: QueueTree::default(),
            queue_selection: String::new(),
            settings,
            history_limit,
            preferences,
            persist_preferences: true,
            output_path: String::new(),
            output_custom: false,
            preset_label,
            archive_mode: false,
            archive_path: None,
            archive_info: None,
            archive_entries: Vec::new(),
            extract_path: String::new(),
            last_archive: None,
            last_result: None,
            log: Default::default(),
            history_tasks,
            active_extract_plans: HashMap::new(),
            active_compress_inputs: HashMap::new(),
            history_open: false,
            history_selected: None,
            next_task_id,
            dark,
            toast: String::new(),
            toast_error: false,
            toast_until: None,
        };
        state.tree_expanded.insert("pc:".into());
        let resolved = resolve_start_directory(&start);
        state.current_dir = resolved.clone();
        state.history = vec![resolved.clone()];
        state.entries = scan_directory(&resolved).unwrap_or_default();
        ensure_tree_path(&mut state, &resolved);
        prune_history(&mut state);
        state
    }
}

#[derive(Debug)]
enum JobResult {
    Compress {
        task_id: u64,
        result: Result<(CompressReport, String), String>,
    },
    Verify {
        task_id: u64,
        archive: String,
        result: Result<TestReport, String>,
    },
    Extract {
        task_id: u64,
        target: String,
        result: Result<(), String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum TaskKind {
    Compress,
    Verify,
    Extract,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum TaskStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Serialize, Deserialize)]
struct HistoryTask {
    id: u64,
    kind: TaskKind,
    name: String,
    archive: String,
    target: String,
    member: String,
    status: TaskStatus,
    started_clock: String,
    wall_seconds: Option<f64>,
    elapsed_ms: Option<f64>,
    preset: String,
    level: i32,
    chunk: String,
    threads: i32,
    dedup: bool,
    overwrite: bool,
    strict: bool,
    #[serde(default)]
    memory_mib: u32,
    #[serde(default)]
    max_seconds: u32,
    #[serde(default)]
    solid_kib: i32,
    #[serde(default)]
    solid_group_mib: u32,
    input_count: usize,
    raw_bytes: Option<u64>,
    archive_bytes: Option<u64>,
    chunks: Option<u64>,
    files: Option<u64>,
    saving: Option<String>,
    ratio: Option<String>,
    graphs: String,
    #[serde(default)]
    graph_uses: Vec<GraphUse>,
    error: String,
    read: bool,
    #[serde(skip)]
    live: Option<Arc<Mutex<LiveJob>>>,
    #[serde(skip)]
    started_at: Option<Instant>,
}

#[cfg(windows)]
fn local_clock_now() -> String {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut time: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut time) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
    )
}

#[cfg(not(windows))]
fn local_clock_now() -> String { platform_ui::local_time() }

fn format_duration(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 0.0 {
        return "—".into();
    }
    if seconds < 1.0 {
        format!("{:.0} ms", (seconds * 1000.0).round())
    } else if seconds < 60.0 {
        i18n::tf("{seconds} 秒", &[("seconds", format!("{seconds:.1}"))])
    } else {
        i18n::tf(
            "{minutes} 分 {seconds} 秒",
            &[
                ("minutes", ((seconds / 60.0) as u64).to_string()),
                ("seconds", format!("{:02}", (seconds % 60.0).round() as u64)),
            ],
        )
    }
}

fn format_eta(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 0.0 {
        return String::new();
    }
    if seconds < 1.0 {
        i18n::tr("即将完成")
    } else if seconds < 60.0 {
        i18n::tf(
            "约 {seconds} 秒",
            &[("seconds", format!("{:.0}", seconds.ceil()))],
        )
    } else if seconds < 3600.0 {
        i18n::tf(
            "约 {minutes} 分 {seconds} 秒",
            &[
                ("minutes", ((seconds / 60.0) as u64).to_string()),
                ("seconds", format!("{:02}", (seconds % 60.0).round() as u64)),
            ],
        )
    } else {
        i18n::tf(
            "约 {hours} 小时 {minutes} 分",
            &[
                ("hours", ((seconds / 3600.0) as u64).to_string()),
                ("minutes", format!("{:02}", ((seconds % 3600.0) / 60.0).round() as u64)),
            ],
        )
    }
}

fn history_store_path() -> Option<PathBuf> { platform_ui::data_file(false) }

fn save_history(state: &AppState) {
    let Some(path) = history_store_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let finished: Vec<&HistoryTask> = state
        .history_tasks
        .iter()
        .filter(|task| task.status != TaskStatus::Running)
        .take(state.history_limit)
        .collect();
    if let Ok(text) = serde_json::to_string_pretty(&finished) {
        let _ = platform_ui::write_atomic(&path, text.as_bytes());
    }
}

fn load_history() -> Vec<HistoryTask> {
    let Some(path) = history_store_path() else {
        return Vec::new();
    };
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut tasks: Vec<HistoryTask> = serde_json::from_str(&text).unwrap_or_default();
    tasks.retain(|task| task.status != TaskStatus::Running);
    tasks.truncate(*HISTORY_LIMIT_OPTIONS.last().unwrap_or(&200));
    tasks
}

fn prune_history(state: &mut AppState) {
    let limit = state.history_limit.clamp(1, 500);
    if state.history_tasks.len() > limit {
        let mut kept = Vec::with_capacity(limit);
        for task in state.history_tasks.drain(..) {
            if kept.len() >= limit && task.status != TaskStatus::Running {
                continue;
            }
            kept.push(task);
        }
        state.history_tasks = kept;
    }
    if let Some(id) = state.history_selected {
        if !state.history_tasks.iter().any(|task| task.id == id) {
            state.history_selected = None;
        }
    }
}

fn task_kind_index(kind: TaskKind) -> i32 {
    match kind {
        TaskKind::Compress => 0,
        TaskKind::Verify => 1,
        TaskKind::Extract => 2,
    }
}

fn task_kind_label(kind: TaskKind) -> &'static str {
    match kind {
        TaskKind::Compress => "压缩任务",
        TaskKind::Verify => "校验任务",
        TaskKind::Extract => "解压任务",
    }
}

fn task_is_unread(task: &HistoryTask) -> bool {
    task.status != TaskStatus::Running && !task.read
}

fn task_status_view(task: &HistoryTask) -> (String, i32) {
    match task.status {
        TaskStatus::Completed => (i18n::tr("已完成"), 1),
        TaskStatus::Failed => (i18n::tr("失败"), 2),
        TaskStatus::Cancelled => (i18n::tr("已取消"), 3),
        TaskStatus::Running => {
            let cancelling = task
                .live
                .as_ref()
                .and_then(|live| live.lock().ok().map(|job| job.requested))
                .unwrap_or(false);
            if cancelling {
                (i18n::tr("取消中"), 3)
            } else {
                (i18n::tr("进行中"), 0)
            }
        }
    }
}

fn task_progress_view(task: &HistoryTask) -> (f32, String, bool) {
    if task.status == TaskStatus::Running {
        match task.kind {
            TaskKind::Compress => {
                if let Some(live) = &task.live {
                    if let Ok(job) = live.lock() {
                        let fraction = job.display_fraction;
                        let progress_known = fraction > 0.0;
                        let detail = if job.requested {
                            i18n::tr("正在取消…")
                        } else if job.stage == "prepare_queue" {
                            i18n::tr("正在准备清单目录…")
                        } else if job.stage == "optimize" {
                            i18n::tr("正在优化压缩方案…")
                        } else if job.stage == "scan" {
                            if job.files_total > 0 {
                                i18n::tf(
                                    "正在分析文件（{done} / {total} 文件）",
                                    &[
                                        ("done", job.files_done.to_string()),
                                        ("total", job.files_total.to_string()),
                                    ],
                                )
                            } else {
                                i18n::tr("正在分析文件…")
                            }
                        } else if job.stage == "compress" {
                            let current = if job.current.is_empty() {
                                String::new()
                            } else {
                                format!(" · {}", job.current)
                            };
                            if progress_known && job.total_bytes > 0 {
                                i18n::tf(
                                    "{processed} / {total} · {files_done} / {files_total} 文件{current}",
                                    &[
                                        ("processed", format_bytes(job.processed_bytes)),
                                        ("total", format_bytes(job.total_bytes)),
                                        ("files_done", job.files_done.to_string()),
                                        ("files_total", job.files_total.to_string()),
                                        ("current", current.clone()),
                                    ],
                                )
                            } else if !job.current.is_empty() {
                                i18n::tf("正在压缩{current}", &[("current", current.clone())])
                            } else {
                                i18n::tr("正在启动压缩…")
                            }
                        } else if job.stage == "finalize" || job.stage == "done" {
                            i18n::tr("正在封装归档…")
                        } else if job.files_total > 0 && !job.current.is_empty() {
                            i18n::tf(
                                "正在处理 {current} · {done} / {total} 文件",
                                &[
                                    ("current", job.current.clone()),
                                    ("done", job.files_done.to_string()),
                                    ("total", job.files_total.to_string()),
                                ],
                            )
                        } else {
                            i18n::tr("正在准备…")
                        };
                        return (fraction, detail, true);
                    }
                }
                (0.0, i18n::tr("正在准备…"), true)
            }
            TaskKind::Verify => (0.0, i18n::tr("正在校验归档完整性…"), false),
            TaskKind::Extract => (0.0, i18n::tr("正在解压归档…"), false),
        }
    } else {
        (if task.status == TaskStatus::Completed { 1.0 } else { 0.0 }, String::new(), true)
    }
}

fn task_eta_view(task: &HistoryTask) -> String {
    if task.status != TaskStatus::Running || task.kind != TaskKind::Compress {
        return String::new();
    }
    let Some(live) = &task.live else {
        return String::new();
    };
    let Ok(job) = live.lock() else {
        return String::new();
    };
    if job.requested {
        return i18n::tr("正在取消…");
    }
    let fraction = job.display_fraction as f64;
    if fraction == 0.0 { return String::new(); }
    if job.stage == "done" {
        return i18n::tr("即将完成");
    }
    let elapsed = task
        .started_at
        .map(|start| start.elapsed().as_secs_f64())
        .unwrap_or(0.0);
    if elapsed < 0.4 {
        return String::new();
    }
    format_eta((elapsed * (1.0 - fraction) / fraction).max(1.0))
}

/// Right-aligned percentage for the running-task progress panel. Unknown
/// progress (analysis phase, verify/extract) shows an em dash rather than a
/// misleading 0%.
fn task_percent_view(progress: f32, known: bool) -> String {
    if known {
        format!("{:.0}%", (progress * 100.0).clamp(0.0, 100.0))
    } else {
        "—".into()
    }
}

fn task_duration_view(task: &HistoryTask) -> String {
    if task.status == TaskStatus::Running {
        return task
            .started_at
            .map(|start| {
                i18n::tf(
                    "已用时 {duration}",
                    &[("duration", format_duration(start.elapsed().as_secs_f64()))],
                )
            })
            .unwrap_or_else(|| "—".into());
    }
    if task.kind == TaskKind::Compress {
        if let Some(ms) = task.elapsed_ms {
            return format_ms(ms);
        }
    }
    if let Some(seconds) = task.wall_seconds {
        format_duration(seconds)
    } else if let Some(ms) = task.elapsed_ms {
        format_ms(ms)
    } else {
        "—".into()
    }
}

fn task_reveal_path(task: &HistoryTask) -> PathBuf {
    match task.kind {
        TaskKind::Extract if !task.target.is_empty() => PathBuf::from(&task.target),
        _ => PathBuf::from(&task.archive),
    }
}

fn task_can_open(task: &HistoryTask) -> bool {
    !(task.kind == TaskKind::Compress && task.status == TaskStatus::Running)
        && !task.archive.is_empty()
        && Path::new(&task.archive).is_file()
}

fn task_can_reveal(task: &HistoryTask) -> bool {
    let path = task_reveal_path(task);
    path.exists() || path.parent().is_some_and(|parent| parent.is_dir())
}

fn task_can_cancel(task: &HistoryTask) -> bool {
    platform_ui::COOPERATIVE_CANCEL && task.kind == TaskKind::Compress
        && task.status == TaskStatus::Running
        && task
            .live
            .as_ref()
            .and_then(|live| live.lock().ok().map(|job| !job.requested))
            .unwrap_or(false)
}

/// Graphs are stored as raw measurements so switching the display language
/// re-renders older tasks too. Tasks written before this field existed only
/// carry the pre-rendered `graphs` text and keep using it as a fallback.
fn task_graphs_text(task: &HistoryTask) -> String {
    if task.graph_uses.is_empty() {
        task.graphs.clone()
    } else {
        graph_summary(&task.graph_uses)
    }
}

fn task_has_graph(task: &HistoryTask) -> bool {
    !task.graph_uses.is_empty() || !task.graphs.trim().is_empty()
}

fn task_finish(task: &mut HistoryTask, now: Instant, viewing: bool) {
    task.wall_seconds = task
        .started_at
        .map(|start| now.duration_since(start).as_secs_f64());
    task.live = None;
    task.read = viewing;
}

fn history_settings(task: &HistoryTask) -> String {
    if task.kind != TaskKind::Compress {
        return String::new();
    }
    if task.level == 0 {
        let auto = i18n::tr("自动");
        return i18n::tf(
            "档位  {preset} · 线程 {threads} · 内存 {memory} · 时限 {time}\n分块 {frame} · 固实 {solid} · 组 {group} · 体积容许 {tolerance} · 覆盖 {overwrite}",
            &[
                ("preset", i18n::tr(&task.preset)),
                ("threads", if task.threads == 0 { auto.clone() } else { task.threads.to_string() }),
                ("memory", if task.memory_mib == 0 { auto.clone() } else { format!("{} MiB", task.memory_mib) }),
                ("time", if task.max_seconds == 0 { auto } else { format!("{} s", task.max_seconds) }),
                ("frame", i18n::tr(&task.chunk)),
                ("solid", match task.solid_kib {
                    -1 => i18n::tr("关闭"),
                    0 => i18n::tr("自动"),
                    value => format!("{} KiB", value),
                }),
                ("group", if task.solid_group_mib == 0 { i18n::tr("自动") } else { format!("{} MiB", task.solid_group_mib) }),
                ("tolerance", if task.strict { "0%".into() } else { "1%".into() }),
                ("overwrite", i18n::tr(if task.overwrite { "开" } else { "关" })),
            ],
        );
    }
    i18n::tf(
        "方案  {preset} · 等级 {level} · 分块 {chunk} · 线程 {threads}\n选项  跨文件去重 {dedup} · 覆盖已有归档 {overwrite} · 严格体积 {strict}",
        &[
            ("preset", i18n::tr(&task.preset)),
            ("level", task.level.to_string()),
            ("chunk", task.chunk.clone()),
            ("threads", task.threads.to_string()),
            ("dedup", if task.dedup { i18n::tr("开") } else { i18n::tr("关") }),
            ("overwrite", if task.overwrite { i18n::tr("开") } else { i18n::tr("关") }),
            ("strict", if task.strict { i18n::tr("开") } else { i18n::tr("关") }),
        ],
    )
}

fn saving_label(raw: u64, archive_bytes: u64) -> String {
    if raw == 0 {
        return "—".into();
    }
    let value = 100.0 - (archive_bytes as f64 / raw as f64) * 100.0;
    if value.abs() < 0.005 {
        "0.0%".into()
    } else if value.abs() < 0.1 {
        format!("{value:.2}%")
    } else {
        format!("{value:.1}%")
    }
}

fn ratio_label(raw: u64, archive_bytes: u64) -> String {
    if raw == 0 {
        "—".into()
    } else {
        format!("{:.1}%", archive_bytes as f64 / raw as f64 * 100.0)
    }
}

fn wrap_detail(text: &str, width: usize) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.chars().count() <= width {
            lines.push(line.to_string());
            continue;
        }
        let mut current = String::new();
        let mut count = 0usize;
        for ch in line.chars() {
            current.push(ch);
            count += 1;
            if count >= width {
                let break_at = current
                    .rfind(|c: char| matches!(c, '\\' | '/' | ' ' | '·' | '→'))
                    .filter(|pos| *pos >= current.len() / 2);
                if let Some(pos) = break_at {
                    // Advance past the matched break character itself. Using the
                    // just-pushed char's length here can land inside a multi-byte
                    // character (e.g. a 2-byte '·' followed by a 3-byte CJK char).
                    let break_len = current[pos..]
                        .chars()
                        .next()
                        .map(char::len_utf8)
                        .unwrap_or(1);
                    let (head, tail) = current.split_at(pos + break_len);
                    lines.push(head.trim_end().to_string());
                    current = tail.trim_start().to_string();
                } else {
                    lines.push(std::mem::take(&mut current));
                }
                count = current.chars().count();
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    lines.join("\n")
}

fn history_stats(task: &HistoryTask) -> String {
    match task.kind {
        TaskKind::Compress if task.status == TaskStatus::Completed => i18n::tf(
            "原始大小  {raw}\n归档大小  {archive}\n节省空间  {saving}\n归档占比  {ratio}\n数据块    {chunks}\n文件数    {files}\n压缩用时  {elapsed}",
            &[
                ("raw", format_bytes(task.raw_bytes.unwrap_or(0))),
                ("archive", format_bytes(task.archive_bytes.unwrap_or(0))),
                ("saving", task.saving.clone().unwrap_or_else(|| "—".into())),
                ("ratio", task.ratio.clone().unwrap_or_else(|| "—".into())),
                ("chunks", task.chunks.unwrap_or(0).to_string()),
                ("files", task.files.unwrap_or(0).to_string()),
                (
                    "elapsed",
                    task.elapsed_ms
                        .map(format_ms)
                        .unwrap_or_else(|| "—".into()),
                ),
            ],
        ),
        TaskKind::Verify if task.status == TaskStatus::Completed => i18n::tf(
            "校验结果  通过\n原始大小  {raw}\n数据块    {chunks}\n文件数    {files}",
            &[
                ("raw", format_bytes(task.raw_bytes.unwrap_or(0))),
                ("chunks", task.chunks.unwrap_or(0).to_string()),
                ("files", task.files.unwrap_or(0).to_string()),
            ],
        ),
        TaskKind::Extract if task.status == TaskStatus::Completed => {
            let mut text = i18n::tr("解压结果  完成");
            if !task.member.is_empty() {
                text.push_str(&format!(
                    "\n{}",
                    i18n::tf("提取成员  {member}", &[("member", task.member.clone())])
                ));
            }
            text
        }
        _ => String::new(),
    }
}

fn history_row(task: &HistoryTask) -> HistoryRow {
    let (status, tone) = task_status_view(task);
    let (progress, _detail, progress_known) = task_progress_view(task);
    let eta = task_eta_view(task);
    let subtitle = match task.kind {
        TaskKind::Compress => i18n::tf(
            "{preset} · {count} 个项目",
            &[
                ("preset", i18n::tr(&task.preset)),
                ("count", task.input_count.to_string()),
            ],
        ),
        TaskKind::Verify => i18n::tr("校验归档完整性"),
        TaskKind::Extract => {
            if task.target.is_empty() {
                i18n::tr("解压归档")
            } else {
                let name = Path::new(&task.target)
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_else(|| task.target.clone());
                i18n::tf("解压至 {name}", &[("name", name)])
            }
        }
    };
    let progress_label = if task.status == TaskStatus::Running {
        match task.kind {
            TaskKind::Compress => {
                let cancelling = task
                    .live
                    .as_ref()
                    .and_then(|live| live.lock().ok().map(|job| job.requested))
                    .unwrap_or(false);
                if cancelling {
                    i18n::tr("正在取消…")
                } else if progress_known && progress > 0.0 {
                    let mut text = task_percent_view(progress, true);
                    if !eta.is_empty() {
                        text.push_str(&format!(" · {eta}"));
                    }
                    text
                } else {
                    let stage: String = task
                        .live
                        .as_ref()
                        .and_then(|live| {
                            live.lock().ok().map(|job| match job.stage.as_str() {
                                "prepare_queue" => i18n::tr("正在准备清单目录…"),
                                "scan" => i18n::tr("分析中…"),
                                "compress" => i18n::tr("压缩中…"),
                                "finalize" | "done" => i18n::tr("封装中…"),
                                _ => i18n::tr("准备中…"),
                            })
                        })
                        .unwrap_or_else(|| i18n::tr("准备中…"));
                    stage
                }
            }
            _ => i18n::tr("处理中…"),
        }
    } else if task.status == TaskStatus::Completed {
        match task.kind {
            TaskKind::Compress => i18n::tf(
                "{raw} → {archive} · 节省 {saving}",
                &[
                    ("raw", format_bytes(task.raw_bytes.unwrap_or(0))),
                    ("archive", format_bytes(task.archive_bytes.unwrap_or(0))),
                    ("saving", task.saving.clone().unwrap_or_else(|| "—".into())),
                ],
            ),
            TaskKind::Verify => i18n::tr("校验通过"),
            TaskKind::Extract => i18n::tr("已解压"),
        }
    } else if task.status == TaskStatus::Failed {
        i18n::tr("失败")
    } else {
        i18n::tr("已取消")
    };
    let short_time = task
        .started_clock
        .rsplit(' ')
        .next()
        .unwrap_or(&task.started_clock)
        .to_string();
    HistoryRow {
        id: task.id as i32,
        kind: task_kind_index(task.kind),
        title: task.name.clone().into(),
        subtitle: subtitle.into(),
        time: short_time.into(),
        status: status.into(),
        status_tone: tone,
        progress,
        indeterminate: task.status == TaskStatus::Running && !progress_known,
        progress_label: progress_label.into(),
        duration: task_duration_view(task).into(),
        unread: task_is_unread(task),
        can_open: task_can_open(task),
        can_reveal: task_can_reveal(task),
        can_cancel: task_can_cancel(task),
        has_graph: task_has_graph(task),
        can_summary: task.kind == TaskKind::Compress && task.status == TaskStatus::Completed,
    }
}

#[cfg(windows)]
fn reveal_in_explorer(path: &Path) -> Result<(), String> {
    let cleaned = clean_path(path);
    let target = if cleaned.is_dir() || cleaned.is_file() {
        cleaned
    } else if let Some(parent) = cleaned.parent().filter(|parent| parent.is_dir()) {
        parent.to_path_buf()
    } else {
        return Err(i18n::tr("文件或所在文件夹不存在"));
    };
    let mut command = Command::new("explorer.exe");
    if target.is_dir() {
        command.arg(&target);
    } else {
        // /select,<path> must stay one raw argument so Explorer selects the file.
        command.raw_arg(format!("/select,\"{}\"", target.display()));
    }
    command
        .spawn()
        .map(|_| ())
        .map_err(|error| {
            i18n::tf(
                "无法打开资源管理器：{error}",
                &[("error", error.to_string())],
            )
        })
}

#[cfg(not(windows))]
fn reveal_in_explorer(path: &Path) -> Result<(), String> {
    let cleaned = clean_path(path);
    let target = if cleaned.is_dir() || cleaned.is_file() { cleaned }
        else if let Some(parent) = cleaned.parent().filter(|p| p.is_dir()) { parent.to_path_buf() }
        else { return Err(i18n::tr("文件或目录不存在")); };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = Command::new("/usr/bin/open");
        if target.is_file() { c.arg("-R"); }
        c.arg(&target); c
    };
    #[cfg(not(target_os = "macos"))]
    let mut command = {
        // xdg-open has no portable file selection operation. Open the exact
        // containing directory rather than pretending to select the member.
        let mut c = Command::new("xdg-open");
        c.arg(if target.is_file() { target.parent().unwrap_or(&target) } else { &target }); c
    };
    let child = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
        .map_err(|error| i18n::tf("无法打开文件管理器：{error}", &[("error", error.to_string())]))?;
    // Wait in a tiny detached thread so the GUI remains responsive and Unix
    // open/xdg-open children do not accumulate as zombies while we are open.
    std::thread::spawn(move || { let mut child = child; let _ = child.wait(); });
    Ok(())
}

fn display_path(path: &Path) -> String {
    clean_path(path).to_string_lossy().into_owned()
}

// Native path keys are implemented in platform_ui. Archive member keys below
// are format-level names, independent of the host filesystem.

fn is_system_hidden(name: &str) -> bool {
    name.starts_with('.') || (cfg!(windows) && matches!(
        name.to_lowercase().as_str(), "$recycle.bin" | "system volume information" | "config.msi" | "recovery"
    ))
}

fn resolve_start_directory(requested: &Path) -> PathBuf {
    let requested = clean_path(requested);
    if requested.is_dir() {
        return requested;
    }
    if let Some(parent) = requested.parent() {
        if parent.is_dir() {
            return parent.to_path_buf();
        }
    }
    default_start_directory()
}

fn default_start_directory() -> PathBuf {
    if let Ok(cwd) = env::current_dir() {
        if cwd.join("engine").is_dir() && cwd.join("build").is_dir() {
            return clean_path(&cwd);
        }
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            if ancestor.join("engine").is_dir() && ancestor.join("build").is_dir() {
                return ancestor.to_path_buf();
            }
        }
    }
    platform_ui::home_dir().filter(|p| p.is_dir())
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from(if cfg!(windows) { "C:\\" } else { "/" }))
}

// The quick-access entries mirror Explorer's well-known folders. Resolve them
// through the shell so OneDrive-redirected Desktop/Documents still work.
#[cfg(windows)]
fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    let mut raw: *mut u16 = std::ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut raw) };
    if result < 0 || raw.is_null() {
        return None;
    }
    let mut length = 0usize;
    // SHGetKnownFolderPath always returns a NUL-terminated string.
    unsafe {
        while *raw.add(length) != 0 {
            length += 1;
        }
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, length) });
    unsafe { CoTaskMemFree(raw as *const std::ffi::c_void) };
    let path = clean_path(Path::new(&text));
    path.is_dir().then_some(path)
}

#[cfg(windows)]
fn list_quick_access() -> Vec<QuickLink> {
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music,
        FOLDERID_Pictures, FOLDERID_Videos,
    };

    let candidates: [(&str, i32, &windows_sys::core::GUID); 6] = [
        ("桌面", 0, &FOLDERID_Desktop),
        ("下载", 1, &FOLDERID_Downloads),
        ("文档", 2, &FOLDERID_Documents),
        ("图片", 3, &FOLDERID_Pictures),
        ("音乐", 4, &FOLDERID_Music),
        ("视频", 5, &FOLDERID_Videos),
    ];
    let mut links: Vec<QuickLink> = Vec::new();
    for (label, kind, id) in candidates {
        let Some(path) = known_folder(id) else {
            continue;
        };
        let path = display_path(&path);
        if links.iter().any(|item| path_key(&item.path) == path_key(&path)) {
            continue;
        }
        links.push(QuickLink {
            label: label.into(),
            path,
            kind,
        });
    }
    links
}

#[cfg(not(windows))]
fn list_quick_access() -> Vec<QuickLink> {
    let candidates = [
        ("桌面", "DESKTOP", "Desktop", 0), ("下载", "DOWNLOAD", "Downloads", 1),
        ("文档", "DOCUMENTS", "Documents", 2), ("图片", "PICTURES", "Pictures", 3),
        ("音乐", "MUSIC", "Music", 4),
        ("视频", "VIDEOS", if cfg!(target_os = "macos") { "Movies" } else { "Videos" }, 5),
    ];
    let mut seen = HashSet::new();
    candidates.iter().filter_map(|(label, key, folder, kind)| {
        let path = platform_ui::user_dir(key, folder)?;
        let path = display_path(&path);
        if !seen.insert(path_key(&path)) { return None; }
        Some(QuickLink { label: (*label).into(), path, kind: *kind })
    }).collect()
}

#[cfg(windows)]
fn list_drives() -> Vec<Drive> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetLogicalDrives, GetVolumeInformationW,
    };

    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for index in 0..26u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as char;
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let mut label_buffer = vec![0u16; 261];
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                label_buffer.as_mut_ptr(),
                label_buffer.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        // Empty card readers, optical drives and disconnected network shares
        // show up in GetLogicalDrives but have no mounted volume. Explorer
        // hides them; only list drives whose volume information is readable.
        if ok == 0 {
            continue;
        }
        let len = label_buffer
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(0);
        let label = String::from_utf16_lossy(&label_buffer[..len]);
        let name = if label.trim().is_empty() {
            i18n::tf("本地磁盘 ({letter}:)", &[("letter", letter.to_string())])
        } else {
            format!("{} ({letter}:)", label.trim())
        };
        drives.push(Drive { path: root, name });
    }
    drives
}

#[cfg(not(windows))]
fn list_drives() -> Vec<Drive> {
    let mut drives = vec![Drive { path: "/".into(), name: i18n::tr("根目录") }];
    let mut mount_parents: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "macos")]
    mount_parents.push(PathBuf::from("/Volumes"));
    #[cfg(target_os = "linux")]
    {
        if let Some(user) = env::var_os("USER").filter(|s| !s.is_empty()) {
            mount_parents.push(Path::new("/run/media").join(&user));
            mount_parents.push(Path::new("/media").join(&user));
        }
        mount_parents.push(PathBuf::from("/mnt"));
    }
    let mut seen = HashSet::new(); seen.insert(PathBuf::from("/"));
    for parent in mount_parents {
        let Ok(entries) = fs::read_dir(parent) else { continue; };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || path.to_str().is_none() { continue; }
            let Some(real) = fs::canonicalize(&path).ok() else { continue; };
            if !seen.insert(real) { continue; }
            drives.push(Drive { path: display_path(&path), name: entry.file_name().to_string_lossy().into_owned() });
        }
    }
    drives[1..].sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    drives
}

fn scan_directory(path: &Path) -> Result<Vec<FsEntry>, String> {
    let read = fs::read_dir(path)
        .map_err(|error| i18n::tf("无法读取目录：{error}", &[("error", error.to_string())]))?;
    let mut entries = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        let is_dir = metadata.is_dir();
        let cleaned = clean_path(&entry.path());
        let Some(display) = cleaned.to_str() else { continue; };
        entries.push(FsEntry {
            name,
            path: display.into(),
            is_dir,
            size: if is_dir { 0 } else { metadata.len() },
        });
    }
    entries.sort_by(|left, right| {
        right
            .is_dir
            .cmp(&left.is_dir)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });
    Ok(entries)
}

/// Listings are cheap (top-level metadata only); folder totals are measured in
/// the background and cached. Bumping the revision cancels stale workers and
/// reschedules the currently visible/queued folders.
fn invalidate_folder_sizes(state: &mut AppState, clear_cache: bool) {
    state.folder_scan_revision = state.folder_scan_revision.wrapping_add(1);
    state.folder_sizes_pending.clear();
    if clear_cache {
        state.folder_sizes.clear();
    }
}

fn folder_size_is_fresh(state: &AppState, key: &str) -> bool {
    state
        .folder_sizes
        .get(key)
        .is_some_and(|entry| entry.fetched_at.elapsed() < FOLDER_SIZE_TTL)
}

fn folder_size_label(state: &AppState, path: &str) -> String {
    let key = path_key(path);
    if let Some(entry) = state.folder_sizes.get(&key) {
        return match entry.size {
            Some(size) => format_bytes(size),
            None => "—".into(),
        };
    }
    // A scan is scheduled as soon as the timer sees the new listing/queue.
    i18n::tr("计算中…")
}

#[cfg(windows)]
fn is_reparse_point(entry: &fs::DirEntry) -> bool {
    use std::os::windows::fs::MetadataExt;
    entry
        .metadata()
        .map(|metadata| metadata.file_attributes() & 0x400 != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_reparse_point(_entry: &fs::DirEntry) -> bool {
    false
}

/// Iterative recursive folder-size walk. Symlinks, directory junctions and
/// other reparse points are skipped so a loop cannot trap the worker. Read
/// errors in subdirectories are ignored (the total covers readable content);
/// an unreadable root reports `None` instead of a misleading zero.
fn measure_directory_size(root: &Path, generation: u64, active: &AtomicU64) -> Option<u64> {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    let mut root_readable = false;
    let mut visited = 0u32;
    while let Some(directory) = stack.pop() {
        if active.load(Ordering::Relaxed) != generation {
            return None;
        }
        let Ok(children) = fs::read_dir(&directory) else {
            continue;
        };
        if directory.as_path() == root {
            root_readable = true;
        }
        for entry in children.flatten() {
            visited = visited.wrapping_add(1);
            if visited % 128 == 0 && active.load(Ordering::Relaxed) != generation {
                return None;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if is_reparse_point(&entry) {
                    continue;
                }
                stack.push(entry.path());
            } else if file_type.is_file() {
                if let Ok(metadata) = entry.metadata() {
                    total = total.saturating_add(metadata.len());
                }
            }
        }
    }
    root_readable.then_some(total)
}

fn spawn_folder_size_worker(
    targets: Vec<(String, String)>,
    generation: u64,
    active: Arc<AtomicU64>,
    sender: mpsc::Sender<FolderSizeUpdate>,
) {
    std::thread::spawn(move || {
        for (key, path) in targets {
            if active.load(Ordering::Relaxed) != generation {
                break;
            }
            let size = measure_directory_size(Path::new(&path), generation, &active);
            if active.load(Ordering::Relaxed) != generation {
                break;
            }
            if sender
                .send(FolderSizeUpdate {
                    generation,
                    key,
                    size,
                })
                .is_err()
            {
                break;
            }
        }
    });
}

fn list_tree_children(path: &Path) -> Result<Vec<(String, String)>, String> {
    let read = fs::read_dir(path)
        .map_err(|error| i18n::tf("无法读取目录：{error}", &[("error", error.to_string())]))?;
    let mut directories = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_system_hidden(&name) {
            continue;
        }
        if entry.metadata().map(|metadata| metadata.is_dir()).unwrap_or(false) {
            if let Some(path) = clean_path(&entry.path()).to_str() {
                directories.push((path.to_string(), name));
            }
        }
    }
    directories.sort_by(|left, right| left.1.to_lowercase().cmp(&right.1.to_lowercase()));
    Ok(directories)
}

fn ensure_tree_path(state: &mut AppState, path: &Path) {
    state.tree_expanded.insert("pc:".into());
    let mut chain: Vec<PathBuf> = Vec::new();
    let mut cursor = Some(clean_path(path));
    while let Some(current) = cursor {
        chain.push(current.clone());
        cursor = current.parent().map(Path::to_path_buf);
    }
    chain.reverse();
    // Reveal the current folder without opening its subfolders. Only the
    // proper ancestors are expanded; the target row stays collapsed until the
    // user explicitly clicks its chevron. This keeps row navigation from
    // silently opening a whole subtree.
    let target_index = chain.len().saturating_sub(1);
    for (index, ancestor) in chain.into_iter().enumerate() {
        if index == target_index {
            break;
        }
        let display = display_path(&ancestor);
        let key = path_key(&display);
        if !state.tree_cache.contains_key(&key) {
            match list_tree_children(&ancestor) {
                Ok(children) => {
                    state.tree_cache.insert(key.clone(), children);
                }
                Err(_) => continue,
            }
        }
        state.tree_expanded.insert(key);
    }
}

fn flatten_tree(state: &AppState) -> Vec<TreeRow> {
    let mut rows = Vec::new();
    let current_key = path_key(&display_path(&state.current_dir));
    rows.push(TreeRow {
        path: "pc:".into(),
        name: i18n::tr("此电脑").into(),
        depth: 0,
        isdrive: false,
        expanded: state.tree_expanded.contains("pc:"),
        active: false,
        isroot: true,
    });
    if state.tree_expanded.contains("pc:") {
        for drive in &state.drives {
            let key = path_key(&drive.path);
            let expanded = state.tree_expanded.contains(&key);
            rows.push(TreeRow {
                path: drive.path.clone().into(),
                name: drive.name.clone().into(),
                depth: 1,
                isdrive: true,
                expanded,
                active: current_key == key,
                isroot: false,
            });
            if expanded {
                append_tree_children(state, &key, 2, &mut rows, &current_key);
            }
        }
    }
    rows
}

fn append_tree_children(
    state: &AppState,
    parent_key: &str,
    depth: i32,
    rows: &mut Vec<TreeRow>,
    current_key: &str,
) {
    let Some(children) = state.tree_cache.get(parent_key) else {
        return;
    };
    for (path, name) in children {
        let key = path_key(path);
        let expanded = state.tree_expanded.contains(&key);
        rows.push(TreeRow {
            path: path.clone().into(),
            name: name.clone().into(),
            depth,
            isdrive: false,
            expanded,
            active: &key == current_key,
            isroot: false,
        });
        if expanded {
            append_tree_children(state, &key, depth + 1, rows, current_key);
        }
    }
}

// Keep these in sync with the `FileIcon` component in ui/app.slint.
const ICON_FOLDER: i32 = 0;
const ICON_FILE: i32 = 1;
const ICON_TEXT: i32 = 2;
const ICON_DOC: i32 = 3;
const ICON_TABLE: i32 = 4;
const ICON_CODE: i32 = 5;
const ICON_IMAGE: i32 = 6;
const ICON_ARCHIVE: i32 = 7;
const ICON_ACP: i32 = 8;
const ICON_EXE: i32 = 9;
const ICON_AUDIO: i32 = 10;
const ICON_VIDEO: i32 = 11;
const ICON_PDF: i32 = 12;
const ICON_MODEL: i32 = 13;
const ICON_FONT: i32 = 14;

fn type_info(name: &str, is_dir: bool) -> (String, i32) {
    if is_dir {
        return ("文件夹".into(), ICON_FOLDER);
    }
    let extension = Path::new(name)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_lowercase();
    match extension.as_str() {
        "md" | "markdown" | "txt" | "text" | "log" | "ini" | "cfg" | "conf" | "toml"
        | "yaml" | "yml" | "env" | "properties" => ("文本".into(), ICON_TEXT),
        "csv" | "tsv" | "xls" | "xlsx" | "xlsm" | "ods" | "numbers" => ("表格".into(), ICON_TABLE),
        "db" | "sqlite" | "sqlite3" | "mdb" | "accdb" => ("数据库".into(), ICON_TABLE),
        "json" | "jsonl" | "ndjson" | "xml" | "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs"
        | "cjs" | "py" | "pyw" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "css"
        | "scss" | "sass" | "less" | "html" | "htm" | "vue" | "svelte" | "sql" | "sh"
        | "bash" | "zsh" | "bat" | "cmd" | "ps1" | "psm1" | "java" | "kt" | "kts" | "go"
        | "rb" | "php" | "swift" | "m" | "mm" | "dart" | "lua" | "r" | "scala" | "cs"
        | "fs" | "vb" | "asm" => ("代码".into(), ICON_CODE),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "ico" | "tif" | "tiff"
        | "avif" | "heic" | "heif" | "psd" | "raw" => ("图片".into(), ICON_IMAGE),
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "tgz" | "tbz2" | "txz"
        | "jar" | "war" | "apk" => ("压缩包".into(), ICON_ARCHIVE),
        "iso" | "img" | "vhd" | "vhdx" | "dmg" => ("磁盘映像".into(), ICON_ARCHIVE),
        "acp" => ("ACP 归档".into(), ICON_ACP),
        "exe" | "dll" | "msi" | "com" | "scr" => ("程序".into(), ICON_EXE),
        "lnk" | "url" => ("快捷方式".into(), ICON_EXE),
        "mp3" | "wav" | "flac" | "m4a" | "ogg" | "aac" | "wma" | "opus" | "mid" | "midi"
        | "ape" | "alac" | "aiff" | "aif" => ("音频".into(), ICON_AUDIO),
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "wmv" | "flv" | "m4v" | "mpg" | "mpeg"
        | "3gp" | "m2ts" => ("视频".into(), ICON_VIDEO),
        "pdf" => ("PDF 文档".into(), ICON_PDF),
        "safetensors" | "gguf" | "onnx" | "tflite" | "pt" | "pth" | "ckpt" => {
            ("模型权重".into(), ICON_MODEL)
        }
        "ttf" | "otf" | "ttc" | "woff" | "woff2" => ("字体".into(), ICON_FONT),
        "doc" | "docx" | "odt" | "rtf" | "ppt" | "pptx" | "odp" | "pages" | "key" => {
            ("办公文档".into(), ICON_DOC)
        }
        "epub" | "mobi" | "azw3" => ("电子书".into(), ICON_DOC),
        _ => ("文件".into(), ICON_FILE),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.2} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_ms(milliseconds: f64) -> String {
    if !milliseconds.is_finite() || milliseconds < 0.0 {
        return "—".into();
    }
    if milliseconds >= 1000.0 {
        format!("{:.2} s", milliseconds / 1000.0)
    } else {
        format!("{:.0} ms", milliseconds.round())
    }
}

fn is_previewable(name: &str) -> bool {
    let extension = Path::new(name)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        extension.as_str(),
        "txt" | "md" | "csv" | "tsv" | "log" | "json" | "xml" | "ini" | "cfg" | "toml"
            | "yaml" | "yml" | "rs" | "ts" | "tsx" | "js" | "py" | "c" | "cpp" | "h" | "hpp"
            | "css" | "html" | "sql" | "sh" | "bat" | "ps1" | "gitignore"
    )
}

fn queue_key_set(state: &AppState) -> HashSet<String> {
    state.queue.source_keys()
}

fn output_reserved_by_running_task(state: &AppState, path: &Path) -> bool {
    state.history_tasks.iter().any(|task| task.status == TaskStatus::Running
        && platform_ui::same_fs_path(&PathBuf::from(&task.archive), path))

}

fn archive_being_written(state: &AppState, archive: &Path) -> bool {
    state.history_tasks.iter().any(|task| task.status == TaskStatus::Running
        && task.kind == TaskKind::Compress
        && platform_ui::same_fs_path(&PathBuf::from(&task.archive), archive))
        || state.active_extract_plans.values().any(|plan| plan.blocks_file(archive))
}

fn ensure_output_path(state: &mut AppState) {
    if state.queue.is_empty() {
        if !state.output_custom {
            state.output_path.clear();
        }
        return;
    }
    if state.output_custom && !state.output_path.trim().is_empty() {
        return;
    }
    let first = &state.queue.roots[0];
    let sources = state.queue.physical_sources();
    let mut parent = first.source.as_ref().or_else(|| sources.first())
        .and_then(|p| p.parent()).map(Path::to_path_buf)
        .unwrap_or_else(|| state.current_dir.clone());
    // Auto output must stay outside every included physical folder, even
    // when a virtual root contains files from several source roots.
    loop {
        let candidate = parent.join("archives").join("candidate.acp");
        if !sources.iter().any(|p| platform_ui::output_conflict(&candidate, p).is_some()) { break }
        if !parent.pop() { break }
    }
    let base_dir = parent.join("archives");
    let stem = if first.is_dir { first.name.clone() } else {
        first.source.as_ref().and_then(|p| p.file_stem()).and_then(|s| s.to_str())
            .unwrap_or(&first.name).to_owned()
    };
    let mut candidate = base_dir.join(format!("{stem}.acp"));
    let mut suffix = 2;
    while candidate.exists() || output_reserved_by_running_task(state, &candidate) {
        candidate = base_dir.join(format!("{stem}-{suffix}.acp"));
        suffix += 1;
    }
    state.output_path = candidate.to_string_lossy().into_owned();
}

fn derive_quick_output(input: &Path) -> Option<PathBuf> {
    let cleaned = clean_path(input);
    let parent = cleaned.parent()?;
    let stem = if cleaned.is_dir() {
        cleaned.file_name()?.to_string_lossy().into_owned()
    } else {
        cleaned.file_stem()?.to_string_lossy().into_owned()
    };
    Some(parent.join(format!("{stem}.acp")))
}

fn select_label_for(state: &AppState, path: &str) -> String {
    let key = path_key(path);
    if let Some(entry) = state.entries.iter().find(|entry| path_key(&entry.path) == key) {
        return i18n::tf("已选择：{name}", &[("name", entry.name.clone())]);
    }
    if let Some(entry) = state.archive_entries.iter().find(|entry| entry.path == path) {
        return i18n::tf("已选择成员：{name}", &[("name", entry.name.clone())]);
    }
    if let Some(item) = state.queue.find_current(path) {
        return i18n::tf("已选择：{name}", &[("name", item.name.clone())]);
    }
    i18n::tf("已选择：{name}", &[("name", path.to_string())])
}

fn add_paths_to_queue(state: &mut AppState, paths: &[PathBuf]) -> (usize, usize) {
    let mut added = 0usize;
    let mut skipped = 0usize;
    let mut error = String::new();
    for path in paths {
        match state.queue.add_path(path) {
            Ok(()) => added += 1,
            Err(detail) => { skipped += 1; if error.is_empty() { error = detail; } }
        }
    }
    if added > 0 { ensure_output_path(state); }
    if skipped > 0 {
        toast_state(state, i18n::tf("已添加 {added} 项，跳过 {skipped} 项：{detail}",
            &[("added", added.to_string()), ("skipped", skipped.to_string()), ("detail", error)]), true);
    }
    (added, skipped)
}

fn toggle_queue_path(state: &mut AppState, path: &str) {
    match state.queue.toggle(Path::new(path)) {
        Ok(()) => { ensure_output_path(state); }
        Err(error) => toast_state(state, error, true),
    }
}

fn queue_summary(state: &AppState) -> String {
    if state.queue.is_empty() {
        return i18n::tr("等待添加文件");
    }
    let total_files = state
        .queue.roots
        .iter()
        .filter(|item| !item.is_dir)
        .map(|item| item.size)
        .sum::<u64>();
    let has_dirs = state.queue.roots.iter().any(|item| item.is_dir);
    if total_files > 0 {
        let mut summary = i18n::tf(
            "{count} 个项目 · {total}",
            &[
                ("count", state.queue.roots.len().to_string()),
                ("total", format_bytes(total_files)),
            ],
        );
        if has_dirs {
            summary.push_str(&format!(" · {}", i18n::tr("含文件夹")));
        }
        summary
    } else {
        i18n::tf(
            "{count} 个项目 · 文件夹",
            &[("count", state.queue.roots.len().to_string())],
        )
    }
}

fn build_browser_view(state: &AppState) -> (Vec<FileRow>, String, String, String) {
    let query = state.search_query.trim().to_lowercase();
    let queued = queue_key_set(state);
    let mut rows: Vec<FileRow> = Vec::new();
    let mut folders = 0usize;
    let mut files = 0usize;

    if state.archive_mode {
        for entry in &state.archive_entries {
            if !query.is_empty() && !entry.name.to_lowercase().contains(&query) && !entry.path.to_lowercase().contains(&query) {
                continue;
            }
            let (typelabel, icon) = type_info(&entry.name, entry.is_dir);
            rows.push(FileRow {
                path: entry.path.clone().into(),
                name: entry.path.clone().into(),
                typelabel: i18n::tr(&typelabel).into(),
                sizelabel: format_bytes(entry.size).into(),
                icon,
                isdir: entry.is_dir,
                isacp: false,
                queued: false,
            });
        }
        let summary = if query.is_empty() {
            i18n::tf("{count} 个归档条目", &[("count", rows.len().to_string())])
        } else {
            i18n::tf("{count} 条匹配", &[("count", rows.len().to_string())])
        };
        let (title, subtitle) = if rows.is_empty() {
            if query.is_empty() {
                (
                    i18n::tr("归档里没有成员"),
                    i18n::tr("这个 ACP 归档不包含任何文件"),
                )
            } else {
                (
                    i18n::tr("没有匹配的归档成员"),
                    i18n::tr("换个关键词，或清空筛选后再试"),
                )
            }
        } else {
            (String::new(), String::new())
        };
        return (rows, summary, title, subtitle);
    }

    for entry in &state.entries {
        if !query.is_empty() && !entry.name.to_lowercase().contains(&query) {
            continue;
        }
        let (typelabel, icon) = type_info(&entry.name, entry.is_dir);
        if entry.is_dir {
            folders += 1;
        } else {
            files += 1;
        }
        rows.push(FileRow {
            path: entry.path.clone().into(),
            name: entry.name.clone().into(),
            typelabel: i18n::tr(&typelabel).into(),
            sizelabel: if entry.is_dir {
                folder_size_label(state, &entry.path).into()
            } else {
                format_bytes(entry.size).into()
            },
            icon,
            isdir: entry.is_dir,
            isacp: entry.name.to_lowercase().ends_with(".acp"),
            queued: queued.contains(&path_key(&entry.path)),
        });
    }

    let summary = match (rows.is_empty(), query.is_empty()) {
        (true, false) => i18n::tr("0 条匹配"),
        _ => i18n::tf(
            "{folders} 个文件夹 · {files} 个文件",
            &[("folders", folders.to_string()), ("files", files.to_string())],
        ),
    };
    let (title, subtitle) = if rows.is_empty() {
        if state.entries.is_empty() && query.is_empty() {
            (
                i18n::tr("这个文件夹是空的"),
                i18n::tr("可以点“添加文件”，或把文件拖入右侧清单"),
            )
        } else if !query.is_empty() {
            (
                i18n::tr("没有匹配的项目"),
                i18n::tr("换个关键词，或清空筛选后再试"),
            )
        } else {
            (
                i18n::tr("这里还没有文件"),
                i18n::tr("从左侧选择磁盘或文件夹，或把文件拖入右侧清单"),
            )
        }
    } else {
        (String::new(), String::new())
    };
    (rows, summary, title, subtitle)
}

/// Only actual recipe references count; their sum is not unique pool size.
fn archive_pool_summary(info: &ArchiveInfo) -> String {
    if info.container_recipes.is_empty() {
        return String::new();
    }
    let slices = info.container_recipes.iter().map(|r| r.slices).fold(0u64, u64::saturating_add);
    let args = &[("files", info.container_recipes.len().to_string()), ("slices", slices.to_string())];
    if info.version == 9 {
        i18n::tf("对象布局：{files} 个文件 · {slices} 个片段引用", args)
    } else {
        i18n::tf("共享池：{files} 个文件 · {slices} 个片段引用", args)
    }
}

fn member_preview_exceeds_budget(info: &ArchiveInfo, member: &str) -> bool {
    const MAX_PREVIEW_DECODE: u64 = 16 * 1024 * 1024;
    info.solid_groups.iter().any(|g| g.raw_bytes > MAX_PREVIEW_DECODE && g.members.iter().any(|m| m == member)) ||
        info.container_recipes.iter().any(|r|
            r.path == member && (r.physical_raw_bytes == 0 || r.physical_raw_bytes > MAX_PREVIEW_DECODE))
}

fn archive_stats(info: &ArchiveInfo) -> (String, String, String, String) {
    let count = i18n::tf(
        "{files} 文件 / {entries} 项",
        &[
            ("files", info.files.to_string()),
            ("entries", info.entries.to_string()),
        ],
    );
    let raw = format_bytes(info.raw_bytes);
    let archive = format_bytes(info.archive_bytes);
    let saving = if info.raw_bytes == 0 {
        "—".into()
    } else {
        let ratio = info.archive_bytes as f64 / info.raw_bytes as f64;
        format!("{:.1}%", 100.0 - ratio * 100.0)
    };
    (count, raw, archive, saving)
}

fn log_event(state: &mut AppState, message: String) {
    if state.log.len() >= 40 { state.log.pop_back(); }
    state.log.push_front(message);
}

fn confirm_replace(name: &Path) -> bool {
    rfd::MessageDialog::new()
        .set_title(i18n::tr("确认覆盖"))
        .set_description(i18n::tf(
            "将覆盖已有同名文件。是否继续？\n{path}",
            &[("path", name.display().to_string())],
        ))
        .set_buttons(rfd::MessageButtons::YesNo).set_level(rfd::MessageLevel::Warning).show()
        == rfd::MessageDialogResult::Yes
}

fn toast_state(state: &mut AppState, message: impl Into<String>, error: bool) {
    state.toast = message.into();
    log_event(state, state.toast.clone());
    state.toast_error = error;
    state.toast_until = Some(Instant::now() + Duration::from_secs(if error { 6 } else { 4 }));
}

// ========================================================================== //
// UI sync                                                                    //
// ========================================================================== //

thread_local! {
    /// One stable VecModel for the history list. While a task is running the
    /// timer refreshes rows in place (set_row_data) instead of replacing the
    /// model, so ListView items, scroll position and click targets stay alive.
    static HISTORY_ROWS_MODEL: RefCell<Option<Rc<VecModel<HistoryRow>>>> = const { RefCell::new(None) };
    static HISTORY_ROWS_BOUND: Cell<bool> = const { Cell::new(false) };
}

fn history_rows_model() -> Rc<VecModel<HistoryRow>> {
    HISTORY_ROWS_MODEL.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(model) = slot.as_ref() {
            return model.clone();
        }
        let model = Rc::new(VecModel::from(Vec::<HistoryRow>::new()));
        *slot = Some(model.clone());
        model
    })
}

fn apply_history_state(ui: &MainWindow, state: &AppState) {
    let rows: Vec<HistoryRow> = state.history_tasks.iter().map(history_row).collect();
    let model = history_rows_model();
    if model.row_count() != rows.len() {
        model.set_vec(rows);
    } else {
        for (index, row) in rows.into_iter().enumerate() {
            model.set_row_data(index, row);
        }
    }
    if !HISTORY_ROWS_BOUND.with(|bound| bound.replace(true)) {
        ui.set_history_rows(ModelRc::from(model));
    }
    ui.set_history_open(state.history_open);
    ui.set_history_count(state.history_tasks.len() as i32);
    let running = state
        .history_tasks
        .iter()
        .filter(|task| task.status == TaskStatus::Running)
        .count() as i32;
    let unread = state
        .history_tasks
        .iter()
        .filter(|task| task_is_unread(task))
        .count() as i32;
    ui.set_history_running(running);
    ui.set_history_unread(unread);
    ui.set_history_selected_id(
        state
            .history_selected
            .map(|id| id as i32)
            .unwrap_or(-1),
    );
    let summary = if state.history_tasks.is_empty() {
        i18n::tr("还没有任务记录")
    } else {
        let mut text = i18n::tf(
            "共 {count} 条",
            &[("count", state.history_tasks.len().to_string())],
        );
        if running > 0 {
            text.push_str(&format!(
                " · {}",
                i18n::tf("{running} 个进行中", &[("running", running.to_string())])
            ));
        }
        if unread > 0 {
            text.push_str(&format!(
                " · {}",
                i18n::tf("{unread} 条未读", &[("unread", unread.to_string())])
            ));
        }
        text
    };
    ui.set_history_summary(SharedString::from(summary));

    let Some(task) = state
        .history_selected
        .and_then(|id| state.history_tasks.iter().find(|task| task.id == id))
    else {
        return;
    };
    let (status, tone) = task_status_view(task);
    let (progress, detail, progress_known) = task_progress_view(task);
    let eta = task_eta_view(task);
    let running_task = task.status == TaskStatus::Running;
    let cancelling = task
        .live
        .as_ref()
        .and_then(|live| live.lock().ok().map(|job| job.requested))
        .unwrap_or(false);
    let eta_text = if running_task && task.kind == TaskKind::Compress {
        if cancelling {
            String::new()
        } else if eta.is_empty() {
            i18n::tr("预计剩余 估算中…")
        } else if eta == i18n::tr("即将完成") {
            eta
        } else {
            i18n::tf("预计剩余 {eta}", &[("eta", eta)])
        }
    } else {
        String::new()
    };
    ui.set_hist_kind(SharedString::from(i18n::tr(task_kind_label(task.kind))));
    ui.set_hist_title(SharedString::from(task.name.clone()));
    ui.set_hist_status(SharedString::from(status));
    ui.set_hist_status_tone(tone);
    ui.set_hist_time(SharedString::from(task.started_clock.clone()));
    ui.set_hist_duration(SharedString::from(task_duration_view(task)));
    ui.set_hist_running(running_task);
    ui.set_hist_progress(progress);
    ui.set_hist_progress_known(running_task && progress_known);
    ui.set_hist_progress_label(SharedString::from(if running_task {
        detail
    } else {
        String::new()
    }));
    ui.set_hist_percent(SharedString::from(if running_task {
        task_percent_view(progress, progress_known)
    } else {
        String::new()
    }));
    ui.set_hist_eta(SharedString::from(eta_text));
    ui.set_hist_can_cancel(task_can_cancel(task));
    ui.set_hist_can_open(task_can_open(task));
    ui.set_hist_can_reveal(task_can_reveal(task));
    ui.set_hist_has_graph(task_has_graph(task));
    ui.set_hist_can_summary(task.kind == TaskKind::Compress && task.status == TaskStatus::Completed);
    ui.set_hist_output_label(SharedString::from(if task.kind == TaskKind::Compress {
        i18n::tr("输出归档")
    } else {
        i18n::tr("归档文件")
    }));
    ui.set_hist_output(SharedString::from(wrap_detail(&task.archive, 72)));
    ui.set_hist_target(SharedString::from(if task.kind == TaskKind::Extract {
        wrap_detail(&task.target, 72)
    } else {
        String::new()
    }));
    ui.set_hist_settings(SharedString::from(wrap_detail(&history_settings(task), 72)));
    ui.set_hist_stats(SharedString::from(wrap_detail(&history_stats(task), 72)));
    ui.set_hist_graphs(SharedString::from(wrap_detail(&task_graphs_text(task), 72)));
    ui.set_hist_graph_chains(ModelRc::new(VecModel::from(build_graph_chains(
        &task.graph_uses,
        &task.graphs,
    ))));
    ui.set_hist_error(SharedString::from(task.error.clone()));
}

fn apply_state(ui: &MainWindow, state: &AppState) {
    ui.set_tree_rows(ModelRc::new(VecModel::from(flatten_tree(state))));

    let active_language = i18n::active_index();
    let language_options: Vec<LanguageOption> = (0..i18n::locale_count())
        .map(|index| LanguageOption {
            code: i18n::locale_code(index).into(),
            name: i18n::locale_name(index).into(),
            active: index == active_language,
        })
        .collect();
    ui.set_language_options(ModelRc::new(VecModel::from(language_options)));
    ui.set_app_version(SharedString::from(env!("CARGO_PKG_VERSION")));
    ui.set_engine_info(SharedString::from(
        state
            .engine
            .as_ref()
            .map(|engine| display_path(&engine.path))
            .unwrap_or_else(|| i18n::tr("未找到压缩引擎")),
    ));
    ui.set_settings_file(SharedString::from(
        preferences_path()
            .map(|path| display_path(&path))
            .unwrap_or_else(|| i18n::tr("尚未设置")),
    ));
    ui.set_history_file(SharedString::from(
        history_store_path()
            .map(|path| display_path(&path))
            .unwrap_or_else(|| i18n::tr("尚未设置")),
    ));
    ui.set_language_list(SharedString::from(
        (0..i18n::locale_count())
            .map(i18n::locale_name)
            .collect::<Vec<_>>()
            .join(" / "),
    ));

    let current_key = path_key(&display_path(&state.current_dir));
    let quick_rows: Vec<QuickRow> = state
        .quick_links
        .iter()
        .map(|link| QuickRow {
            label: i18n::tr(&link.label).into(),
            path: link.path.clone().into(),
            kind: link.kind,
            active: !state.archive_mode && path_key(&link.path) == current_key,
        })
        .collect();
    ui.set_quick_rows(ModelRc::new(VecModel::from(quick_rows)));

    let (file_rows, summary, empty_title, empty_subtitle) = build_browser_view(state);
    ui.set_file_rows(ModelRc::new(VecModel::from(file_rows)));
    ui.set_file_summary(SharedString::from(summary));
    ui.set_empty_title(SharedString::from(empty_title));
    ui.set_empty_subtitle(SharedString::from(empty_subtitle));

    let archive_screen = state.archive_mode;
    let address = if archive_screen {
        state.archive_path.clone().unwrap_or_default()
    } else {
        display_path(&state.current_dir)
    };
    ui.set_current_path(SharedString::from(display_path(&state.current_dir)));
    ui.set_address_text(SharedString::from(address));
    ui.set_search_text(SharedString::from(state.search_query.clone()));
    ui.set_selected_path(SharedString::from(state.selected.clone()));
    ui.set_selection_label(SharedString::from(state.selection_label.clone()));
    ui.set_can_back(state.archive_mode || state.history_index > 0);
    ui.set_can_forward(!state.archive_mode && state.history_index + 1 < state.history.len());
    ui.set_archive_mode(archive_screen);
    ui.set_engine_ready(state.engine.is_some());

    let queue_rows: Vec<QueueRow> = state.queue.current().iter()
        .map(|item| {
            let source = item.source.as_ref().map(|p| display_path(p));
            let (_, icon) = type_info(&item.name, item.is_dir);
            QueueRow {
                path: state.queue.id(item).into(),
                name: item.name.clone().into(),
                pathlabel: source.clone().unwrap_or_else(|| i18n::tr("仅压缩清单")).into(),
                sizelabel: if item.is_dir {
                    if item.has_changes() { String::new() }
                    else { source.as_ref().map(|p| folder_size_label(state, p)).unwrap_or_default() }
                } else { format_bytes(item.size) }.into(),
                icon,
                isdir: item.is_dir,
            }
        })
        .collect();
    ui.set_queue_visible_count(queue_rows.len() as i32);
    ui.set_queue_rows(ModelRc::new(VecModel::from(queue_rows)));
    ui.set_queue_count(state.queue.roots.len() as i32);
    ui.set_queue_summary(SharedString::from(queue_summary(state)));
    ui.set_queue_current_path(state.queue.current_path().into());
    ui.set_queue_can_up(!state.queue.location.is_empty());
    ui.set_queue_selected(state.queue_selection.clone().into());
    ui.set_current_preset(normalize_preset(state.settings.preset) as i32);
    ui.set_preset_label(SharedString::from(i18n::tr(
        PRESET_NAMES[state.settings.preset.min(PRESET_NAMES.len() - 1)],
    )));
    ui.set_output_path(SharedString::from(state.output_path.clone()));
    let output_name = Path::new(&state.output_path)
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_default();
    ui.set_output_name(SharedString::from(if output_name.is_empty() {
        i18n::tr("尚未设置")
    } else {
        output_name
    }));

    if let Some(info) = &state.archive_info {
        let (count, raw, size, saving) = archive_stats(info);
        ui.set_archive_name(SharedString::from(
            state
                .archive_path
                .as_deref()
                .and_then(|path| Path::new(path).file_name())
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ));
        ui.set_archive_dir(SharedString::from(
            state
                .archive_path
                .as_deref()
                .and_then(|path| Path::new(path).parent())
                .map(display_path)
                .unwrap_or_default(),
        ));
        ui.set_archive_version(SharedString::from(format!("ACP v{}", info.version)));
        ui.set_archive_pool_summary(SharedString::from(archive_pool_summary(info)));
        ui.set_archive_count(SharedString::from(count));
        ui.set_archive_raw(SharedString::from(raw));
        ui.set_archive_graphs(graph_summary(&info.graphs).into());
        ui.set_archive_size(SharedString::from(size));
        ui.set_archive_saving(SharedString::from(saving));
    } else {
        ui.set_archive_pool_summary(SharedString::default());
    }
    ui.set_extract_path(SharedString::from(state.extract_path.clone()));

    if let Some(result) = &state.last_result {
        ui.set_result_name(SharedString::from(result.name.clone()));
        ui.set_result_dir(SharedString::from(result.dir.clone()));
        ui.set_result_path(display_path(&Path::new(&result.dir).join(&result.name)).into());
        ui.set_result_raw(SharedString::from(result.raw.clone()));
        ui.set_result_archive(SharedString::from(result.archive.clone()));
        ui.set_result_saving(SharedString::from(result.saving.clone()));
        ui.set_result_ratio(SharedString::from(result.ratio.clone()));
        ui.set_result_elapsed(SharedString::from(result.elapsed.clone()));
        ui.set_result_files(SharedString::from(result.files.clone()));
        ui.set_result_graphs(result.graphs.clone().into());
        ui.set_result_blocks(SharedString::from(result.blocks.clone()));
    }

    ui.set_session_log(if state.log.is_empty() {
        i18n::tr("本次会话还没有操作记录。").into()
    } else {
        state.log.iter().cloned().collect::<Vec<_>>().join("\n\n").into()
    });
    ui.set_toast(SharedString::from(state.toast.clone()));
    ui.set_toast_error(state.toast_error);
    ui.global::<Theme>().set_dark(state.dark);
    apply_history_state(ui, state);
}

fn sync_draft(ui: &MainWindow, state: &AppState) {
    ui.set_draft_preset(state.settings.preset as i32);
    ui.set_draft_level(state.settings.level);
    ui.set_draft_chunk(state.settings.chunk as i32);
    ui.set_draft_strict_size(state.settings.strict_size);
    ui.set_draft_threads(state.settings.threads);
    ui.set_draft_memory_mib(state.settings.memory_mib as i32);
    ui.set_draft_max_seconds(state.settings.max_seconds as i32);
    ui.set_draft_frame_mib(state.settings.frame_mib as i32);
    ui.set_draft_solid_kib(state.settings.solid_kib);
    ui.set_draft_solid_group_mib(state.settings.solid_group_mib as i32);
    ui.set_advanced_open(false);
    ui.set_draft_dedup(state.settings.dedup);
    ui.set_draft_overwrite(state.settings.overwrite);
    ui.set_draft_output(SharedString::from(state.output_path.clone()));
    let start_mode = START_MODE_OPTIONS
        .iter()
        .position(|mode| *mode == state.preferences.start_mode)
        .unwrap_or(0) as i32;
    let history_limit = HISTORY_LIMIT_OPTIONS
        .iter()
        .position(|limit| *limit == state.history_limit)
        .unwrap_or(1) as i32;
    ui.set_draft_start_mode(start_mode);
    ui.set_draft_history_limit(history_limit);
}

fn read_draft(ui: &MainWindow) -> DraftSettings {
    DraftSettings {
        preset: ui.get_draft_preset(),
        level: ui.get_draft_level(),
        chunk: ui.get_draft_chunk(),
        threads: ui.get_draft_threads(),
        memory_mib: ui.get_draft_memory_mib(),
        max_seconds: ui.get_draft_max_seconds(),
        frame_mib: ui.get_draft_frame_mib(),
        solid_kib: ui.get_draft_solid_kib(),
        solid_group_mib: ui.get_draft_solid_group_mib(),
        strict_size: ui.get_draft_strict_size(),
        dedup: ui.get_draft_dedup(),
        overwrite: ui.get_draft_overwrite(),
        output: ui.get_draft_output().to_string(),
        start_mode: ui.get_draft_start_mode(),
        history_limit: ui.get_draft_history_limit(),
    }
}

// ========================================================================== //
// Navigation and archive operations                                          //
// ========================================================================== //

fn load_directory(state: &mut AppState, path: &Path, push_history: bool) -> Result<(), String> {
    let cleaned = clean_path(path);
    if !cleaned.is_dir() {
        return Err(i18n::tf(
            "不是文件夹：{path}",
            &[("path", display_path(&cleaned))],
        ));
    }
    let entries = scan_directory(&cleaned)?;
    if push_history {
        let key = path_key(&display_path(&cleaned));
        let current_key = path_key(&display_path(&state.current_dir));
        if key != current_key {
            state.history.truncate(state.history_index + 1);
            state.history.push(cleaned.clone());
            state.history_index = state.history.len() - 1;
        }
    }
    state.current_dir = cleaned;
    state.entries = entries;
    state.selected.clear();
    state.selection_label = i18n::tr("未选择项目");
    state.search_query.clear();
    state.archive_mode = false;
    state.archive_path = None;
    state.archive_info = None;
    state.archive_entries.clear();
    let current = state.current_dir.clone();
    ensure_tree_path(state, &current);
    invalidate_folder_sizes(state, false);
    if state.persist_preferences {
        state.preferences.last_dir = display_path(&state.current_dir);
        save_preferences_notice(state);
    }
    Ok(())
}

fn refresh_current_directory(state: &mut AppState) -> Result<(), String> {
    if state.archive_mode {
        if let Some(archive) = state.archive_path.clone() {
            return load_archive_into_state(state, Path::new(&archive));
        }
    }
    let entries = scan_directory(&state.current_dir)?;
    state.entries = entries;
    let current = state.current_dir.clone();
    ensure_tree_path(state, &current);
    invalidate_folder_sizes(state, true);
    Ok(())
}

fn close_archive_in_state(state: &mut AppState) {
    state.archive_mode = false;
    state.archive_path = None;
    state.archive_info = None;
    state.archive_entries.clear();
    state.search_query.clear();
    state.selected.clear();
    state.selection_label = i18n::tr("未选择项目");
    state.entries = scan_directory(&state.current_dir).unwrap_or_default();
    let current = state.current_dir.clone();
    ensure_tree_path(state, &current);
    invalidate_folder_sizes(state, false);
}

/// The archive index stores sizes for files, not aggregated directory totals.
/// Roll file sizes up (path-prefix based) so member folders show real sizes
/// without decompressing anything.
fn aggregate_archive_folder_sizes(entries: &mut [ArchiveEntryItem]) {
    let file_sizes: Vec<(String, u64)> = entries
        .iter()
        .filter(|entry| !entry.is_dir)
        .map(|entry| {
            (
                entry.path.replace('\\', "/").trim_matches('/').to_owned(),
                entry.size,
            )
        })
        .collect();
    for entry in entries {
        if entry.is_dir {
            let prefix = format!(
                "{}/",
                entry.path.replace('\\', "/").trim_matches('/').to_owned()
            );
            entry.size = file_sizes
                .iter()
                .filter(|(path, _)| path.starts_with(&prefix))
                .map(|(_, size)| *size)
                .fold(0u64, u64::saturating_add);
        }
    }
}

fn load_archive_into_state(state: &mut AppState, archive_path: &Path) -> Result<(), String> {
    let cleaned = clean_path(archive_path);
    if cleaned.to_str().is_none() { return Err(i18n::tr("当前路径不是有效的 Unicode 文本，无法安全打开")); }
    if !cleaned.is_file() {
        return Err(i18n::tf(
            "归档不存在：{path}",
            &[("path", display_path(&cleaned))],
        ));
    }
    let engine = state
        .engine
        .clone()
        .ok_or_else(|| i18n::tr("未找到 acompress 压缩引擎，无法读取归档"))?;
    let info = engine.info(&cleaned)?;
    let list = engine.list(&cleaned)?;
    let mut entries = Vec::new();
    for entry in list.entries {
        let is_dir = entry.kind != "file";
        let name = entry
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&entry.path)
            .to_string();
        entries.push(ArchiveEntryItem {
            path: entry.path,
            name,
            is_dir,
            size: entry.size,
        });
    }
    aggregate_archive_folder_sizes(&mut entries);
    let parent = cleaned.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let stem = cleaned
        .file_stem()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "restore".into());
    let mut restore = parent.join(format!("{stem}-restore"));
    let mut suffix = 2;
    while restore.exists() {
        restore = parent.join(format!("{stem}-restore-{suffix}"));
        suffix += 1;
    }
    state.archive_mode = true;
    state.archive_path = Some(display_path(&cleaned));
    state.archive_info = Some(info);
    state.archive_entries = entries;
    state.search_query.clear();
    state.selected.clear();
    state.selection_label = i18n::tr("未选择项目");
    state.extract_path = display_path(&restore);
    invalidate_folder_sizes(state, false);
    Ok(())
}

fn preview_member(ui: &MainWindow, state: &mut AppState, member: &str) {
    let Some(archive) = state.archive_path.clone() else {
        return;
    };
    if !is_previewable(member) {
        toast_state(state, i18n::tr("此类型暂不支持文本预览，请解压后查看。").as_str(), true);
        return;
    }
    let Some(engine) = state.engine.clone() else {
        toast_state(state, i18n::tr("未找到 acompress 压缩引擎，无法预览").as_str(), true);
        return;
    };
    // cat decodes the whole member, solid block or V9 physical objects
    // before truncation. Limit synchronous preview by actual decode volume.
    let file = state.archive_entries.iter().find(|e| e.path == member);
    let group_too_large = state.archive_info.as_ref().is_some_and(|info| member_preview_exceeds_budget(info, member));
    if file.is_none_or(|e| e.is_dir || e.size > 2*1024*1024) || group_too_large {
        toast_state(state, i18n::tr("该成员或固实组较大，请使用「提取选中文件」，不在界面同步预览。").as_str(), false);
        return;
    }
    match engine.cat(Path::new(&archive), member, 24000) {
        Ok(text) => {
            ui.set_preview_name(SharedString::from(member));
            ui.set_preview_text(SharedString::from(text));
            ui.set_preview_open(true);
            state.toast.clear();
            state.toast_until = None;
        }
        Err(error) => toast_state(
            state,
            i18n::tf("无法预览该成员：{error}", &[("error", error)]).as_str(),
            true,
        ),
    }
}

// ========================================================================== //
// Worker jobs                                                                //
// ========================================================================== //

fn next_history_task_id(state: &mut AppState) -> u64 {
    let id = state.next_task_id;
    state.next_task_id = state.next_task_id.saturating_add(1);
    id
}

fn task_cancel_requested(task: &HistoryTask) -> bool {
    task.live
        .as_ref()
        .and_then(|live| live.lock().ok().map(|job| job.requested))
        .unwrap_or(false)
}

fn history_archive_name(archive: &Path) -> String {
    archive
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| display_path(archive))
}

fn start_compression(
    ui: &MainWindow,
    state: &mut AppState,
    sender: &mpsc::Sender<JobResult>,
    inputs: Vec<PathBuf>,
    output: PathBuf,
    settings: CompressionSettings,
    queue_layout: Option<QueueTree>,
) {
    let Some(engine) = state.engine.clone() else {
        toast_state(state, i18n::tr("未找到 acompress 压缩引擎，无法开始压缩。").as_str(), true);
        apply_state(ui, state);
        return;
    };
    let input_count = queue_layout.as_ref().map(|tree| tree.roots.len()).unwrap_or(inputs.len());
    if input_count == 0 {
        toast_state(state, i18n::tr("请先添加要压缩的文件或文件夹。").as_str(), true);
        apply_state(ui, state);
        return;
    }
    if output.as_os_str().is_empty() {
        toast_state(state, i18n::tr("输出归档路径为空，请在“设置”中填写。").as_str(), true);
        apply_state(ui, state);
        return;
    }
    let label_name = output
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "归档.acp".into());
    if output_reserved_by_running_task(state, &output)
        || state.active_extract_plans.values().any(|plan| plan.blocks_file(&output))
        || state.active_compress_inputs.values().flatten().any(|input| platform_ui::output_conflict(&output, input).is_some()) {
        toast_state(state, i18n::tr("目标路径正在被其他任务读取或写入，请更换路径或等待任务完成。"), true);
        apply_state(ui, state);
        return;
    }
    if inputs.iter().any(|input| state.active_extract_plans.values().any(|plan| plan.interferes_with_input(input))
        || state.history_tasks.iter().any(|task| task.status == TaskStatus::Running && task.kind == TaskKind::Compress
            && platform_ui::output_conflict(Path::new(&task.archive), input).is_some())) {
        toast_state(state, i18n::tr("输入路径正在被其他任务写入，请等待任务完成。"), true);
        apply_state(ui, state);
        return;
    }
    if output.is_dir() {
        toast_state(state, i18n::tr("归档目标不能是目录，请选择文件路径。"), true);
        apply_state(ui, state);
        return;
    }
    for input in &inputs {
        if let Some(inside) = platform_ui::output_conflict(&output, input) {
            let message = if inside { i18n::tr("归档不能保存在已选文件夹内部，请更换输出路径。") }
                else { i18n::tr("输出与输入为同一路径，请另选归档。") };
            toast_state(state, message, true);
            apply_state(ui, state);
            return;
        }
    }
    if output.exists() && !settings.overwrite {
        toast_state(
            state,
            i18n::tf(
                "目标已存在：{name}。请在“设置”中开启“覆盖已有归档”后重试。",
                &[("name", label_name.clone())],
            )
            .as_str(),
            true,
        );
        apply_state(ui, state);
        return;
    }
    if output.exists() && settings.overwrite && !confirm_replace(&output) {
        return;
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(error) = fs::create_dir_all(parent) {
                toast_state(
                    state,
                    i18n::tf("无法创建输出目录：{error}", &[("error", error.to_string())]).as_str(),
                    true,
                );
                apply_state(ui, state);
                return;
            }
        }
    }

    let task_id = next_history_task_id(state);
    let live = Arc::new(Mutex::new(LiveJob::default()));
    let output_display = display_path(&output);
    let preset_index = settings.preset.min(PRESET_NAMES.len() - 1);
    let task = HistoryTask {
        id: task_id,
        kind: TaskKind::Compress,
        name: label_name.clone(),
        archive: output_display.clone(),
        target: output_display.clone(),
        member: String::new(),
        status: TaskStatus::Running,
        started_clock: local_clock_now(),
        wall_seconds: None,
        elapsed_ms: None,
        preset: PRESET_NAMES[preset_index].into(),
        level: 0,
        chunk: if settings.frame_mib == 0 { "自动".into() } else { format!("{} MiB", settings.frame_mib) },
        threads: settings.threads,
        dedup: false,
        overwrite: settings.overwrite,
        strict: settings.strict_size,
        memory_mib: settings.memory_mib,
        max_seconds: settings.max_seconds,
        solid_kib: settings.solid_kib,
        solid_group_mib: if settings.solid_kib == -1 { 0 } else { settings.solid_group_mib },
        input_count,
        raw_bytes: None,
        archive_bytes: None,
        chunks: None,
        files: None,
        saving: None,
        ratio: None,
        graphs: String::new(),
        graph_uses: Vec::new(),
        error: String::new(),
        read: false,
        live: Some(live.clone()),
        started_at: Some(Instant::now()),
    };
    state.active_compress_inputs.insert(task_id, inputs.clone());
    state.history_tasks.insert(0, task);
    if state.history_open {
        state.history_selected = Some(task_id);
    }
    prune_history(state);
    // Auto output paths move to the next free name so the next compression
    // task does not collide with this running task's archive.
    if !state.output_custom {
        ensure_output_path(state);
    }
    log_event(
        state,
        i18n::tf(
            "开始压缩：{name}（{count} 个项目）",
            &[
                ("name", label_name.clone()),
                ("count", input_count.to_string()),
            ],
        ),
    );
    toast_state(
        state,
        i18n::tf(
            "已开始压缩：{name}，进度见顶部「历史」",
            &[("name", label_name.clone())],
        )
        .as_str(),
        false,
    );
    apply_state(ui, state);

    let sender = sender.clone();
    std::thread::spawn(move || {
        let result = (|| {
            if let Some(tree) = queue_layout {
                if tree.roots.iter().any(QueueItem::requires_stage) {
                    live.lock().unwrap().stage = "prepare_queue".into();
                }
                let prepared = queue_tree::prepare_inputs(&tree, &output,
                    || live.lock().unwrap().requested,
                    |path| {
                        let mut job = live.lock().unwrap();
                        job.stage = "prepare_queue".into();
                        job.current = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                    })?;
                // Keep the staging directory alive until the compressor exits.
                engine.compress(&prepared.paths, &output, &settings, &live)
            } else {
                engine.compress(&inputs, &output, &settings, &live)
            }
        })().map(|report| (report, output_display));
        let _ = sender.send(JobResult::Compress { task_id, result });
    });
}

fn start_verify(
    ui: &MainWindow,
    state: &mut AppState,
    sender: &mpsc::Sender<JobResult>,
) {
    let Some(archive) = state.archive_path.clone() else {
        return;
    };
    let Some(engine) = state.engine.clone() else {
        toast_state(state, i18n::tr("未找到 acompress 压缩引擎，无法校验").as_str(), true);
        apply_state(ui, state);
        return;
    };
    if archive_being_written(state, Path::new(&archive)) {
        toast_state(state, i18n::tr("归档正在被其他任务写入，请等待任务完成。"), true);
        apply_state(ui, state);
        return;
    }
    let task_id = next_history_task_id(state);
    let name = history_archive_name(Path::new(&archive));
    let task = HistoryTask {
        id: task_id,
        kind: TaskKind::Verify,
        name: name.clone(),
        archive: archive.clone(),
        target: String::new(),
        member: String::new(),
        status: TaskStatus::Running,
        started_clock: local_clock_now(),
        wall_seconds: None,
        elapsed_ms: None,
        preset: String::new(),
        level: 0,
        chunk: String::new(),
        threads: 0,
        dedup: false,
        overwrite: false,
        strict: false,
        memory_mib: 0,
        max_seconds: 0,
        solid_kib: 0,
        solid_group_mib: 0,
        input_count: 0,
        raw_bytes: None,
        archive_bytes: None,
        chunks: None,
        files: None,
        saving: None,
        ratio: None,
        graphs: String::new(),
        graph_uses: Vec::new(),
        error: String::new(),
        read: false,
        live: None,
        started_at: Some(Instant::now()),
    };
    state.history_tasks.insert(0, task);
    if state.history_open {
        state.history_selected = Some(task_id);
    }
    prune_history(state);
    log_event(state, i18n::tf("开始校验：{name}", &[("name", name.clone())]));
    toast_state(
        state,
        i18n::tf("已开始校验：{name}，进度见顶部「历史」", &[("name", name.clone())]).as_str(),
        false,
    );
    apply_state(ui, state);
    let sender = sender.clone();
    std::thread::spawn(move || {
        let result = engine.test(Path::new(&archive));
        let _ = sender.send(JobResult::Verify { task_id, archive, result });
    });
}

fn start_extract(
    only_selected: bool,
    ui: &MainWindow,
    state: &mut AppState,
    sender: &mpsc::Sender<JobResult>,
) {
    let Some(archive) = state.archive_path.clone() else {
        return;
    };
    let target = ui.get_extract_path().trim().to_string();
    if target.is_empty() {
        toast_state(state, i18n::tr("请先选择解压目标目录。").as_str(), true);
        apply_state(ui, state);
        return;
    }
    let Some(engine) = state.engine.clone() else {
        toast_state(state, i18n::tr("未找到 acompress 压缩引擎，无法解压").as_str(), true);
        apply_state(ui, state);
        return;
    };
    let member = if only_selected {
        match state.archive_entries.iter().find(|e| e.path == state.selected && !e.is_dir) {
            Some(entry) => Some(entry.path.clone()),
            None => {
                toast_state(state, i18n::tr("请选择一个归档内的文件。").as_str(), true);
                apply_state(ui, state);
                return;
            }
        }
    } else {
        None
    };
    let threads = state.settings.threads;
    let overwrite = ui.get_extract_overwrite();
    let target_path = clean_path(Path::new(&target));
    if target_path.exists() && !target_path.is_dir() {
        toast_state(state, i18n::tr("解压目标不是文件夹，请重新选择。").as_str(), true);
        apply_state(ui, state);
        return;
    }
    if archive_being_written(state, Path::new(&archive)) {
        toast_state(state, i18n::tr("归档正在被其他任务写入，请等待任务完成。"), true);
        apply_state(ui, state);
        return;
    }
    let planned = state.archive_entries.iter()
        .filter(|entry| member.as_ref().is_none_or(|name| &entry.path == name))
        .map(|entry| (entry.path.as_str(), entry.is_dir));
    let plan = match platform_ui::ExtractionPlan::build(&target_path, planned) {
        Ok(plan) => plan,
        Err(path) => {
            toast_state(state, i18n::tf("不安全的解压路径：{path}", &[("path", path)]), true);
            apply_state(ui, state);
            return;
        }
    };
    if plan.blocks_file(Path::new(&archive)) {
        toast_state(state, i18n::tr("解压目标会覆盖源归档，请选择其他目录。"), true);
        apply_state(ui, state);
        return;
    }
    if state.history_tasks.iter().any(|task| task.status == TaskStatus::Running
        && plan.blocks_file(Path::new(&task.archive)))
        || state.active_extract_plans.values().any(|running| plan.conflicts_with(running))
        || state.active_compress_inputs.values().flatten().any(|input| plan.interferes_with_input(input)) {
        toast_state(state, i18n::tr("解压目标与其他运行中任务冲突，请更换路径或等待任务完成。"), true);
        apply_state(ui, state);
        return;
    }
    if overwrite && target_path.exists() && !confirm_replace(&target_path) {
        return;
    }
    if let Err(error) = fs::create_dir_all(&target_path) {
        toast_state(
            state,
            i18n::tf("无法创建解压目录：{error}", &[("error", error.to_string())]).as_str(),
            true,
        );
        apply_state(ui, state);
        return;
    }
    state.extract_path = display_path(&target_path);
    let target_display = display_path(&target_path);
    let task_id = next_history_task_id(state);
    let name = history_archive_name(Path::new(&archive));
    let task = HistoryTask {
        id: task_id,
        kind: TaskKind::Extract,
        name: name.clone(),
        archive: archive.clone(),
        target: target_display.clone(),
        member: member.clone().unwrap_or_default(),
        status: TaskStatus::Running,
        started_clock: local_clock_now(),
        wall_seconds: None,
        elapsed_ms: None,
        preset: String::new(),
        level: 0,
        chunk: String::new(),
        threads,
        dedup: false,
        overwrite,
        strict: false,
        memory_mib: 0,
        max_seconds: 0,
        solid_kib: 0,
        solid_group_mib: 0,
        input_count: 0,
        raw_bytes: None,
        archive_bytes: None,
        chunks: None,
        files: None,
        saving: None,
        ratio: None,
        graphs: String::new(),
        graph_uses: Vec::new(),
        error: String::new(),
        read: false,
        live: None,
        started_at: Some(Instant::now()),
    };
    state.active_extract_plans.insert(task_id, plan);
    state.history_tasks.insert(0, task);
    if state.history_open {
        state.history_selected = Some(task_id);
    }
    prune_history(state);
    log_event(
        state,
        i18n::tf(
            "开始解压：{name} → {target}",
            &[("name", name.clone()), ("target", target_display.clone())],
        ),
    );
    toast_state(
        state,
        i18n::tf("已开始解压：{name}，进度见顶部「历史」", &[("name", name.clone())]).as_str(),
        false,
    );
    apply_state(ui, state);
    let sender = sender.clone();
    std::thread::spawn(move || {
        let result = engine.decompress(
            Path::new(&archive),
            &target_path,
            overwrite,
            threads,
            member.as_deref(),
        );
        let _ = sender.send(JobResult::Extract { task_id, target: target_display, result });
    });
}

fn fill_result(state: &mut AppState, report: &CompressReport, output: &str) {
    let output_path = Path::new(output);
    let dir = output_path
        .parent()
        .map(display_path)
        .unwrap_or_default();
    let name = output_path
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| output.to_string());
    let raw = report.raw_bytes;
    let archive_bytes = report.archive_bytes;
    let saving = saving_label(raw, archive_bytes);
    let info = ResultInfo {
        name: name.clone(),
        dir: dir.clone(),
        raw: format_bytes(raw),
        archive: format_bytes(archive_bytes),
        saving,
        ratio: ratio_label(raw, archive_bytes),
        elapsed: format_ms(report.elapsed_ms),
        files: report.files.to_string(),
        blocks: report.chunks.to_string(),
        graphs: graph_summary(&report.graphs),
        graph_uses: report.graphs.clone(),
    };
    log_event(
        state,
        i18n::tf(
            "压缩完成：{raw} → {archive}，{elapsed}，{files} 个文件 / {blocks} 块\n{output}",
            &[
                ("raw", info.raw.clone()),
                ("archive", info.archive.clone()),
                ("elapsed", info.elapsed.clone()),
                ("files", info.files.clone()),
                ("blocks", info.blocks.clone()),
                ("output", output.to_string()),
            ],
        ),
    );
    state.last_archive = Some(output.to_string());
    state.last_result = Some(info);
}

fn result_info_from_task(task: &HistoryTask) -> Option<ResultInfo> {
    if task.kind != TaskKind::Compress || task.status != TaskStatus::Completed {
        return None;
    }
    let output_path = Path::new(&task.archive);
    let dir = output_path.parent().map(display_path).unwrap_or_default();
    let raw = task.raw_bytes.unwrap_or(0);
    let archive_bytes = task.archive_bytes.unwrap_or(0);
    Some(ResultInfo {
        name: task.name.clone(),
        dir,
        raw: format_bytes(raw),
        archive: format_bytes(archive_bytes),
        saving: task.saving.clone().unwrap_or_else(|| saving_label(raw, archive_bytes)),
        ratio: task.ratio.clone().unwrap_or_else(|| ratio_label(raw, archive_bytes)),
        elapsed: task.elapsed_ms.map(format_ms).unwrap_or_else(|| "—".into()),
        files: task.files.unwrap_or(0).to_string(),
        blocks: task.chunks.unwrap_or(0).to_string(),
        graphs: task_graphs_text(task),
        graph_uses: task.graph_uses.clone(),
    })
}

fn handle_job_result(ui: &MainWindow, state: &Arc<Mutex<AppState>>, result: JobResult) {
    let mut guard = state.lock().unwrap();
    match result {
        JobResult::Compress { task_id, result } => {
            guard.active_compress_inputs.remove(&task_id);
            let now = Instant::now();
            let viewing = guard.history_open && guard.history_selected == Some(task_id);
            let cancelled = guard
                .history_tasks
                .iter()
                .find(|task| task.id == task_id)
                .map(task_cancel_requested)
                .unwrap_or(false);
            let name = guard
                .history_tasks
                .iter()
                .find(|task| task.id == task_id)
                .map(|task| task.name.clone())
                .unwrap_or_default();
            match result {
                Ok((report, output)) => {
                    fill_result(&mut guard, &report, &output);
                    if let Some(task) = guard.history_tasks.iter_mut().find(|task| task.id == task_id) {
                        let raw = report.raw_bytes;
                        let archive_bytes = report.archive_bytes;
                        task.status = TaskStatus::Completed;
                        task.archive = output.clone();
                        task.raw_bytes = Some(raw);
                        task.archive_bytes = Some(archive_bytes);
                        task.chunks = Some(report.chunks);
                        task.files = Some(report.files);
                        task.elapsed_ms = Some(report.elapsed_ms);
                        task.saving = Some(saving_label(raw, archive_bytes));
                        task.ratio = Some(ratio_label(raw, archive_bytes));
                        task.graphs = graph_summary(&report.graphs);
                        task.graph_uses = report.graphs.clone();
                        task.error.clear();
                        task_finish(task, now, viewing);
                    }
                    toast_state(
                        &mut guard,
                        i18n::tf(
                            "压缩完成：{name}，可在顶部「历史」查看进度、计算图与摘要",
                            &[("name", name.clone())],
                        )
                        .as_str(),
                        false,
                    );
                }
                Err(error) => {
                    if let Some(task) = guard.history_tasks.iter_mut().find(|task| task.id == task_id) {
                        task.status = if cancelled { TaskStatus::Cancelled } else { TaskStatus::Failed };
                        if !cancelled {
                            task.error = error.clone();
                        }
                        task_finish(task, now, viewing);
                    }
                    if cancelled {
                        log_event(
                            &mut guard,
                            i18n::tf("已取消压缩：{name}", &[("name", name.clone())]),
                        );
                        toast_state(&mut guard, i18n::tr("已取消压缩任务").as_str(), false);
                    } else {
                        log_event(
                            &mut guard,
                            i18n::tf("压缩失败：{error}", &[("error", error.clone())]),
                        );
                        toast_state(
                            &mut guard,
                            i18n::tf("压缩失败：{error}", &[("error", error.clone())]).as_str(),
                            true,
                        );
                    }
                }
            }
        }
        JobResult::Verify { task_id, archive, result } => {
            let now = Instant::now();
            let viewing = guard.history_open && guard.history_selected == Some(task_id);
            match result {
                Ok(report) => {
                    let passed = report.ok && report.checksum;
                    if let Some(task) = guard.history_tasks.iter_mut().find(|task| task.id == task_id) {
                        task.status = if passed { TaskStatus::Completed } else { TaskStatus::Failed };
                        task.raw_bytes = Some(report.raw_bytes);
                        task.chunks = Some(report.chunks);
                        task.files = Some(report.files);
                        if !passed {
                            task.error = i18n::tf(
                                "校验未通过（checksum={checksum}）",
                                &[("checksum", report.checksum.to_string())],
                            );
                        }
                        task_finish(task, now, viewing);
                    }
                    if passed {
                        log_event(
                            &mut guard,
                            i18n::tf(
                                "校验通过：{chunks} 个块、{files} 个文件，{raw}",
                                &[
                                    ("chunks", report.chunks.to_string()),
                                    ("files", report.files.to_string()),
                                    ("raw", format_bytes(report.raw_bytes)),
                                ],
                            ),
                        );
                        toast_state(
                            &mut guard,
                            i18n::tf(
                                "校验通过：{chunks} 个块、{files} 个文件，{raw}。",
                                &[
                                    ("chunks", report.chunks.to_string()),
                                    ("files", report.files.to_string()),
                                    ("raw", format_bytes(report.raw_bytes)),
                                ],
                            )
                            .as_str(),
                            false,
                        );
                    } else {
                        toast_state(
                            &mut guard,
                            i18n::tf(
                                "校验未通过：{archive}（checksum={checksum}）",
                                &[
                                    ("archive", archive.clone()),
                                    ("checksum", report.checksum.to_string()),
                                ],
                            )
                            .as_str(),
                            true,
                        );
                    }
                }
                Err(error) => {
                    if let Some(task) = guard.history_tasks.iter_mut().find(|task| task.id == task_id) {
                        task.status = TaskStatus::Failed;
                        task.error = error.clone();
                        task_finish(task, now, viewing);
                    }
                    toast_state(
                        &mut guard,
                        i18n::tf("校验失败：{error}", &[("error", error.clone())]).as_str(),
                        true,
                    );
                }
            }
        }
        JobResult::Extract { task_id, target, result } => {
            guard.active_extract_plans.remove(&task_id);
            let now = Instant::now();
            let viewing = guard.history_open && guard.history_selected == Some(task_id);
            match result {
                Ok(()) => {
                    if let Some(task) = guard.history_tasks.iter_mut().find(|task| task.id == task_id) {
                        task.status = TaskStatus::Completed;
                        task.error.clear();
                        task_finish(task, now, viewing);
                    }
                    log_event(
                        &mut guard,
                        i18n::tf("已解压到：{target}", &[("target", target.clone())]),
                    );
                    toast_state(
                        &mut guard,
                        i18n::tf("已解压到：{target}", &[("target", target.clone())]).as_str(),
                        false,
                    );
                }
                Err(error) => {
                    if let Some(task) = guard.history_tasks.iter_mut().find(|task| task.id == task_id) {
                        task.status = TaskStatus::Failed;
                        task.error = error.clone();
                        task_finish(task, now, viewing);
                    }
                    toast_state(
                        &mut guard,
                        i18n::tf("解压失败：{error}", &[("error", error.clone())]).as_str(),
                        true,
                    );
                }
            }
        }
    }
    save_history(&guard);
    apply_state(ui, &guard);
}

// ========================================================================== //
// Main                                                                       //
// ========================================================================== //

fn main() -> Result<(), slint::PlatformError> {
    let mut cli_engine: Option<PathBuf> = None;
    let mut cli_path: Option<PathBuf> = None;
    let mut cli_archive: Option<PathBuf> = None;
    let mut cli_dark = false;
    let mut cli_check_engine = false;
    let args: Vec<std::ffi::OsString> = env::args_os().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        match args[index].to_str().unwrap_or("") {
            "--engine" => {
                if index + 1 < args.len() {
                    cli_engine = Some(PathBuf::from(&args[index + 1]));
                    index += 1;
                }
            }
            "--path" => {
                if index + 1 < args.len() {
                    cli_path = Some(PathBuf::from(&args[index + 1]));
                    index += 1;
                }
            }
            "--open" if index + 1 < args.len() => { index += 1; cli_archive = Some(PathBuf::from(&args[index])); }
            "--dark" => cli_dark = true,
            "--check-engine" => cli_check_engine = true,
            "--version" => {
                println!("ac-desktop-native {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            path if !path.starts_with('-') && Path::new(path).is_file()
                && Path::new(path).extension().and_then(|v| v.to_str()).is_some_and(|v| v.eq_ignore_ascii_case("acp")) => {
                cli_archive.get_or_insert_with(|| PathBuf::from(path));
            }
            _ => {}
        }
        index += 1;
    }

    let preferences = load_preferences();
    if let Some(index) = i18n::find_locale(&preferences.language) {
        i18n::set_active(index);
    }
    let engine = Engine::locate(cli_engine);
    // Headless packaged-engine discovery diagnostic, used by native QA.
    if cli_check_engine {
        if let Some(engine) = engine {
            match engine.run_bytes(&["--version".into()]) {
                Ok(bytes) => {
                    println!("{}", serde_json::json!({"path": engine.path, "version": String::from_utf8_lossy(&bytes).trim()}));
                    return Ok(());
                }
                Err(error) => eprintln!("{error}"),
            }
        } else { eprintln!("acompress not found"); }
        std::process::exit(1);
    }
    // Guard before constructing AppState or a native window; headless
    // diagnostics above are unaffected.
    let instance = match single_instance::begin(cli_archive.as_deref()) {
        Ok(single_instance::Instance::Primary(owner)) => owner,
        Ok(single_instance::Instance::Forwarded) => return Ok(()),
        Err(error) => {
            let detail = i18n::tf("已有窗口或无法建立单实例：{error}", &[("error", error.to_string())]);
            rfd::MessageDialog::new().set_title("Context Archive")
                .set_description(&detail).set_level(rfd::MessageLevel::Warning).show();
            return Ok(());
        }
    };
    let start = cli_path.filter(|p| p.to_str().is_some()).or_else(|| cli_archive.as_deref().and_then(Path::parent).map(Path::to_path_buf))
        .or_else(|| env::var_os("AC_NATIVE_PATH").map(PathBuf::from))
        .unwrap_or_else(|| preferences.resolve_start());
    let dark = cli_dark || preferences.theme == "dark";
    let state = Arc::new(Mutex::new(AppState::new_with_preferences(start, engine, dark, preferences)));
    let (sender, receiver) = mpsc::channel::<JobResult>();

    let ui = MainWindow::new()?;
    i18n::apply_to_slint();
    ui.set_hard_memory_supported(platform_ui::HARD_MEMORY_LIMIT);
    ui.set_cooperative_cancel_supported(platform_ui::COOPERATIVE_CANCEL);
    let theme = ui.global::<Theme>();
    #[cfg(target_os = "macos")]
    { theme.set_ui_font("PingFang SC".into()); theme.set_mono_font("Menlo".into()); }
    #[cfg(target_os = "linux")]
    { theme.set_ui_font("Noto Sans CJK SC".into()); theme.set_mono_font("monospace".into()); }
    #[cfg(windows)]
    { theme.set_ui_font("Microsoft YaHei UI".into()); theme.set_mono_font("Cascadia Mono".into()); }
    // Native window close is disabled only while a job still owns its engine
    // child process. No force-killing Unix children and leaving staging files.
    {
        let state = state.clone(); let weak = ui.as_weak();
        ui.window().on_close_requested(move || {
            let mut guard = state.lock().unwrap();
            if guard.history_tasks.iter().any(|t| t.status == TaskStatus::Running) {
                if let Some(ui) = weak.upgrade() {
                    toast_state(&mut guard, &i18n::tr("请等待运行中的任务完成后再关闭窗口"), true);
                    apply_state(&ui, &guard);
                }
                slint::CloseRequestResponse::KeepWindowShown
            } else { slint::CloseRequestResponse::HideWindow }
        });
    }

    {
        let mut guard = state.lock().unwrap();
        if let Some(archive) = cli_archive {
            if let Err(e) = load_archive_into_state(&mut guard, &archive) { toast_state(&mut guard,e,true); }
        }
        apply_state(&ui, &guard);
    }

    let register = |ui: &MainWindow| {
        let weak = ui.as_weak();
        ui.on_back({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                if st.archive_mode {
                    close_archive_in_state(st);
                } else if st.history_index > 0 {
                    let destination = st.history_index - 1;
                    let path = st.history[destination].clone();
                    match load_directory(st, &path, false) {
                        Ok(()) => st.history_index = destination,
                        Err(error) => toast_state(st, error, true),
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_forward({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                if !st.archive_mode && st.history_index + 1 < st.history.len() {
                    let destination = st.history_index + 1;
                    let path = st.history[destination].clone();
                    match load_directory(st, &path, false) {
                        Ok(()) => st.history_index = destination,
                        Err(error) => toast_state(st, error, true),
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_up({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                if st.archive_mode {
                    return;
                }
                if let Some(parent) = st.current_dir.parent() {
                    let parent = parent.to_path_buf();
                    if let Err(error) = load_directory(st, &parent, true) {
                        toast_state(st, error, true);
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_navigate({
            let weak = weak.clone();
            let state = state.clone();
            move |value| ui_locked(&weak, &state, |ui, st| {
                let text = value.trim().trim_matches('"').to_string();
                if text.is_empty() {
                    return;
                }
                let path = PathBuf::from(&text);
                if path.is_file() {
                    if text.to_lowercase().ends_with(".acp") {
                        match load_archive_into_state(st, &path) {
                            Ok(()) => apply_state(ui, st),
                            Err(error) => {
                                toast_state(st, error, true);
                                apply_state(ui, st);
                            }
                        }
                    } else {
                        let (added, skipped) = add_paths_to_queue(st, &[clean_path(&path)]);
                        if added > 0 && skipped == 0 {
                            toast_state(st, i18n::tr("已加入压缩清单").as_str(), false);
                        }
                        apply_state(ui, st);
                    }
                    return;
                }
                if let Err(error) = load_directory(st, &path, true) {
                    toast_state(st, error, true);
                }
                apply_state(ui, st);
            })
        });
        ui.on_tree_toggle({
            let weak = weak.clone();
            let state = state.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                let path = path.to_string();
                let key = path_key(&path);
                if key == "pc:" {
                    if st.tree_expanded.contains("pc:") {
                        st.tree_expanded.remove("pc:");
                    } else {
                        st.tree_expanded.insert("pc:".into());
                    }
                } else if st.tree_expanded.contains(&key) {
                    st.tree_expanded.remove(&key);
                } else {
                    match list_tree_children(Path::new(&path)) {
                        Ok(children) => {
                            st.tree_cache.insert(key.clone(), children);
                            st.tree_expanded.insert(key);
                        }
                        Err(error) => {
                            toast_state(st, error, true);
                        }
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_tree_navigate({
            let weak = weak.clone();
            let state = state.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                let path = path.to_string();
                if path_key(&path) == "pc:" {
                    if st.tree_expanded.contains("pc:") {
                        st.tree_expanded.remove("pc:");
                    } else {
                        st.tree_expanded.insert("pc:".into());
                    }
                    apply_state(ui, st);
                    return;
                }
                if let Err(error) = load_directory(st, Path::new(&path), true) {
                    toast_state(st, error, true);
                }
                apply_state(ui, st);
            })
        });
        ui.on_tree_refresh({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.drives = list_drives();
                st.quick_links = list_quick_access();
                st.tree_cache.clear();
                st.tree_expanded.clear();
                st.tree_expanded.insert("pc:".into());
                if let Err(error) = refresh_current_directory(st) {
                    toast_state(st, error, true);
                }
                let current = st.current_dir.clone();
                ensure_tree_path(st, &current);
                apply_state(ui, st);
            })
        });
        ui.on_select_file({
            let weak = weak.clone();
            let state = state.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                let path = path.to_string();
                // Single-clicking an ACP archive opens it, so the toolbar's
                // extract/verify actions light up right away (matching the
                // behaviour users expect from an archive manager).
                if !st.archive_mode
                    && path.to_lowercase().ends_with(".acp")
                    && Path::new(&path).is_file()
                {
                    match load_archive_into_state(st, Path::new(&path)) {
                        Ok(()) => {
                            st.toast.clear();
                            st.toast_until = None;
                        }
                        Err(error) => {
                            st.selected = path.clone();
                            st.selection_label = select_label_for(st, &path);
                            toast_state(st, error, true);
                        }
                    }
                    apply_state(ui, st);
                    return;
                }
                st.selected = path.clone();
                st.selection_label = select_label_for(st, &path);
                ui.set_selected_path(SharedString::from(path));
                ui.set_selection_label(SharedString::from(st.selection_label.clone()));
            })
        });
        ui.on_open_file({
            let weak = weak.clone();
            let state = state.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                let path = path.to_string();
                if st.archive_mode {
                    st.selected = path.clone();
                    st.selection_label = select_label_for(st, &path);
                    if st.archive_entries.iter().any(|entry| entry.path == path && entry.is_dir) {
                        toast_state(st, i18n::tr("这是归档中的目录。使用解压全部还原目录结构。"), false);
                    } else {
                        preview_member(ui, st, &path);
                    }
                    apply_state(ui, st);
                    return;
                }
                let path_buf = PathBuf::from(&path);
                if path_buf.is_dir() {
                    if let Err(error) = load_directory(st, &path_buf, true) {
                        toast_state(st, error, true);
                    }
                } else if path.to_lowercase().ends_with(".acp") {
                    match load_archive_into_state(st, &path_buf) {
                        Ok(()) => {
                            st.toast.clear();
                            st.toast_until = None;
                        }
                        Err(error) => toast_state(st, error, true),
                    }
                } else {
                    let (added, skipped) = add_paths_to_queue(st, &[clean_path(&path_buf)]);
                    if added > 0 && skipped == 0 {
                        st.selection_label = i18n::tf(
                            "已选择：{name}",
                            &[(
                                "name",
                                path_buf
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default(),
                            )],
                        );
                        st.selected = path.clone();
                    } else if skipped > 0 {
                        // already in queue: leave a quiet selection
                        st.selected = path.clone();
                        st.selection_label = select_label_for(st, &path);
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_toggle_queue({
            let weak = weak.clone();
            let state = state.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                let path = path.to_string();
                toggle_queue_path(st, &path);
                apply_state(ui, st);
            })
        });
        ui.on_select_queue({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                if st.queue.find_current(id.as_str()).is_some() {
                    st.queue_selection = id.to_string();
                    ui.set_queue_selected(id.clone());
                }
            })
        });
        ui.on_open_queue({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                if let Some(item) = st.queue.find_current(id.as_str()) {
                    if !item.is_dir {
                        st.queue_selection = id.to_string();
                    } else {
                        match st.queue.open(id.as_str()) {
                            Ok(()) => {
                                st.queue_selection.clear();
                                ui.set_queue_folder_open(false);
                            }
                            Err(error) => toast_state(st, error, true),
                        }
                    }
                    apply_state(ui, st);
                }
            })
        });
        ui.on_queue_up({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.queue.up();
                st.queue_selection.clear();
                ui.set_queue_folder_open(false);
                apply_state(ui, st);
            })
        });
        ui.on_queue_home({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.queue.home();
                st.queue_selection.clear();
                ui.set_queue_folder_open(false);
                apply_state(ui, st);
            })
        });
        ui.on_create_queue_folder({
            let weak = weak.clone();
            let state = state.clone();
            move |name| ui_locked(&weak, &state, |ui, st| {
                match st.queue.new_folder(name.as_str().trim()) {
                    Ok(()) => {
                        ensure_output_path(st);
                        ui.set_queue_folder_open(false);
                        ui.set_queue_folder_name(SharedString::default());
                    }
                    Err(error) => toast_state(st, error, true),
                }
                apply_state(ui, st);
            })
        });
        ui.on_remove_queue({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                if st.queue.remove(id.as_str()) {
                    if st.queue_selection == id.as_str() { st.queue_selection.clear(); }
                    ensure_output_path(st);
                }
                apply_state(ui, st);
            })
        });
        ui.on_clear_queue({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.queue.clear();
                st.queue_selection.clear();
                ui.set_queue_folder_open(false);
                if !st.output_custom { st.output_path.clear(); }
                apply_state(ui, st);
            })
        });
        ui.on_reorder_queue({
            let weak = weak.clone();
            let state = state.clone();
            move |source, target| ui_locked(&weak, &state, |ui, st| {
                if source >= 0 && target >= 0 && st.queue.reorder(source as usize, target as usize) {
                    ensure_output_path(st);
                    apply_state(ui, st);
                }
            })
        });
        ui.on_queue_source_index({
            let state = state.clone();
            move |data| {
                let Some(text) = data.plain_text().ok() else { return -1 };
                if !text.as_str().starts_with(ID_PREFIX) { return -1 }
                state.lock().ok().and_then(|st| st.queue.current().iter()
                    .position(|item| st.queue.id(item) == text.as_str()))
                    .map(|index| index as i32).unwrap_or(-1)
            }
        });
        ui.on_choose_files({
            let weak = weak.clone();
            let state = state.clone();
            move || {
                let folder = {
                    let guard = state.lock().unwrap();
                    guard.current_dir.clone()
                };
                let picked = rfd::FileDialog::new()
                    .set_directory(&folder)
                    .set_title(i18n::tr("选择要压缩的文件"))
                    .pick_files();
                if let Some(files) = picked {
                    ui_locked(&weak, &state, |ui, st| {
                        st.history_open = false;
                        if st.archive_mode {
                            close_archive_in_state(st);
                        }
                        let (added, skipped) = add_paths_to_queue(st, &files);
                        if added > 0 && skipped == 0 {
                            toast_state(
                                st,
                                i18n::tf(
                                    "已加入压缩清单：{count} 个项目",
                                    &[("count", added.to_string())],
                                )
                                .as_str(),
                                false,
                            );
                        } else if skipped > 0 {
                            // Specific rejection already shown by add_paths_to_queue.
                        }
                        apply_state(ui, st);
                    });
                }
            }
        });
        ui.on_choose_folder({
            let weak = weak.clone();
            let state = state.clone();
            move || {
                let folder = {
                    let guard = state.lock().unwrap();
                    guard.current_dir.clone()
                };
                let picked = rfd::FileDialog::new()
                    .set_directory(&folder)
                    .set_title(i18n::tr("选择要压缩的文件夹"))
                    .pick_folder();
                if let Some(folder) = picked {
                    ui_locked(&weak, &state, |ui, st| {
                        st.history_open = false;
                        if st.archive_mode {
                            close_archive_in_state(st);
                        }
                        let (added, skipped) = add_paths_to_queue(st, &[folder]);
                        if added > 0 && skipped == 0 {
                            toast_state(st, i18n::tr("已把文件夹加入压缩清单").as_str(), false);
                        }
                        apply_state(ui, st);
                    });
                }
            }
        });
        ui.on_start_compress({
            let weak = weak.clone();
            let state = state.clone();
            let sender = sender.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                if st.queue.is_empty() {
                    toast_state(st, i18n::tr("请先添加要压缩的文件或文件夹。").as_str(), true);
                    apply_state(ui, st);
                    return;
                }
                ensure_output_path(st);
                let layout = st.queue.clone();
                let inputs = layout.physical_sources();
                let output = PathBuf::from(st.output_path.clone());
                let settings = st.settings.clone();
                start_compression(ui, st, &sender, inputs, output, settings, Some(layout));
            })
        });
        ui.on_open_settings({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                ensure_output_path(st);
                sync_draft(ui, st);
                ui.set_settings_tab(0);
                ui.set_settings_open(true);
            })
        });
        ui.on_close_settings({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, _st| {
                ui.set_settings_open(false);
            })
        });
        ui.on_choose_preset({
            let weak = weak.clone();
            let state = state.clone();
            move |index| ui_locked(&weak, &state, |ui, _st| {
                ui.set_draft_preset(normalize_preset(index.max(0) as usize) as i32);
            })
        });
        ui.on_set_compression_preset({
            let weak = weak.clone();
            let state = state.clone();
            move |index| ui_locked(&weak, &state, |ui, st| {
                st.settings.preset = normalize_preset(index.max(0) as usize);
                st.preset_label = i18n::tr(PRESET_NAMES[st.settings.preset]);
                st.preferences.sync_compression(&st.settings);
                if st.persist_preferences { save_preferences_notice(st); }
                apply_state(ui, st);
            })
        });
        ui.on_reset_compression_custom({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, _st| {
                let defaults = CompressionSettings::default();
                ui.set_draft_threads(defaults.threads);
                ui.set_draft_memory_mib(defaults.memory_mib as i32);
                ui.set_draft_max_seconds(defaults.max_seconds as i32);
                ui.set_draft_frame_mib(defaults.frame_mib as i32);
                ui.set_draft_solid_kib(defaults.solid_kib);
                ui.set_draft_solid_group_mib(defaults.solid_group_mib as i32);
                ui.set_draft_strict_size(defaults.strict_size);
            })
        });
        ui.on_choose_output({
            let weak = weak.clone();
            let state = state.clone();
            move || {
                let current = {
                    let guard = state.lock().unwrap();
                    guard.output_path.clone()
                };
                let mut dialog = rfd::FileDialog::new()
                    .set_title(i18n::tr("选择输出归档路径"))
                    .add_filter(i18n::tr("ACP 归档").as_str(), &["acp"]);
                let current_path = PathBuf::from(&current);
                if let Some(parent) = current_path.parent() {
                    if parent.is_dir() {
                        dialog = dialog.set_directory(parent);
                    }
                }
                if let Some(name) = current_path.file_name() {
                    let name_text = name.to_string_lossy().into_owned();
                    dialog = dialog.set_file_name(name_text);
                }
                if let Some(selected) = dialog.save_file() {
                    let mut selected = clean_path(&selected);
                    if selected.extension().is_none() {
                        selected.set_extension("acp");
                    }
                    ui_locked(&weak, &state, |ui, _st| {
                        ui.set_draft_output(SharedString::from(display_path(&selected)));
                    });
                }
            }
        });
        ui.on_apply_settings({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                let draft = read_draft(ui);
                st.settings = CompressionSettings::from_draft(DraftSettings {
                    preset: draft.preset,
                    level: draft.level,
                    chunk: draft.chunk,
                    threads: draft.threads,
                    memory_mib: draft.memory_mib,
                    max_seconds: draft.max_seconds,
                    frame_mib: draft.frame_mib,
                    solid_kib: draft.solid_kib,
                    solid_group_mib: draft.solid_group_mib,
                    strict_size: draft.strict_size,
                    dedup: draft.dedup,
                    overwrite: draft.overwrite,
                    output: draft.output.clone(),
                    start_mode: draft.start_mode,
                    history_limit: draft.history_limit,
                });
                st.preset_label = i18n::tr(
                    PRESET_NAMES[st.settings.preset.min(PRESET_NAMES.len() - 1)],
                );
                let trimmed = draft.output.trim().to_string();
                if trimmed.is_empty() {
                    st.output_custom = false;
                    st.output_path.clear();
                    ensure_output_path(st);
                } else {
                    let mut output = PathBuf::from(trimmed);
                    if output.extension().is_none() {
                        output.set_extension("acp");
                    }
                    let normalized = display_path(&output);
                    let unchanged_auto = !st.output_custom
                        && path_key(&normalized) == path_key(&st.output_path);
                    if !unchanged_auto {
                        st.output_path = normalized;
                        st.output_custom = true;
                    }
                }
                let start_index = draft
                    .start_mode
                    .clamp(0, START_MODE_OPTIONS.len() as i32 - 1) as usize;
                let limit_index = draft
                    .history_limit
                    .clamp(0, HISTORY_LIMIT_OPTIONS.len() as i32 - 1) as usize;
                st.preferences.start_mode = START_MODE_OPTIONS[start_index].into();
                st.history_limit = HISTORY_LIMIT_OPTIONS[limit_index];
                st.preferences.history_limit = st.history_limit;
                st.preferences.sync_compression(&st.settings);
                st.preferences.theme = if st.dark { "dark".into() } else { "light".into() };
                st.preferences.last_dir = display_path(&st.current_dir);
                let saved = save_preferences(&st.preferences);
                prune_history(st);
                save_history(st);
                ui.set_settings_open(false);
                match saved {
                    Ok(()) => toast_state(st, i18n::tr("设置已保存"), false),
                    Err(error) => toast_state(st, i18n::tf("本次设置已应用，但未保存到磁盘：{error}", &[("error", error)]), true),
                }
                apply_state(ui, st);
            })
        });
        ui.on_set_theme({
            let weak = weak.clone();
            let state = state.clone();
            move |index| ui_locked(&weak, &state, |ui, st| {
                st.dark = index != 0;
                st.preferences.theme = if st.dark { "dark".into() } else { "light".into() };
                save_preferences_notice(st);
                ui.global::<Theme>().set_dark(st.dark);
                apply_state(ui, st);
            })
        });
        ui.on_set_language({
            let weak = weak.clone();
            let state = state.clone();
            move |code| ui_locked(&weak, &state, |ui, st| {
                let Some(index) = i18n::find_locale(code.as_str()) else {
                    return;
                };
                if index == i18n::active_index() {
                    return;
                }
                i18n::set_active(index);
                i18n::apply_to_slint();
                st.preferences.language = i18n::active_code().into();
                // These labels are generated on the Rust side, so refresh them
                // in the newly selected language before rebuilding the view.
                st.drives = list_drives();
                st.quick_links = list_quick_access();
                st.selection_label = if st.selected.is_empty() {
                    i18n::tr("未选择项目")
                } else {
                    select_label_for(st, &st.selected)
                };
                st.preset_label = i18n::tr(
                    PRESET_NAMES[st.settings.preset.min(PRESET_NAMES.len() - 1)],
                );
                st.toast.clear();
                st.toast_until = None;
                save_preferences_notice(st);
                apply_state(ui, st);
            })
        });
        ui.on_toggle_theme({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.dark = !st.dark;
                st.preferences.theme = if st.dark { "dark".into() } else { "light".into() };
                save_preferences_notice(st);
                ui.global::<Theme>().set_dark(st.dark);
                apply_state(ui, st);
            })
        });
        ui.on_search_changed({
            let weak = weak.clone();
            let state = state.clone();
            move |text| ui_locked(&weak, &state, |ui, st| {
                st.search_query = text.to_string();
                st.selected.clear();
                st.selection_label = i18n::tr("未选择项目");
                apply_state(ui, st);
            })
        });
        ui.on_clear_search({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.search_query.clear();
                apply_state(ui, st);
            })
        });
        ui.on_quick_compress({
            let weak = weak.clone();
            let state = state.clone();
            let sender = sender.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                if st.archive_mode {
                    return;
                }
                let input = clean_path(Path::new(path.as_str()));
                let Some(output) = derive_quick_output(&input) else {
                    return;
                };
                let settings = st.settings.clone();
                let name = input
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if output.exists() && !settings.overwrite {
                    toast_state(
                        st,
                        i18n::tf(
                            "{name}.acp 已存在。请先开启“覆盖已有归档”，或先移走旧归档。",
                            &[("name", name)],
                        )
                        .as_str(),
                        true,
                    );
                    apply_state(ui, st);
                    return;
                }
                start_compression(ui, st, &sender, vec![input], output, settings, None);
            })
        });
        ui.on_copy_path({
            let weak = weak.clone();
            let state = state.clone();
            move |path| ui_locked(&weak, &state, |ui, st| {
                match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(path.to_string())) {
                    Ok(()) => toast_state(st, i18n::tr("路径已复制到剪贴板").as_str(), false),
                    Err(error) => toast_state(
                        st,
                        i18n::tf("无法复制路径：{error}", &[("error", error.to_string())]).as_str(),
                        true,
                    ),
                }
                apply_state(ui, st);
            })
        });
        ui.on_open_archive({
            let weak = weak.clone();
            let state = state.clone();
            move || {
                let start = {
                    let guard = state.lock().unwrap();
                    guard
                        .archive_path
                        .as_ref()
                        .and_then(|path| Path::new(path).parent().map(Path::to_path_buf))
                        .unwrap_or_else(|| guard.current_dir.clone())
                };
                if let Some(file) = rfd::FileDialog::new()
                    .set_directory(&start)
                    .set_title(i18n::tr("打开 ACP 归档"))
                    .add_filter(i18n::tr("ACP 归档").as_str(), &["acp"])
                    .pick_file()
                {
                    ui_locked(&weak, &state, |ui, st| {
                        match load_archive_into_state(st, &file) {
                            Ok(()) => {
                                st.history_open = false;
                                st.toast.clear();
                                st.toast_until = None;
                            }
                            Err(error) => toast_state(st, error, true),
                        }
                        apply_state(ui, st);
                    });
                }
            }
        });
        ui.on_close_archive({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                close_archive_in_state(st);
                apply_state(ui, st);
            })
        });
        ui.on_verify_archive({
            let weak = weak.clone();
            let state = state.clone();
            let sender = sender.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                start_verify(ui, st, &sender);
            })
        });
        ui.on_extract_selected({
            let weak = weak.clone();
            let state = state.clone();
            let sender = sender.clone();
            move || ui_locked(&weak, &state, |ui, st| start_extract(true, ui, st, &sender))
        });
        ui.on_open_history({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.history_open = true;
                let chosen = st
                    .history_tasks
                    .iter()
                    .find(|task| task.status == TaskStatus::Running)
                    .or_else(|| st.history_tasks.iter().find(|task| task_is_unread(task)))
                    .or_else(|| st.history_tasks.first())
                    .map(|task| task.id);
                st.history_selected = chosen;
                if let Some(id) = chosen {
                    if let Some(task) = st.history_tasks.iter_mut().find(|task| task.id == id) {
                        if task.status != TaskStatus::Running {
                            task.read = true;
                        }
                    }
                }
                save_history(st);
                apply_state(ui, st);
            })
        });
        ui.on_close_history({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.history_open = false;
                apply_state(ui, st);
            })
        });
        ui.on_select_history({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                if st.history_tasks.iter().any(|task| task.id == id) {
                    st.history_selected = Some(id);
                    if let Some(task) = st.history_tasks.iter_mut().find(|task| task.id == id) {
                        if task.status != TaskStatus::Running {
                            task.read = true;
                        }
                    }
                    save_history(st);
                }
                apply_state(ui, st);
            })
        });
        ui.on_mark_all_history_read({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                for task in &mut st.history_tasks {
                    if task.status != TaskStatus::Running {
                        task.read = true;
                    }
                }
                save_history(st);
                apply_state(ui, st);
            })
        });
        ui.on_cancel_history_task({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                let mut name = String::new();
                if let Some(task) = st.history_tasks.iter().find(|task| task.id == id) {
                    name = task.name.clone();
                    if platform_ui::COOPERATIVE_CANCEL && task.kind == TaskKind::Compress && task.status == TaskStatus::Running {
                        if let Some(live) = &task.live {
                            let mut job = live.lock().unwrap();
                            if !job.requested {
                                job.requested = true;
                                if let Some(pipe) = &mut job.stdin {
                                    let _ = pipe.write_all(b"cancel\n");
                                }
                            }
                        }
                    }
                }
                if !name.is_empty() {
                    log_event(st, i18n::tf("请求取消压缩：{name}", &[("name", name.clone())]));
                }
                apply_state(ui, st);
            })
        });
        ui.on_reveal_history({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                let path = st
                    .history_tasks
                    .iter()
                    .find(|task| task.id == id)
                    .map(task_reveal_path);
                match path {
                    Some(path) => {
                        if let Err(error) = reveal_in_explorer(&path) {
                            toast_state(st, error, true);
                        }
                    }
                    None => toast_state(st, i18n::tr("找不到对应的任务记录").as_str(), true),
                }
                apply_state(ui, st);
            })
        });
        ui.on_open_history_archive({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                let archive = st
                    .history_tasks
                    .iter()
                    .find(|task| task.id == id)
                    .map(|task| task.archive.clone());
                if let Some(archive) = archive {
                    match load_archive_into_state(st, Path::new(&archive)) {
                        Ok(()) => {
                            st.history_open = false;
                            st.toast.clear();
                            st.toast_until = None;
                        }
                        Err(error) => toast_state(st, error, true),
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_open_history_graph({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                if let Some(task) = st.history_tasks.iter().find(|task| task.id == id) {
                    let uses = task.graph_uses.clone();
                    let legacy = task.graphs.clone();
                    if !uses.is_empty() || !legacy.trim().is_empty() {
                        set_graph_modal(ui, &uses, &legacy);
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_open_graph({
            let weak = weak.clone();
            let state = state.clone();
            move |source| ui_locked(&weak, &state, |ui, st| {
                if source == 0 {
                    if let Some(info) = &st.archive_info {
                        let uses = info.graphs.clone();
                        let legacy = ui.get_archive_graphs().to_string();
                        if !uses.is_empty() || !legacy.trim().is_empty() {
                            set_graph_modal(ui, &uses, &legacy);
                        }
                    }
                } else if let Some(result) = &st.last_result {
                    let uses = result.graph_uses.clone();
                    let legacy = result.graphs.clone();
                    if !uses.is_empty() || !legacy.trim().is_empty() {
                        set_graph_modal(ui, &uses, &legacy);
                    }
                }
            })
        });
        ui.on_copy_history_path({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                let path = st
                    .history_tasks
                    .iter()
                    .find(|task| task.id == id)
                    .map(|task| {
                        if task.kind == TaskKind::Extract && !task.target.is_empty() {
                            task.target.clone()
                        } else {
                            task.archive.clone()
                        }
                    });
                if let Some(path) = path {
                    match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(path)) {
                        Ok(()) => toast_state(st, i18n::tr("路径已复制到剪贴板").as_str(), false),
                        Err(error) => toast_state(
                            st,
                            i18n::tf("无法复制路径：{error}", &[("error", error.to_string())]).as_str(),
                            true,
                        ),
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_history_show_summary({
            let weak = weak.clone();
            let state = state.clone();
            move |id| ui_locked(&weak, &state, |ui, st| {
                let id = id.max(0) as u64;
                let info = st
                    .history_tasks
                    .iter()
                    .find(|task| task.id == id)
                    .and_then(result_info_from_task);
                if let Some(info) = info {
                    let archive = st
                        .history_tasks
                        .iter()
                        .find(|task| task.id == id)
                        .map(|task| task.archive.clone())
                        .unwrap_or_default();
                    st.last_archive = Some(archive);
                    st.last_result = Some(info);
                    apply_state(ui, st);
                    ui.set_completion_open(true);
                }
            })
        });
        ui.on_extract_now({
            let weak = weak.clone();
            let state = state.clone();
            let sender = sender.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                start_extract(false, ui, st, &sender);
            })
        });
        ui.on_choose_extract_dir({
            let weak = weak.clone();
            let state = state.clone();
            move || {
                let current = ui_locked_value(&weak, &state, |ui, _st| ui.get_extract_path().to_string());
                let dialog = rfd::FileDialog::new().set_title(i18n::tr("选择解压目标目录"));
                let dialog = if Path::new(&current).is_dir() {
                    dialog.set_directory(&current)
                } else {
                    dialog
                };
                if let Some(folder) = dialog.pick_folder() {
                    ui_locked(&weak, &state, |ui, st| {
                        st.extract_path = display_path(&folder);
                        ui.set_extract_path(SharedString::from(st.extract_path.clone()));
                    });
                }
            }
        });
        ui.on_close_completion({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, _st| {
                ui.set_completion_open(false);
            })
        });
        ui.on_open_result_archive({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                ui.set_completion_open(false);
                if let Some(archive) = st.last_archive.clone() {
                    match load_archive_into_state(st, Path::new(&archive)) {
                        Ok(()) => {
                            st.history_open = false;
                            st.toast.clear();
                            st.toast_until = None;
                        }
                        Err(error) => toast_state(st, error, true),
                    }
                }
                apply_state(ui, st);
            })
        });
        ui.on_close_preview({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, _st| {
                ui.set_preview_open(false);
            })
        });
        ui.on_dismiss_toast({
            let weak = weak.clone();
            let state = state.clone();
            move || ui_locked(&weak, &state, |ui, st| {
                st.toast.clear();
                st.toast_error = false;
                st.toast_until = None;
                ui.set_toast(SharedString::from(""));
                ui.set_toast_error(false);
            })
        });
        ui.on_make_transfer(|path| {
            let mut transfer = slint::DataTransfer::default();
            let path_text = path.to_string();
            if !path_text.starts_with(ID_PREFIX) { transfer.set_file_paths([PathBuf::from(&path_text)]); }
            transfer.set_plain_text(SharedString::from(path_text));
            transfer
        });
        ui.on_accept_drop(|data| data.has_file_paths() || data.plain_text().ok().is_some_and(|text| !text.as_str().starts_with(ID_PREFIX)));
        ui.on_handle_drop({
            let weak = weak.clone();
            let state = state.clone();
            move |data| {
                let mut paths: Vec<PathBuf> = Vec::new();
                if let Ok(iter) = data.file_paths() {
                    paths.extend(iter.map(|path| path.to_path_buf()));
                }
                if paths.is_empty() {
                    if let Ok(text) = data.plain_text() {
                        for line in text.lines() {
                            let trimmed = line.trim().trim_matches('"');
                            if !trimmed.is_empty() {
                                paths.push(PathBuf::from(trimmed));
                            }
                        }
                    }
                }
                ui_locked(&weak, &state, |ui, st| {
                    if st.archive_mode {
                        return;
                    }
                    let (added, skipped) = add_paths_to_queue(st, &paths);
                    if added > 0 && skipped == 0 {
                        toast_state(
                            st,
                            i18n::tf(
                                "已加入压缩清单：{count} 个项目",
                                &[("count", added.to_string())],
                            )
                            .as_str(),
                            false,
                        );
                    } else if skipped > 0 {
                            // Specific rejection already shown by add_paths_to_queue.
                        } else {
                        toast_state(st, i18n::tr("拖入的内容不是本地文件或文件夹").as_str(), true);
                    }
                    apply_state(ui, st);
                });
            }
        });
    };
    register(&ui);

    // Slint's winit backend doesn't route native Windows file drops to DropArea,
    // so listen to winit's OLE drop events directly and add the files to the
    // queue. The timer drains this buffer on the UI thread.
    let external_drops: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    {
        use slint::winit_030::{winit, EventResult, WinitWindowAccessor};
        let drops = external_drops.clone();
        ui.window().on_winit_window_event(move |_window, event| {
            if let winit::event::WindowEvent::DroppedFile(path) = event {
                if let Ok(mut queue) = drops.lock() {
                    queue.push(path.clone());
                }
            }
            EventResult::Propagate
        });
    }

    let (folder_size_sender, folder_size_receiver) = mpsc::channel::<FolderSizeUpdate>();
    let folder_size_active = Arc::new(AtomicU64::new(0));
    let mut folder_generation: u64 = 0;
    let mut folder_cache_ticks: u64 = 0;
    let mut history_refresh_ticks: u64 = 0;
    let ui_weak = ui.as_weak();
    let timer_state = state.clone();
    let timer_drops = external_drops.clone();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(80),
        move || {
            let Some(ui) = ui_weak.upgrade() else {
                return;
            };
            while let Ok(result) = receiver.try_recv() {
                handle_job_result(&ui, &timer_state, result);
            }
            let dropped = timer_drops
                .lock()
                .map(|mut paths| std::mem::take(&mut *paths))
                .unwrap_or_default();
            let expired = {
                let mut guard = timer_state.lock().unwrap();
                let mut needs_apply = false;
                let mut folder_updated = false;
                let mut scan_targets: Vec<(String, String)> = Vec::new();

                // Consume finished folder measurements from the active scan
                // generation. Results from cancelled scans are discarded.
                while let Ok(update) = folder_size_receiver.try_recv() {
                    if update.generation != folder_generation {
                        continue;
                    }
                    guard.folder_sizes.insert(
                        update.key.clone(),
                        FolderSizeEntry {
                            size: update.size,
                            fetched_at: Instant::now(),
                        },
                    );
                    guard.folder_sizes_pending.remove(&update.key);
                    folder_updated = true;
                }
                if folder_updated {
                    if guard.folder_sizes.len() > FOLDER_SIZE_CACHE_LIMIT {
                        let mut ages: Vec<(String, Instant)> = guard
                            .folder_sizes
                            .iter()
                            .map(|(key, entry)| (key.clone(), entry.fetched_at))
                            .collect();
                        ages.sort_by_key(|(_, at)| *at);
                        let remove = guard.folder_sizes.len().saturating_sub(FOLDER_SIZE_CACHE_LIMIT);
                        for (key, _) in ages.into_iter().take(remove) {
                            guard.folder_sizes.remove(&key);
                        }
                    }
                    needs_apply = true;
                }

                // Native drops can close the archive view or extend the queue.
                // Handle them first so the folder scan below sees the new state.
                if !dropped.is_empty() {
                    if guard.archive_mode {
                        close_archive_in_state(&mut guard);
                    }
                    guard.history_open = false;
                    let (added, skipped) = add_paths_to_queue(&mut guard, &dropped);
                    if added > 0 && skipped == 0 {
                        toast_state(
                            &mut guard,
                            i18n::tf(
                                "已加入压缩清单：{count} 个项目",
                                &[("count", added.to_string())],
                            )
                            .as_str(),
                            false,
                        );
                    } else if skipped > 0 {
                            // Specific rejection already shown by add_paths_to_queue.
                        } else {
                        toast_state(&mut guard, i18n::tr("拖入的内容不是本地文件或文件夹").as_str(), true);
                    }
                    needs_apply = true;
                }

                // A new listing (navigation, refresh or returning from an
                // archive) cancels old workers and schedules visible folders.
                if guard.folder_scan_revision != guard.folder_scan_started_revision {
                    guard.folder_scan_started_revision = guard.folder_scan_revision;
                    folder_generation = folder_generation.wrapping_add(1);
                    folder_size_active.store(folder_generation, Ordering::Relaxed);
                    guard.folder_sizes_pending.clear();
                    if !guard.archive_mode {
                        let visible: Vec<(String, String)> = guard
                            .entries
                            .iter()
                            .filter(|entry| entry.is_dir)
                            .map(|entry| (path_key(&entry.path), entry.path.clone()))
                            .collect();
                        for (key, path) in visible {
                            if folder_size_is_fresh(&guard, &key) {
                                continue;
                            }
                            guard.folder_sizes_pending.insert(key.clone());
                            scan_targets.push((key, path));
                        }
                    }
                }

                // Queue entries can point outside the current directory (chosen
                // via dialog/drag-in); measure those folders as well.
                if !guard.archive_mode {
                    let queued_folders: Vec<(String, String)> = guard.queue.current().iter()
                        .filter(|item| item.is_dir && !item.has_changes())
                        .filter_map(|item| item.source.as_ref().map(|path| {
                            let display = display_path(path); (path_key(&display), display)
                        }))
                        .collect();
                    for (key, path) in queued_folders {
                        if guard.folder_sizes_pending.contains(&key)
                            || folder_size_is_fresh(&guard, &key)
                        {
                            continue;
                        }
                        guard.folder_sizes_pending.insert(key.clone());
                        scan_targets.push((key, path));
                    }
                }

                if !scan_targets.is_empty() {
                    let worker_count = scan_targets.len().min(FOLDER_SIZE_WORKERS).max(1);
                    let mut buckets: Vec<Vec<(String, String)>> =
                        (0..worker_count).map(|_| Vec::new()).collect();
                    for (index, target) in scan_targets.into_iter().enumerate() {
                        buckets[index % worker_count].push(target);
                    }
                    for bucket in buckets {
                        spawn_folder_size_worker(
                            bucket,
                            folder_generation,
                            folder_size_active.clone(),
                            folder_size_sender.clone(),
                        );
                    }
                }

                folder_cache_ticks = folder_cache_ticks.wrapping_add(1);
                if folder_cache_ticks % 750 == 0 {
                    guard.folder_sizes.retain(|_, entry| {
                        entry.fetched_at.elapsed() < Duration::from_secs(600)
                    });
                }

                if needs_apply {
                    apply_state(&ui, &guard);
                }

                let has_running = guard
                    .history_tasks
                    .iter()
                    .any(|task| task.status == TaskStatus::Running);
                if has_running && guard.history_open {
                    // Update only when the history panel is visible.
                    history_refresh_ticks = history_refresh_ticks.wrapping_add(1);
                    if history_refresh_ticks % 4 == 0 {
                        apply_history_state(&ui, &guard);
                    }
                }
                if guard
                    .toast_until
                    .map(|until| Instant::now() >= until)
                    .unwrap_or(false)
                {
                    guard.toast.clear();
                    guard.toast_error = false;
                    guard.toast_until = None;
                    true
                } else {
                    false
                }
            };
            if expired {
                ui.set_toast(SharedString::from(""));
                ui.set_toast_error(false);
            }
        },
    );

    // Poll the private mailbox on the active UI thread. Busy jobs must
    // retain their current archive, queue and child process.
    let activate_timer = slint::Timer::default();
    let activate_weak = ui.as_weak();
    let activate_state = state.clone();
    activate_timer.start(slint::TimerMode::Repeated, Duration::from_millis(180), move || {
        let Some(ui) = activate_weak.upgrade() else { return; };
        for request in instance.drain() {
            use slint::winit_030::WinitWindowAccessor;
            ui.window().with_winit_window(|window| {
                window.set_minimized(false);
                window.focus_window();
            });
            if let Some(archive) = request.archive.as_ref() {
                let mut st = activate_state.lock().unwrap();
                if st.history_tasks.iter().any(|task| task.status == TaskStatus::Running)
                    || ui.get_settings_open() || ui.get_preview_open() {
                    toast_state(&mut st, i18n::tr("正在处理任务，本次未切换归档；请在任务结束后再打开。"), true);
                } else {
                    match load_archive_into_state(&mut st, archive) {
                        Ok(()) => {
                            st.history_open = false; st.toast.clear(); st.toast_until = None;
                        }
                        Err(error) => toast_state(&mut st, error, true),
                    }
                }
                apply_state(&ui, &st);
            }
            instance.acknowledge(&request);
        }
    });
    ui.run()
}

fn ui_locked<F>(weak: &Weak<MainWindow>, state: &Arc<Mutex<AppState>>, action: F)
where
    F: FnOnce(&MainWindow, &mut AppState),
{
    if let Some(ui) = weak.upgrade() {
        let mut guard = state.lock().unwrap();
        action(&ui, &mut guard);
    }
}

fn ui_locked_value<T, F>(weak: &Weak<MainWindow>, state: &Arc<Mutex<AppState>>, action: F) -> T
where
    F: FnOnce(&MainWindow, &mut AppState) -> T,
    T: Default,
{
    if let Some(ui) = weak.upgrade() {
        let mut guard = state.lock().unwrap();
        action(&ui, &mut guard)
    } else {
        T::default()
    }
}


#[cfg(test)]
mod release_tests {
    use super::*;
    use std::time::{SystemTime,UNIX_EPOCH};

    #[test]
    fn three_profiles_share_the_same_budgeted_engine() {
        let e=Engine{path:PathBuf::from("unused")};
        let make=|s:&CompressionSettings| e.compress_args(&[PathBuf::from("a b")],Path::new("o.acp"),s);
        let mut s=CompressionSettings::default();
        assert_eq!(s.preset, 0);
        for (preset, mode) in PRESET_MODES.iter().enumerate() {
            s.preset=preset;
            let args=make(&s);
            assert!(args.windows(2).any(|a| a==["--mode",*mode]));
            assert!(args.windows(2).any(|a| a==["--routes","unified"]));
            assert!(args.windows(2).any(|a| a==["--archive-budget","auto"]));
            assert!(args.windows(2).any(|a| a==["--decode-tolerance-bp","0"]));
            assert!(args.windows(2).any(|a| a==["--threads","auto"]));
            assert!(args.iter().any(|a| a=="--mature-backend"));
            assert!(!args.iter().any(|a| a=="-C" || a=="--dedup" || a=="--max-ms" || a=="--memory"));
        }
        s.strict_size=false;
        assert!(make(&s).windows(2).any(|a| a==["--decode-tolerance-bp","100"]));
        s.strict_size=true; s.threads=4; s.memory_mib=4096; s.max_seconds=300;
        let args=make(&s);
        assert_eq!(args.iter().any(|a| a == "--memory"), platform_ui::HARD_MEMORY_LIMIT);
        assert_eq!(args.iter().any(|a| a == "--compress-cancel-on-stdin"), platform_ui::COOPERATIVE_CANCEL);
        for pair in [["--decode-tolerance-bp","0"],["--threads","4"],["--max-ms","300000"]] {
            assert!(args.windows(2).any(|a| a==pair));
        }
        s.frame_mib=1; s.solid_kib=64; s.solid_group_mib=4;
        let args=make(&s);
        for pair in [["-C","1M"],["--solid","64K"],["--solid-group-size","4M"]] {
            assert!(args.windows(2).any(|a| a==pair));
        }
        s.solid_kib = -1;
        let args=make(&s);
        assert!(args.windows(2).any(|a| a==["--solid","0"]));
        assert!(args.iter().any(|a| a=="--no-auto-layout"));
        assert!(!args.iter().any(|a| a=="--solid-group-size"));
        assert_eq!(normalize_preset(3), 2);
        assert_eq!(normalize_preset(4), 0);
        assert_eq!(normalize_preset(99), 0);
    }

    #[test]
    fn v8_recipe_preview_and_empty_legacy_summary() {
        let old: ArchiveInfo = serde_json::from_str(r#"{"version":7,"solid_groups":[{"members":["large.log"],"raw_bytes":17825792}]}"#).unwrap();
        assert!(archive_pool_summary(&old).is_empty());
        assert!(member_preview_exceeds_budget(&old, "large.log"));
        assert!(!member_preview_exceeds_budget(&old, "ordinary.log"));
        let v8: ArchiveInfo = serde_json::from_str(r#"{"version":8,"container_recipes":[
            {"path":"small.txt","physical_raw_bytes":16777216,"slices":12},
            {"path":"large.txt","physical_raw_bytes":16777217,"slices":3},
            {"path":"unknown.txt","slices":2}]}"#).unwrap();
        assert_eq!(v8.version, 8);
        assert!(!member_preview_exceeds_budget(&v8, "small.txt"));
        assert!(member_preview_exceeds_budget(&v8, "large.txt"));
        assert!(member_preview_exceeds_budget(&v8, "unknown.txt"));
        assert!(!member_preview_exceeds_budget(&v8, "ordinary.log"));
        let summary = archive_pool_summary(&v8);
        assert!(summary.contains("3") && summary.contains("17"));
        let v9: ArchiveInfo = serde_json::from_str(r#"{"version":9,"container_recipes":[{"path":"a.txt","physical_raw_bytes":33554432,"slices":4}]}"#).unwrap();
        assert!(member_preview_exceeds_budget(&v9, "a.txt"));
        assert!(archive_pool_summary(&v9).contains("4"));
    }

    #[test]
    fn graph_inspector_shows_observed_rows_only() {
        let g:Vec<GraphUse>=serde_json::from_str(r#"[{"chain":"unused","chunks":0,"bytes":99},{"chain":"cm.v1","chunks":2,"bytes":80},{"chain":"zstd","chunks":1,"bytes":90}]"#).unwrap();
        let text=graph_summary(&g); assert!(text.starts_with("zstd")); assert!(text.contains("cm.v1")); assert!(!text.contains("unused"));
        assert!(!graph_summary(&[]).is_empty());
    }

    #[test]
    fn missing_explicit_engine_never_uses_another_engine() {
        assert!(Engine::locate(Some(PathBuf::from("not-a-real-engine.exe"))).is_none());
    }

    #[test]
    fn quick_access_entries_are_existing_unique_folders() {
        let links = list_quick_access();
        assert!(links.len() <= 6);
        for link in &links {
            assert!(
                Path::new(&link.path).is_dir(),
                "quick folder is not a directory: {}",
                link.path
            );
            assert!(matches!(
                link.label.as_str(),
                "桌面" | "下载" | "文档" | "图片" | "音乐" | "视频"
            ));
        }
        let unique: HashSet<String> = links.iter().map(|link| path_key(&link.path)).collect();
        assert_eq!(unique.len(), links.len());
    }

    #[test]
    fn drive_list_omits_drives_without_media() {
        let drives = list_drives();
        assert!(!drives.is_empty());
        let mut unique = HashSet::new();
        for drive in &drives {
            assert!(
                unique.insert(path_key(&drive.path)),
                "duplicate drive letter: {}",
                drive.path
            );
            assert!(
                Path::new(&drive.path).is_dir(),
                "listed drive has no accessible volume: {}",
                drive.path
            );
        }
    }

    #[test]
    fn navigating_reveals_a_folder_without_expanding_it() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("build")
            .join(format!("native-tree-test-{stamp}"));
        let alpha = base.join("alpha");
        let beta = alpha.join("beta");
        let gamma = beta.join("gamma");
        fs::create_dir_all(gamma.join("leaf")).unwrap();
        fs::create_dir_all(alpha.join("sibling")).unwrap();

        let mut state = AppState::new(base.clone(), None, false);
        ensure_tree_path(&mut state, &gamma);
        let rows = flatten_tree(&state);
        let beta_row = rows
            .iter()
            .find(|row| row.name == "beta")
            .expect("parent folder should be revealed");
        assert!(beta_row.expanded, "ancestors of the current folder stay expanded");
        let gamma_row = rows
            .iter()
            .find(|row| row.name == "gamma")
            .expect("current folder should be revealed");
        assert!(!gamma_row.expanded, "the current folder must not auto-expand");
        assert!(
            !rows.iter().any(|row| row.name == "leaf"),
            "children of the current folder must not be auto-expanded"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn saving_and_wrapping_helpers_handle_edge_cases() {
        assert_eq!(saving_label(0, 10), "—");
        assert_eq!(saving_label(1000, 500), "50.0%");
        assert_eq!(saving_label(1000, 1000), "0.0%");
        let overhead = saving_label(100_000, 100_040);
        assert!(overhead.starts_with('-'), "{overhead}");
        assert_ne!(overhead, "-0.0%");
        let wrapped = wrap_detail(
            r"D:\a\b\c\dddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            24,
        );
        assert!(wrapped.lines().count() >= 2);
        assert!(wrapped.lines().all(|line| line.chars().count() <= 25));
    }

    #[test]
    fn wrap_detail_never_splits_multibyte_chinese_text() {
        let samples = [
            "方案  智能自适应 · 等级 6 · 分块 1M · 线程 4\n选项  跨文件去重 关 · 覆盖已有归档 关 · 严格体积 关",
            "DAG v1 · 4 个节点 · 61 块 · 载荷 375.18 MB\n01  拆流  in → zipdir1 → s1 + s2\n02  编码  s1 → zstd.v1(level=19) → s3",
            "演示归档 · 演示归档 · 演示归档 · 演示归档 · 演示归档 · 演示归档 · 演示归档",
            "原始描述：dag.v1[spec=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]",
        ];
        for width in 8..=80 {
            for sample in samples {
                let wrapped = wrap_detail(sample, width);
                assert!(!wrapped.is_empty());
                // Rejoining must preserve the same non-whitespace characters and
                // every line must be valid UTF-8 (slicing at a char boundary).
                let before: String = sample.chars().filter(|ch| !ch.is_whitespace()).collect();
                let after: String = wrapped.chars().filter(|ch| !ch.is_whitespace()).collect();
                assert_eq!(before, after, "text changed at width {width}");
            }
        }
    }

    #[test]
    fn history_task_json_round_trip() {
        let task = HistoryTask {
            id: 7,
            kind: TaskKind::Compress,
            name: "a.acp".into(),
            archive: r"C:\a.acp".into(),
            target: r"C:\a.acp".into(),
            member: String::new(),
            status: TaskStatus::Completed,
            started_clock: "2026-12-27 22:00:00".into(),
            wall_seconds: Some(1.5),
            elapsed_ms: Some(1200.0),
            preset: "传统密集".into(),
            level: 9,
            chunk: "4M".into(),
            threads: 4,
            dedup: false,
            overwrite: false,
            strict: false,
            memory_mib: 0,
            max_seconds: 0,
            solid_kib: 0,
            solid_group_mib: 0,
            input_count: 2,
            raw_bytes: Some(100),
            archive_bytes: Some(50),
            chunks: Some(1),
            files: Some(2),
            saving: Some("50.0%".into()),
            ratio: Some("50.0%".into()),
            graphs: "cm.v1".into(),
            graph_uses: Vec::new(),
            error: String::new(),
            read: false,
            live: None,
            started_at: None,
        };
        let json = serde_json::to_string(&task).unwrap();
        assert!(!json.contains("started_at"));
        let restored: HistoryTask = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.id, 7);
        assert_eq!(restored.status, TaskStatus::Completed);
        assert_eq!(restored.graphs, "cm.v1");
        assert!(!restored.read);
        assert!(restored.live.is_none());
    }

    #[test]
    fn file_types_map_to_modern_icons() {
        assert_eq!(type_info("项目资料", true), ("文件夹".to_string(), ICON_FOLDER));
        assert_eq!(type_info("示例归档.ACP", false), ("ACP 归档".to_string(), ICON_ACP));
        assert_eq!(type_info("数据.csv", false).1, ICON_TABLE);
        assert_eq!(type_info("脚本.py", false).1, ICON_CODE);
        assert_eq!(type_info("手册.pdf", false).1, ICON_PDF);
        assert_eq!(type_info("模型.safetensors", false).1, ICON_MODEL);
        assert_eq!(type_info("字体.ttf", false).1, ICON_FONT);
        assert_eq!(type_info("未知.xyz", false).1, ICON_FILE);
        assert_eq!(type_info("压缩包.7z", false).1, ICON_ARCHIVE);
        for name in [
            "type-folder.svg", "type-file.svg", "type-doc.svg", "type-table.svg",
            "type-code.svg", "type-archive.svg", "type-acp.svg", "type-exe.svg",
            "type-pdf.svg", "type-model.svg", "type-font.svg", "drag-file.svg",
            "drag-folder.svg",
        ] {
            assert!(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("ui").join("icons").join(name).is_file(),
                "missing icon asset: {name}"
            );
        }
    }

    #[test]
    fn v9_progress_stays_left_anchored_and_never_rewinds() {
        let mut job = LiveJob::default();
        for (stage, done, total, expected) in [
            ("scan", 20, 20, 0), ("compress", 0, 0, 0),
            ("compress", 50, 100, 30), ("compress", 100, 100, 60),
            ("optimize", 0, 100, 60), ("optimize", 50, 100, 78),
            ("compress", 1, 200, 78), ("optimize", 500, 100, 95),
            ("finalize", 0, 0, 96), ("done", 0, 0, 99),
        ] {
            job.stage = stage.into();
            job.processed_bytes = done;
            job.total_bytes = total;
            job.advance_progress();
            assert_eq!(task_percent_view(job.display_fraction, true), format!("{expected}%"));
        }
        let mut other = LiveJob::default();
        other.stage = "compress".into();
        other.files_done = 1;
        other.files_total = 2;
        other.advance_progress();
        assert_eq!(task_percent_view(other.display_fraction, true), "30%");
        other.requested = true;
        other.stage = "done".into();
        other.advance_progress();
        assert_eq!(task_percent_view(other.display_fraction, true), "30%");
    }

    #[test]
    fn progress_percent_label_rounds_and_handles_unknown() {
        assert_eq!(task_percent_view(0.0, true), "0%");
        assert_eq!(task_percent_view(0.456, true), "46%");
        assert_eq!(task_percent_view(1.4, true), "100%");
        assert_eq!(task_percent_view(0.5, false), "—");
    }

    #[test]
    fn graph_cards_build_from_raw_uses_and_legacy_text() {
        use slint::Model;
        let uses = vec![
            GraphUse { chain: "cm.v1".into(), chunks: 3, bytes: 2816 },
            GraphUse { chain: "dag.v1[spec=!!]".into(), chunks: 1, bytes: 5 },
        ];
        let rows = build_graph_chains(&uses, "");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, 0);
        assert_eq!(rows[0].title.as_str(), "直连编码链");
        assert_eq!(rows[0].summary.as_str(), "1 个阶段");
        assert_eq!(rows[0].chunks.as_str(), "3 块");
        assert_eq!(rows[0].payload.as_str(), "载荷 2.75 KB");
        assert_eq!(rows[0].steps.row_count(), 1);
        let linear_step = rows[0].steps.row_data(0).unwrap();
        assert_eq!(linear_step.kind.as_str(), "编码");
        assert_eq!(linear_step.source.label.as_str(), "输入");
        assert_eq!(linear_step.target.label.as_str(), "输出");
        assert_eq!(linear_step.ops.row_data(0).unwrap().label.as_str(), "cm.v1");
        // Invalid DAG descriptors become a warning card instead of vanishing.
        assert_eq!(rows[1].kind, 1);
        assert_eq!(rows[1].title.as_str(), "无法展开该 DAG");
        assert!(rows[1].raw.contains("dag.v1[spec=!!]"));
        assert_eq!(rows[1].steps.row_count(), 0);

        // Older history items only have the rendered (wrapped) text. They are
        // reconstructed into the same cards, including multi-codec DAG steps.
        let legacy = "cm.v1  ·  3 块 · 载荷 2.79 KB\n\n\
DAG v1 · 3 个节点 · 2 块 · 载荷 82 B\n\
01  拆流  in → csv → s1 + s2\n\
02  编码  s1 → stride.v1(lag=11) → zstd.v1(level=19) → s3\n\
03  合流  s2 + s3 → join → out";
        let rows = build_graph_chains(&[], legacy);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].title.as_str(), "直连编码链");
        assert_eq!(rows[0].payload.as_str(), "载荷 2.79 KB");
        assert_eq!(rows[1].title.as_str(), "DAG v1");
        assert_eq!(rows[1].summary.as_str(), "3 个节点");
        assert_eq!(rows[1].steps.row_count(), 3);
        let split = rows[1].steps.row_data(0).unwrap();
        assert_eq!(split.kind.as_str(), "拆流");
        assert_eq!(split.source.label.as_str(), "输入");
        assert_eq!(split.target.label.as_str(), "s1 + s2");
        let encode = rows[1].steps.row_data(1).unwrap();
        assert_eq!(encode.ops.row_count(), 2);
        assert_eq!(encode.ops.row_data(0).unwrap().label.as_str(), "stride.v1");
        assert_eq!(encode.ops.row_data(1).unwrap().label.as_str(), "zstd.v1");
        let join = rows[1].steps.row_data(2).unwrap();
        assert_eq!(join.kind.as_str(), "合流");
        assert_eq!(join.source.label.as_str(), "s2 + s3");
        assert_eq!(join.target.label.as_str(), "输出");
        assert_eq!(rows[1].summary.as_str(), "3 个节点");
    }

    fn folder_test_dir(tag: &str) -> PathBuf {
        let path = env::temp_dir().join(format!(
            "ac-native-folder-size-{tag}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn folder_size_walk_counts_nested_files_and_cancels() {
        let root = folder_test_dir("walk");
        fs::create_dir_all(root.join("sub/deep")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("sub/a.bin"), vec![0u8; 100]).unwrap();
        fs::write(root.join("sub/deep/b.bin"), vec![0u8; 7]).unwrap();
        fs::write(root.join("root.txt"), vec![1u8; 23]).unwrap();

        let generation = 42u64;
        let active = AtomicU64::new(generation);
        assert_eq!(measure_directory_size(&root, generation, &active), Some(130));
        assert_eq!(
            measure_directory_size(&root.join("empty"), generation, &active),
            Some(0)
        );
        assert_eq!(
            measure_directory_size(&root.join("missing"), generation, &active),
            None
        );
        // Refreshing/navigating bumps the active generation; the worker must
        // stop treating the old scan as live.
        active.store(generation + 1, Ordering::Relaxed);
        assert_eq!(measure_directory_size(&root, generation, &active), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn browser_rows_show_computed_folder_sizes() {
        let root = folder_test_dir("rows");
        let folder = root.join("资料");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.txt"), vec![0u8; 12]).unwrap();
        fs::write(root.join("x.txt"), b"file").unwrap();
        let mut state = AppState::new(root.clone(), None, false);
        let key = path_key(&display_path(&folder));

        let label_for = |state: &AppState| {
            build_browser_view(state)
                .0
                .into_iter()
                .find(|row| row.name.as_str() == "资料")
                .expect("folder row")
                .sizelabel
                .to_string()
        };
        assert_eq!(label_for(&state), i18n::tr("计算中…"));
        state.folder_sizes.insert(
            key.clone(),
            FolderSizeEntry {
                size: Some(12),
                fetched_at: Instant::now(),
            },
        );
        assert_eq!(label_for(&state), format_bytes(12));
        assert_eq!(
            folder_size_label(&state, &display_path(&folder)),
            format_bytes(12)
        );
        state.folder_sizes.get_mut(&key).unwrap().size = None;
        assert_eq!(label_for(&state), "—");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn archive_folder_sizes_roll_up_from_file_entries() {
        let mut entries = vec![
            ArchiveEntryItem { path: "docs/".into(), name: "docs".into(), is_dir: true, size: 0 },
            ArchiveEntryItem { path: "docs/sub".into(), name: "sub".into(), is_dir: true, size: 0 },
            ArchiveEntryItem { path: "docs/a.txt".into(), name: "a.txt".into(), is_dir: false, size: 100 },
            ArchiveEntryItem { path: "docs\\sub\\b.txt".into(), name: "b.txt".into(), is_dir: false, size: 50 },
            ArchiveEntryItem { path: "other.txt".into(), name: "other.txt".into(), is_dir: false, size: 9 },
            ArchiveEntryItem { path: "empty".into(), name: "empty".into(), is_dir: true, size: 0 },
        ];
        aggregate_archive_folder_sizes(&mut entries);
        let by_path = |path: &str| entries.iter().find(|entry| entry.path == path).unwrap();
        assert_eq!(by_path("docs/").size, 150);
        assert_eq!(by_path("docs/sub").size, 50);
        assert_eq!(by_path("empty").size, 0);
        assert_eq!(by_path("other.txt").size, 9);
    }

    #[test]
    fn preferences_normalize_and_round_trip() {
        let path = env::temp_dir().join(format!(
            "ac-native-settings-test-{}.json",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let previous = env::var_os("AC_NATIVE_SETTINGS_FILE");
        env::set_var("AC_NATIVE_SETTINGS_FILE", &path);

        let mut preferences = Preferences {
            language: "EN".into(),
            theme: "blue".into(),
            start_mode: "somewhere".into(),
            last_dir: path.to_string_lossy().into_owned(),
            history_limit: 75,
            preset: 99,
            level: 42,
            chunk: 9,
            threads: 0,
            memory_mib: 123,
            max_seconds: 180,
            frame_mib: 3,
            solid_kib: -1,
            solid_group_mib: 8,
            strict_size: true,
            dedup: true,
            overwrite: true,
        };
        preferences.normalize();
        assert_eq!(preferences.language, "en");
        assert_eq!(preferences.theme, "light");
        assert_eq!(preferences.start_mode, "last");
        assert_eq!(preferences.history_limit, 100);
        let compression = preferences.compression();
        assert_eq!(compression.preset, 0);
        assert_eq!(compression.level, 9);
        assert_eq!(compression.chunk, CHUNK_OPTIONS.len() - 1);
        assert_eq!(compression.threads, 0);
        assert_eq!(compression.memory_mib, 0);
        assert_eq!(compression.max_seconds, 180);
        assert_eq!(compression.frame_mib, 0);
        assert_eq!(compression.solid_kib, -1);
        assert_eq!(compression.solid_group_mib, 8);

        preferences.language = "en".into();
        preferences.theme = "dark".into();
        preferences.start_mode = "home".into();
        preferences.history_limit = 50;
        preferences.sync_compression(&CompressionSettings {
            preset: 2,
            level: 7,
            chunk: 1,
            threads: 6,
            memory_mib: 2048,
            max_seconds: 300,
            frame_mib: 8,
            solid_kib: 256,
            solid_group_mib: 16,
            strict_size: false,
            dedup: true,
            overwrite: false,
        });
        save_preferences(&preferences).unwrap();
        let loaded = load_preferences();
        assert_eq!(loaded.language, "en");
        assert_eq!(loaded.theme, "dark");
        assert_eq!(loaded.start_mode, "home");
        assert_eq!(loaded.history_limit, 50);
        let loaded_compression = loaded.compression();
        assert_eq!(loaded_compression.preset, 2);
        assert_eq!(loaded_compression.level, 7);
        assert_eq!(loaded_compression.chunk, 1);
        assert_eq!(loaded_compression.threads, 6);
        assert_eq!(loaded_compression.memory_mib, if platform_ui::HARD_MEMORY_LIMIT { 2048 } else { 0 });
        assert_eq!(loaded_compression.max_seconds, 300);
        assert_eq!(loaded_compression.frame_mib, 8);
        assert_eq!(loaded_compression.solid_kib, 256);
        assert_eq!(loaded_compression.solid_group_mib, 16);
        assert!(loaded_compression.dedup);
        assert!(!loaded_compression.overwrite);

        match previous {
            Some(value) => env::set_var("AC_NATIVE_SETTINGS_FILE", value),
            None => env::remove_var("AC_NATIVE_SETTINGS_FILE"),
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn history_limit_prunes_old_tasks_but_keeps_running_ones() {
        let make = |id: u64, status: TaskStatus| HistoryTask {
            id,
            kind: TaskKind::Compress,
            name: format!("{id}.acp"),
            archive: format!("C:\\{id}.acp"),
            target: String::new(),
            member: String::new(),
            status,
            started_clock: "2026-12-27 22:00:00".into(),
            wall_seconds: None,
            elapsed_ms: None,
            preset: "传统密集".into(),
            level: 9,
            chunk: "4M".into(),
            threads: 4,
            dedup: false,
            overwrite: false,
            strict: false,
            memory_mib: 0,
            max_seconds: 0,
            solid_kib: 0,
            solid_group_mib: 0,
            input_count: 1,
            raw_bytes: None,
            archive_bytes: None,
            chunks: None,
            files: None,
            saving: None,
            ratio: None,
            graphs: String::new(),
            graph_uses: Vec::new(),
            error: String::new(),
            read: false,
            live: None,
            started_at: None,
        };
        let mut state = AppState::new(PathBuf::from("."), None, false);
        state.history_limit = 2;
        state.history_tasks = vec![
            make(1, TaskStatus::Running),
            make(2, TaskStatus::Completed),
            make(3, TaskStatus::Completed),
            make(4, TaskStatus::Failed),
        ];
        prune_history(&mut state);
        assert_eq!(state.history_tasks.len(), 2);
        assert_eq!(state.history_tasks[0].id, 1);
        assert_eq!(state.history_tasks[1].id, 2);
        assert_eq!(state.history_tasks[0].status, TaskStatus::Running);
        // Shrinking to 50 is also reflected in persisted history.
        state.history_limit = 50;
        state.history_tasks = (1..=60)
            .map(|id| make(id, TaskStatus::Completed))
            .collect();
        prune_history(&mut state);
        assert_eq!(state.history_tasks.len(), 50);
        assert_eq!(state.history_tasks.first().unwrap().id, 1);
    }

    #[test]
    #[ignore = "requires ACP_GUI_TEST_ENGINE and ACP_GUI_TEST_ROOT for real archive IO"]
    fn packaged_engine_roundtrip() {
        let engine=Engine::locate(Some(env::var_os("ACP_GUI_TEST_ENGINE").unwrap().into())).unwrap();
        if let Some(archive)=env::var_os("ACP_GUI_TEST_DAG") {
            let info=engine.info(&PathBuf::from(archive)).unwrap();
            let diagram=graph_summary(&info.graphs);
            assert!(diagram.contains("8 个节点") && diagram.contains("in → csv → s1 + s2 + s3 + s4 + s5 + s6"));
            assert!(diagram.contains("stride.v1(lag=11) → zstd.v1(level=19)") && diagram.contains("合流"));
            println!("Measured Seattle DAG:\n{diagram}");
        }
        let base=PathBuf::from(env::var_os("ACP_GUI_TEST_ROOT").unwrap()).join(format!("native-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()));
        let src=base.join("folder"); fs::create_dir_all(&src).unwrap();
        fs::write(src.join("table.csv"),b"sensor,x,y\nA,32,4\nB,19,8\n".repeat(300)).unwrap();
        let raw=base.join("notes.txt"); fs::write(&raw,b"native desktop acceptance").unwrap();
        let mut settings=CompressionSettings::default();
        settings.threads=4;
        for preset in 0..PRESET_NAMES.len() {
            settings.preset=preset;
            let archive=base.join(format!("preset-{preset}.acp"));
            let live=Arc::new(Mutex::new(LiveJob::default()));
            let report=engine.compress(&[src.clone(),raw.clone()], &archive, &settings, &live).unwrap();
            let info=engine.info(&archive).unwrap(); let list=engine.list(&archive).unwrap();
            assert_eq!(info.version,9);
            assert_eq!(report.archive_bytes,fs::metadata(&archive).unwrap().len());
            assert_eq!(info.raw_bytes,report.raw_bytes); assert_eq!(report.files,2);
            assert!(report.graphs.iter().any(|g| g.chunks>0));
            let member=&list.entries.iter().find(|e| e.path.ends_with("notes.txt")).unwrap().path;
            assert_eq!(engine.cat(&archive,member,9).unwrap(),"native de");
            assert!(engine.test(&archive).unwrap().ok);
            let one=base.join(format!("selected-{preset}")); fs::create_dir(&one).unwrap();
            engine.decompress(&archive,&one,false,4,Some(member)).unwrap();
            assert_eq!(fs::read(one.join(member)).unwrap(),fs::read(&raw).unwrap());
            assert!(!one.join("folder/table.csv").exists());
            let all=base.join(format!("all-{preset}")); fs::create_dir(&all).unwrap();
            engine.decompress(&archive,&all,false,4,None).unwrap();
            assert_eq!(fs::read(all.join("folder/table.csv")).unwrap(),fs::read(src.join("table.csv")).unwrap());
            assert!(engine.decompress(&archive,&all,false,4,None).is_err());
            println!("preset={preset} bytes={} raw={} graphs={} round-trip=OK",report.archive_bytes,report.raw_bytes,graph_summary(&report.graphs));
        }
        settings.preset=0; settings.frame_mib=1; settings.memory_mib=4096; settings.max_seconds=180; settings.strict_size=true;
        for (index, solid) in [64, -1].into_iter().enumerate() {
            settings.solid_kib=solid;
            settings.solid_group_mib=4;
            let archive=base.join(format!("custom-{index}.acp"));
            let live=Arc::new(Mutex::new(LiveJob::default()));
            let report=engine.compress(&[src.clone(),raw.clone()], &archive, &settings, &live).unwrap();
            assert_eq!(report.files, 2);
            assert_eq!(engine.info(&archive).unwrap().version,9);
            assert!(engine.test(&archive).unwrap().ok);
            let all=base.join(format!("custom-all-{index}")); fs::create_dir(&all).unwrap();
            engine.decompress(&archive,&all,false,0,None).unwrap();
            assert_eq!(fs::read(all.join("folder/table.csv")).unwrap(),fs::read(src.join("table.csv")).unwrap());
            assert_eq!(fs::read(all.join("notes.txt")).unwrap(),fs::read(&raw).unwrap());
            println!("custom-{index} archive={} solid={} round-trip=OK",report.archive_bytes,solid);
        }
    }
}
