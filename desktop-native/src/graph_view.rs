//! Read-only visualization of the dag.v1 DSL stored in archive graph descriptions.
//! Mirrors the port and scheduling rules in engine/src/codecs/dag.cpp; never
//! invokes a codec or claims to validate the codec's data types or payload.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::HashSet;
use crate::i18n;

struct Step<'a> { src: Vec<&'a str>, op: &'a str, dst: Vec<&'a str> }

fn ports(s: &str) -> Option<Vec<&str>> {
    let v: Vec<_> = s.split('+').collect();
    if !(1..=24).contains(&v.len()) || v.iter().any(|x| x.is_empty() || x.len()>32 ||
        !x.bytes().all(|c| c.is_ascii_alphanumeric() || c==b'_')) { return None; }
    Some(v)
}

fn topology(spec: &str) -> Option<Vec<Step<'_>>> {
    if spec.is_empty() || spec.len()>8192 || !spec.bytes().all(|c| c.is_ascii_graphic()) { return None; }
    let mut produced=HashSet::from(["in"]);
    let mut consumed=HashSet::from(["out"]);
    let mut pending=Vec::new();
    for stmt in spec.split('|') {
        if pending.len()>=64 { return None; }
        let mut p=stmt.split(':'); let src=ports(p.next()?)?;
        let op=p.next()?; let dst=ports(p.next()?)?;
        if op.is_empty() || p.next().is_some() || src.iter().any(|v| !consumed.insert(*v))
            || dst.iter().any(|v| !produced.insert(*v)) || ((src.len()>1)!=(op=="join"))
            || (src.len()>1 && dst.len()>1) { return None; }
        pending.push(Step{src,op,dst});
    }
    if produced!=consumed {return None;}
    let mut ready=HashSet::from(["in"]); let mut out=Vec::new();
    while !pending.is_empty() {
        let idx=pending.iter().position(|s| s.src.iter().all(|p| ready.contains(p)))?;
        let step=pending.remove(idx);
        ready.extend(step.dst.iter().copied()); out.push(step);
    }
    Some(out)
}

pub(super) fn describe(chain: &str, chunks: u64, bytes: &str) -> String {
    let meta=i18n::tf(
        "{chunks} 块 · 载荷 {bytes}",
        &[("chunks", chunks.to_string()), ("bytes", bytes.to_string())],
    );
    if !chain.contains("dag.v1") { return format!("{chain}  ·  {meta}"); }
    let raw=chain.strip_prefix("dag.v1[spec=").and_then(|x| x.strip_suffix(']'));
    let decoded=raw.filter(|b| b.len()<=10924).and_then(|b| STANDARD.decode(b).ok())
        .and_then(|b| String::from_utf8(b).ok());
    let Some(steps)=decoded.as_deref().and_then(topology) else {
        let prefix:String=chain.chars().take(300).collect();
        let ellipsis = if prefix.len()<chain.len(){"…"}else{""};
        return i18n::tf(
            "无法展开该 DAG（未知或无效描述） · {meta}\n原始描述：{prefix}{ellipsis}",
            &[
                ("meta", meta),
                ("prefix", prefix),
                ("ellipsis", ellipsis.to_string()),
            ],
        );
    };
    let mut rows=vec![i18n::tf(
        "DAG v1 · {count} 个节点 · {meta}",
        &[("count", steps.len().to_string()), ("meta", meta)],
    )];
    for (i,step) in steps.iter().enumerate() {
        let kind=if step.dst.len()>1{i18n::tr("拆流")}else if step.src.len()>1{i18n::tr("合流")}else{i18n::tr("编码")};
        let op=step.op.replace("->"," → ");
        rows.push(format!("{:02}  {}  {} → {} → {}",i+1,kind,step.src.join(" + "),op,step.dst.join(" + ")));
    }
    rows.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ChainKind { Dag, Linear, Unparsed }

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ParsedOp { pub name: String, pub detail: String }

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ParsedStep {
    pub split: bool,
    pub join: bool,
    pub sources: Vec<String>,
    pub ops: Vec<ParsedOp>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ParsedChain {
    pub kind: ChainKind,
    pub node_count: Option<usize>,
    pub steps: Vec<ParsedStep>,
    /// Raw chain prefix or raw error block, used for warning cards/fallbacks.
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct LegacyChain {
    pub chain: ParsedChain,
    pub chunks: Option<u64>,
    pub payload: Option<String>,
    pub raw_block: String,
}

fn parse_codec(segment: &str) -> Option<ParsedOp> {
    let segment = segment.trim();
    if segment.is_empty() { return None; }
    if let Some(open) = segment.find(|c| c == '[' || c == '(') {
        let close = if segment.as_bytes()[open] == b'[' { ']' } else { ')' };
        if segment.ends_with(close) && open > 0 {
            let name = segment[..open].trim();
            let detail = segment[open + 1..segment.len() - 1]
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if !name.is_empty() {
                return Some(ParsedOp { name: name.to_string(), detail });
            }
        }
    }
    Some(ParsedOp { name: segment.to_string(), detail: String::new() })
}

fn parse_ops(expression: &str) -> Vec<ParsedOp> {
    expression
        .replace('→', "->")
        .split("->")
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .filter_map(parse_codec)
        .collect()
}

fn parse_linear_steps(chain: &str) -> Vec<ParsedStep> {
    let normalized = chain.replace('→', "->");
    let parts: Vec<&str> = normalized.split("->").map(str::trim).collect();
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return Vec::new();
    }
    let mut steps = Vec::with_capacity(parts.len());
    let mut previous = "in".to_string();
    for (index, part) in parts.iter().enumerate() {
        let Some(op) = parse_codec(part) else { return Vec::new(); };
        let target = if index + 1 == parts.len() {
            "out".to_string()
        } else {
            format!("s{}", index + 1)
        };
        steps.push(ParsedStep {
            split: false,
            join: false,
            sources: vec![previous],
            ops: vec![op],
            targets: vec![target.clone()],
        });
        previous = target;
    }
    steps
}

/// Parse either a `dag.v1[spec=...]` descriptor or a linear codec pipeline.
pub(super) fn parse_chain(chain: &str) -> ParsedChain {
    if chain.contains("dag.v1") {
        let raw = chain.strip_prefix("dag.v1[spec=").and_then(|value| value.strip_suffix(']'));
        let decoded = raw
            .filter(|value| value.len() <= 10924)
            .and_then(|value| STANDARD.decode(value).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok());
        if let Some(steps) = decoded.as_deref().and_then(topology) {
            let parsed_steps = steps
                .iter()
                .map(|step| {
                    let ops = parse_ops(step.op);
                    ParsedStep {
                        split: step.dst.len() > 1,
                        join: step.src.len() > 1,
                        sources: step.src.iter().map(|port| (*port).to_string()).collect(),
                        ops: if ops.is_empty() {
                            vec![ParsedOp { name: step.op.to_string(), detail: String::new() }]
                        } else {
                            ops
                        },
                        targets: step.dst.iter().map(|port| (*port).to_string()).collect(),
                    }
                })
                .collect();
            return ParsedChain {
                kind: ChainKind::Dag,
                node_count: Some(steps.len()),
                steps: parsed_steps,
                raw: String::new(),
            };
        }
        let prefix: String = chain.chars().take(300).collect();
        let raw = if prefix.len() < chain.len() { format!("{prefix}…") } else { prefix };
        return ParsedChain { kind: ChainKind::Unparsed, node_count: None, steps: Vec::new(), raw };
    }
    let steps = parse_linear_steps(chain);
    if steps.is_empty() {
        ParsedChain { kind: ChainKind::Unparsed, node_count: None, steps: Vec::new(), raw: chain.to_string() }
    } else {
        ParsedChain { kind: ChainKind::Linear, node_count: Some(steps.len()), steps, raw: chain.to_string() }
    }
}

fn first_u64(text: &str) -> Option<u64> {
    let digits: String = text
        .chars()
        .skip_while(|ch| !ch.is_ascii_digit())
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn payload_value(segment: &str) -> Option<String> {
    let trimmed = segment.trim();
    let first = trimmed.split_whitespace().next()?;
    let value = if first.eq_ignore_ascii_case("payload") || first == "载荷" {
        trimmed[first.len()..].trim().to_string()
    } else {
        trimmed.to_string()
    };
    (!value.is_empty()).then_some(value)
}

fn parse_legacy_step(line: &str) -> Option<ParsedStep> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 || !tokens[0].chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let rest = tokens[2..].join(" ");
    let segments: Vec<&str> = rest.split('→').map(str::trim).filter(|part| !part.is_empty()).collect();
    if segments.len() < 3 { return None; }
    let ports = |segment: &str| -> Vec<String> {
        segment
            .split('+')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    };
    let sources = ports(segments[0]);
    let targets = ports(segments[segments.len() - 1]);
    if sources.is_empty() || targets.is_empty() { return None; }
    let ops = parse_ops(&segments[1..segments.len() - 1].join(" -> "));
    if ops.is_empty() { return None; }
    Some(ParsedStep {
        split: targets.len() > 1,
        join: sources.len() > 1,
        sources,
        ops,
        targets,
    })
}

/// Recover the structured flow from text saved by older builds (and from the
/// rendered fallback) so existing history entries get the same visual cards.
/// Header labels are inferred from numbers; step kinds are inferred from port
/// counts, so both Chinese and English saved text parse the same way.
pub(super) fn parse_legacy_graphs(text: &str) -> Vec<LegacyChain> {
    let normalized = text.replace("\r\n", "\n");
    let blocks: Vec<&str> = normalized.split("\n\n").map(str::trim).filter(|block| !block.is_empty()).collect();
    let mut chains = Vec::new();
    for raw_block in blocks {
        let first = raw_block.lines().next().unwrap_or("").trim();
        let parts: Vec<&str> = first.split('·').map(str::trim).collect();
        if first.starts_with("DAG v1") && parts.len() >= 4 {
            let node_count = first_u64(parts[1]).map(|value| value as usize);
            let chunks = first_u64(parts[2]);
            let payload = payload_value(parts[3]);
            let steps: Vec<ParsedStep> = raw_block
                .lines()
                .skip(1)
                .filter_map(|line| parse_legacy_step(line.trim()))
                .collect();
            let kind = if steps.is_empty() { ChainKind::Unparsed } else { ChainKind::Dag };
            let chain = ParsedChain {
                kind,
                node_count,
                steps,
                raw: if kind == ChainKind::Unparsed { raw_block.to_string() } else { String::new() },
            };
            chains.push(LegacyChain { chain, chunks, payload, raw_block: raw_block.to_string() });
        } else if first.starts_with("无法展开") || first.starts_with("Cannot expand") {
            chains.push(LegacyChain {
                chain: ParsedChain {
                    kind: ChainKind::Unparsed,
                    node_count: None,
                    steps: Vec::new(),
                    raw: raw_block.to_string(),
                },
                chunks: None,
                payload: None,
                raw_block: raw_block.to_string(),
            });
        } else if parts.len() >= 3 {
            let chunks = first_u64(parts[1]);
            let payload = payload_value(parts[2]);
            let parsed = parse_chain(parts[0]);
            let chain = if parsed.kind == ChainKind::Unparsed {
                ParsedChain { raw: raw_block.to_string(), ..parsed }
            } else {
                parsed
            };
            chains.push(LegacyChain { chain, chunks, payload, raw_block: raw_block.to_string() });
        } else {
            chains.push(LegacyChain {
                chain: ParsedChain {
                    kind: ChainKind::Unparsed,
                    node_count: None,
                    steps: Vec::new(),
                    raw: raw_block.to_string(),
                },
                chunks: None,
                payload: None,
                raw_block: raw_block.to_string(),
            });
        }
    }
    chains
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wrap(spec:&str)->String {format!("dag.v1[spec={}]",STANDARD.encode(spec))}
    #[test]
    fn renders_measured_branches_in_topological_order() {
        let text=describe(&wrap("s1:s1codec:s3|s1x:zstd.v1(level=19):s4|in:csv:s1+s1x|s3+s4:join:out"),2,"82 B");
        assert!(text.contains("4 个节点")); assert!(text.find("拆流").unwrap()<text.find("s1codec").unwrap());
        assert!(text.contains("s1x → zstd.v1(level=19) → s4")); assert!(text.contains("s3 + s4 → join → out"));
    }
    #[test]
    fn leaves_cycle_unconnected_duplicate_and_unknown_descriptor_uninterpreted() {
        for s in ["in:csv:a+b|a:zstd:out","in:cm:out|a:cm:b|b:cm:a","in:split:a+a|a:cm:out","in:cm:x|in:cm:out"] {
            assert!(describe(&wrap(s),1,"5 B").contains("原始描述"));
        }
        assert!(describe("dag.v1[spec=!!]",3,"?",).contains("原始描述"));
        assert!(describe("before->dag.v1[spec=AA==]",3,"?",).contains("原始描述"));
    }
    #[test]
    fn scalar_and_first_order_chain_remain_exact() {
        assert_eq!(describe("cm.v1",2,"3 B"),"cm.v1  ·  2 块 · 载荷 3 B");
        let desc=describe(&wrap("in:stride.v1(lag=11)->zstd.v1(level=19):out"),1,"4 B");
        assert!(desc.contains("in → stride.v1(lag=11) → zstd.v1(level=19) → out"));
    }

    #[test]
    fn parses_linear_and_dag_structures() {
        let linear = parse_chain("stride.v1 -> cm.v1");
        assert_eq!(linear.kind, ChainKind::Linear);
        assert_eq!(linear.node_count, Some(2));
        assert_eq!(linear.steps.len(), 2);
        assert_eq!(linear.steps[0].sources, vec!["in"]);
        assert_eq!(linear.steps[0].ops[0].name, "stride.v1");
        assert_eq!(linear.steps[0].targets, vec!["s1"]);
        assert_eq!(linear.steps[1].sources, vec!["s1"]);
        assert_eq!(linear.steps[1].targets, vec!["out"]);

        let braced = parse_chain("zstd.v1(level=19) -> lzma2.xz.v1[level=6,extreme=0]");
        assert_eq!(braced.kind, ChainKind::Linear);
        assert_eq!(braced.steps[0].ops[0].detail, "level=19");
        assert_eq!(braced.steps[1].ops[0].detail, "level=6, extreme=0");

        let dag = parse_chain(&wrap("s1:s1codec:s3|s1x:zstd.v1(level=19):s4|in:csv:s1+s1x|s3+s4:join:out"));
        assert_eq!(dag.kind, ChainKind::Dag);
        assert_eq!(dag.node_count, Some(4));
        assert!(dag.steps[0].split);
        assert_eq!(dag.steps[0].sources, vec!["in"]);
        assert_eq!(dag.steps[0].targets, vec!["s1", "s1x"]);
        let join = dag.steps.iter().find(|step| step.join).expect("join step");
        assert_eq!(join.sources, vec!["s3", "s4"]);
        assert_eq!(join.ops[0].name, "join");
        assert_eq!(join.targets, vec!["out"]);

        let invalid = parse_chain("dag.v1[spec=!!]");
        assert_eq!(invalid.kind, ChainKind::Unparsed);
        assert!(invalid.raw.contains("dag.v1[spec=!!]"));
    }

    #[test]
    fn parses_legacy_rendered_graph_blocks_into_flows() {
        let legacy = "zstd.v1[level=19]  ·  51 块 · 载荷 880.22 MB\n\n\
DAG v1 · 4 个节点 · 61 块 · 载荷 375.18 MB\n\
01  拆流  in → zipdir1 → s1 + s2\n\
02  编码  s1 → stride.v1(lag=11) → zstd.v1(level=19) → s3\n\
03  编码  s2 → cm.v1 → s4\n\
04  合流  s3 + s4 → join → out\n\n\
无法展开该 DAG（未知或无效描述） · 2 块 · 载荷 1 B\n\
原始描述：dag.v1[spec=!!]";
        let chains = parse_legacy_graphs(legacy);
        assert_eq!(chains.len(), 3);
        assert_eq!(chains[0].chain.kind, ChainKind::Linear);
        assert_eq!(chains[0].chunks, Some(51));
        assert_eq!(chains[0].payload.as_deref(), Some("880.22 MB"));
        assert_eq!(chains[0].chain.steps.len(), 1);
        assert_eq!(chains[0].chain.steps[0].ops[0].detail, "level=19");

        assert_eq!(chains[1].chain.kind, ChainKind::Dag);
        assert_eq!(chains[1].chain.node_count, Some(4));
        assert_eq!(chains[1].chunks, Some(61));
        assert_eq!(chains[1].payload.as_deref(), Some("375.18 MB"));
        assert_eq!(chains[1].chain.steps.len(), 4);
        assert!(chains[1].chain.steps[0].split);
        assert_eq!(chains[1].chain.steps[0].targets, vec!["s1", "s2"]);
        assert_eq!(chains[1].chain.steps[1].ops.len(), 2);
        assert_eq!(chains[1].chain.steps[1].ops[1].detail, "level=19");
        assert!(chains[1].chain.steps[3].join);

        assert_eq!(chains[2].chain.kind, ChainKind::Unparsed);
        assert!(chains[2].raw_block.contains("原始描述"));
    }
}
