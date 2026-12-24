use anyhow::{Context, Result};
use revx_core::{InvestigationRecord, Report, utc_now};
use revx_workspace::Workspace;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FrontierItem {
    pub key: String,
    pub kind: String,
    pub target: String,
    pub reason: String,
    pub uncertainty: f64,
    pub impact: f64,
    pub evidence_gap: f64,
    pub estimated_tokens: u64,
    pub status: String,
}

impl FrontierItem {
    pub(crate) fn score(&self, visits: &BTreeMap<String, VisitRecord>) -> f64 {
        let gain = self.uncertainty.clamp(0.0, 1.0)
            * self.impact.clamp(0.0, 1.0)
            * (1.0 + self.evidence_gap.clamp(0.0, 1.0));
        let penalty = visits
            .get(&self.key)
            .map(|visit| 1.0 + visit.visits as f64)
            .unwrap_or(1.0);
        gain * 1000.0 / self.estimated_tokens.max(1) as f64 / penalty
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct VisitRecord {
    pub tool_name: String,
    pub tokens_spent: u64,
    pub visits: u64,
    pub last_visited_at: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ClaimRecord {
    pub id: String,
    pub claim: String,
    pub status: String,
    pub evidence_ids: Vec<String>,
    pub independent_origin_count: usize,
    pub required_origins: usize,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CheckpointRecord {
    pub id: String,
    pub note: String,
    pub created_at: String,
    pub frontier: Vec<FrontierItem>,
    pub visits: BTreeMap<String, VisitRecord>,
    pub claims: Vec<ClaimRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct InvestigationState {
    pub frontier: Vec<FrontierItem>,
    pub visits: BTreeMap<String, VisitRecord>,
    pub claims: Vec<ClaimRecord>,
    pub checkpoints: Vec<CheckpointRecord>,
}

fn state_from(record: &InvestigationRecord) -> InvestigationState {
    serde_json::from_value(record.state.clone()).unwrap_or_default()
}

fn stats(state: &InvestigationState) -> serde_json::Value {
    let pending = state
        .frontier
        .iter()
        .filter(|item| item.status == "pending")
        .count();
    serde_json::json!({
        "frontier_total": state.frontier.len(),
        "frontier_pending": pending,
        "visited_targets": state.visits.len(),
        "claims": state.claims.len(),
        "checkpoints": state.checkpoints.len(),
        "tokens_spent": state.visits.values().map(|visit| visit.tokens_spent).sum::<u64>(),
    })
}

fn record_summary(record: &InvestigationRecord, state: &InvestigationState) -> serde_json::Value {
    serde_json::json!({
        "investigation_id": record.id,
        "subject": record.subject,
        "goal": record.goal,
        "status": record.status,
        "created_at": record.created_at.to_rfc3339(),
        "updated_at": record.updated_at.to_rfc3339(),
        "stats": stats(state),
    })
}

fn parse_frontier_item(value: &serde_json::Value, default_reason: &str) -> Option<FrontierItem> {
    if let Some(target) = value.as_str() {
        return Some(FrontierItem {
            key: format!("target:{target}"),
            kind: "target".to_string(),
            target: target.to_string(),
            reason: default_reason.to_string(),
            uncertainty: 0.65,
            impact: 0.6,
            evidence_gap: 0.5,
            estimated_tokens: 1500,
            status: "pending".to_string(),
        });
    }
    let target = value
        .get("target")
        .or_else(|| value.get("ref"))
        .and_then(|value| value.as_str())?
        .to_string();
    let kind = value
        .get("kind")
        .and_then(|value| value.as_str())
        .unwrap_or("target")
        .to_string();
    let key = value
        .get("key")
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{kind}:{target}"));
    Some(FrontierItem {
        key,
        kind,
        target,
        reason: value
            .get("reason")
            .and_then(|value| value.as_str())
            .unwrap_or(default_reason)
            .to_string(),
        uncertainty: value
            .get("uncertainty")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.65),
        impact: value
            .get("impact")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.6),
        evidence_gap: value
            .get("evidence_gap")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.5),
        estimated_tokens: value
            .get("estimated_tokens")
            .and_then(|value| value.as_u64())
            .unwrap_or(1500),
        status: "pending".to_string(),
    })
}

fn seed_frontier(
    ws: &Workspace,
    subject: &str,
    explicit: Option<&Vec<serde_json::Value>>,
) -> Result<Vec<FrontierItem>> {
    if let Some(explicit) = explicit {
        return Ok(explicit
            .iter()
            .filter_map(|value| parse_frontier_item(value, "explicit seed target"))
            .collect());
    }
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    let hits = ws
        .search_functions_paged(subject, 10, 0)
        .unwrap_or_default();
    if hits.is_empty()
        && let Ok(functions) = ws.list_functions()
    {
        for function in functions.into_iter().take(10) {
            let key = format!("function:{:#x}", function.address);
            if seen.insert(key.clone()) {
                items.push(FrontierItem {
                    key,
                    kind: "function".to_string(),
                    target: format!("{} @ {:#x}", function.name, function.address),
                    reason: "indexed function; inspect behavior and references".to_string(),
                    uncertainty: 0.65,
                    impact: 0.6,
                    evidence_gap: 0.5,
                    estimated_tokens: 1600,
                    status: "pending".to_string(),
                });
            }
        }
    } else {
        for hit in hits {
            let key = format!("function:{:#x}", hit.address);
            if seen.insert(key.clone()) {
                items.push(FrontierItem {
                    key,
                    kind: "function".to_string(),
                    target: format!("{} @ {:#x}", hit.name, hit.address),
                    reason: "function matched investigation subject".to_string(),
                    uncertainty: 0.65,
                    impact: 0.65,
                    evidence_gap: 0.5,
                    estimated_tokens: 1600,
                    status: "pending".to_string(),
                });
            }
        }
    }
    if items.is_empty()
        && let Ok(binaries) = ws.binary_record_list()
    {
        for binary in binaries.into_iter().take(10) {
            let key = format!("binary:{}", binary.id);
            if seen.insert(key.clone()) {
                items.push(FrontierItem {
                    key,
                    kind: "binary".to_string(),
                    target: binary.path,
                    reason: "registered binary; inspect entry points and imports".to_string(),
                    uncertainty: 0.75,
                    impact: 0.7,
                    evidence_gap: 0.6,
                    estimated_tokens: 2400,
                    status: "pending".to_string(),
                });
            }
        }
    }
    if items.is_empty() {
        items.push(FrontierItem {
            key: format!("workspace:{subject}"),
            kind: "workspace".to_string(),
            target: subject.to_string(),
            reason: "no indexed functions or binaries; inspect workspace surface".to_string(),
            uncertainty: 0.8,
            impact: 0.7,
            evidence_gap: 0.7,
            estimated_tokens: 2500,
            status: "pending".to_string(),
        });
    }
    Ok(items)
}

pub(crate) fn start(ws: &Workspace, arguments: &serde_json::Value) -> Result<serde_json::Value> {
    let resume_id = arguments
        .get("investigation_id")
        .or_else(|| arguments.get("id"))
        .and_then(|value| value.as_str());
    if let Some(id) = resume_id
        && let Some(mut record) = ws.get_investigation(id)?
    {
        let mut state = state_from(&record);
        if let Some(checkpoint_id) = arguments
            .get("restore_checkpoint_id")
            .and_then(|value| value.as_str())
            && let Some(checkpoint) = state
                .checkpoints
                .iter()
                .find(|checkpoint| checkpoint.id == checkpoint_id)
                .cloned()
        {
            state.frontier = checkpoint.frontier;
            state.visits = checkpoint.visits;
            state.claims = checkpoint.claims;
        }
        if let Some(goal) = arguments.get("goal").and_then(|value| value.as_str()) {
            record.goal = goal.to_string();
        }
        record.status = "open".to_string();
        record.state = serde_json::to_value(&state)?;
        record.updated_at = utc_now();
        ws.save_investigation(&record)?;
        let mut summary = record_summary(&record, &state);
        summary["resumed"] = serde_json::Value::Bool(true);
        return Ok(summary);
    }
    let subject = arguments
        .get("subject")
        .and_then(|value| value.as_str())
        .unwrap_or("workspace")
        .to_string();
    let goal = arguments
        .get("goal")
        .and_then(|value| value.as_str())
        .unwrap_or("Understand the subject with evidence-backed claims")
        .to_string();
    let explicit = arguments
        .get("seed_targets")
        .and_then(|value| value.as_array());
    let frontier = seed_frontier(ws, &subject, explicit)?;
    let state = InvestigationState {
        frontier,
        ..Default::default()
    };
    let now = utc_now();
    let record = InvestigationRecord {
        id: Uuid::new_v4().to_string(),
        subject,
        goal,
        status: "open".to_string(),
        state: serde_json::to_value(&state)?,
        created_at: now,
        updated_at: now,
    };
    ws.save_investigation(&record)?;
    let mut summary = record_summary(&record, &state);
    summary["resumed"] = serde_json::Value::Bool(false);
    summary["seeded_frontier"] = serde_json::Value::Array(
        state
            .frontier
            .iter()
            .map(|item| serde_json::to_value(item).unwrap_or_default())
            .collect(),
    );
    Ok(summary)
}

pub(crate) fn next(ws: &Workspace, arguments: &serde_json::Value) -> Result<serde_json::Value> {
    let id = arguments
        .get("investigation_id")
        .or_else(|| arguments.get("id"))
        .and_then(|value| value.as_str())
        .context("investigation_next requires `investigation_id`")?;
    let limit = arguments
        .get("limit")
        .and_then(|value| value.as_u64())
        .unwrap_or(3)
        .clamp(1, 10) as usize;
    let record = ws
        .get_investigation(id)?
        .context("investigation not found")?;
    let state = state_from(&record);
    let mut pending = state
        .frontier
        .iter()
        .filter(|item| item.status == "pending")
        .map(|item| {
            let score = item.score(&state.visits);
            serde_json::json!({
                "key": item.key,
                "kind": item.kind,
                "target": item.target,
                "reason": item.reason,
                "score": score,
                "estimated_tokens": item.estimated_tokens,
                "uncertainty": item.uncertainty,
                "impact": item.impact,
                "evidence_gap": item.evidence_gap,
                "why": "score = uncertainty * impact * (1 + evidence_gap) * 1000 / estimated_tokens / visit_penalty",
            })
        })
        .collect::<Vec<_>>();
    pending.sort_by(|a, b| {
        b["score"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&a["score"].as_f64().unwrap_or(0.0))
            .then_with(|| a["key"].as_str().cmp(&b["key"].as_str()))
    });
    pending.truncate(limit);
    Ok(serde_json::json!({
        "investigation_id": record.id,
        "subject": record.subject,
        "goal": record.goal,
        "stats": stats(&state),
        "next_actions": pending,
        "instruction": "Record the chosen target with investigation_record, then call investigation_next again.",
    }))
}

pub(crate) fn record(ws: &Workspace, arguments: &serde_json::Value) -> Result<serde_json::Value> {
    let id = arguments
        .get("investigation_id")
        .or_else(|| arguments.get("id"))
        .and_then(|value| value.as_str())
        .context("investigation_record requires `investigation_id`")?;
    let mut record = ws
        .get_investigation(id)?
        .context("investigation not found")?;
    let mut state = state_from(&record);
    let mut recorded_target = None;
    if let Some(target_key) = arguments.get("target_key").and_then(|value| value.as_str()) {
        let tool_name = arguments
            .get("tool_name")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        let tokens_spent = arguments
            .get("tokens_spent")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let note = arguments
            .get("note")
            .and_then(|value| value.as_str())
            .map(str::to_string);
        let now = utc_now().to_rfc3339();
        let visit = state.visits.entry(target_key.to_string()).or_default();
        visit.tool_name = tool_name;
        visit.tokens_spent = visit.tokens_spent.saturating_add(tokens_spent);
        visit.visits = visit.visits.saturating_add(1);
        visit.last_visited_at = now;
        visit.note = note;
        if let Some(item) = state
            .frontier
            .iter_mut()
            .find(|item| item.key == target_key)
        {
            item.status = "visited".to_string();
        }
        recorded_target = Some(target_key.to_string());
    }
    if let Some(discovered) = arguments
        .get("discovered")
        .and_then(|value| value.as_array())
    {
        let existing = state
            .frontier
            .iter()
            .map(|item| item.key.clone())
            .collect::<BTreeSet<_>>();
        for value in discovered {
            if let Some(item) = parse_frontier_item(value, "discovered during investigation")
                && !existing.contains(&item.key)
            {
                state.frontier.push(item);
            }
        }
    }
    if let Some(claim_value) = arguments.get("claim") {
        let Some(claim_text) = claim_value.get("claim").and_then(|value| value.as_str()) else {
            anyhow::bail!("claim object requires string `claim`");
        };
        let claim = ClaimRecord {
            id: claim_value
                .get("id")
                .and_then(|value| value.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            claim: claim_text.to_string(),
            status: claim_value
                .get("status")
                .and_then(|value| value.as_str())
                .unwrap_or("unverified")
                .to_string(),
            evidence_ids: claim_value
                .get("evidence_ids")
                .and_then(|value| value.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            independent_origin_count: claim_value
                .get("independent_origin_count")
                .and_then(|value| value.as_u64())
                .unwrap_or(0) as usize,
            required_origins: claim_value
                .get("required_origins")
                .and_then(|value| value.as_u64())
                .unwrap_or(2) as usize,
            updated_at: utc_now().to_rfc3339(),
        };
        if let Some(existing) = state
            .claims
            .iter_mut()
            .find(|existing| existing.id == claim.id || existing.claim == claim.claim)
        {
            *existing = claim;
        } else {
            state.claims.push(claim);
        }
    }
    if let Some(outcome) = arguments.get("outcome").and_then(|value| value.as_str())
        && (outcome == "closed" || outcome == "answered")
    {
        record.status = outcome.to_string();
    }
    record.state = serde_json::to_value(&state)?;
    record.updated_at = utc_now();
    ws.save_investigation(&record)?;
    Ok(serde_json::json!({
        "investigation_id": record.id,
        "recorded_target": recorded_target,
        "status": record.status,
        "stats": stats(&state),
    }))
}

pub(crate) fn checkpoint(
    ws: &Workspace,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value> {
    let id = arguments
        .get("investigation_id")
        .or_else(|| arguments.get("id"))
        .and_then(|value| value.as_str())
        .context("investigation_checkpoint requires `investigation_id`")?;
    let mut record = ws
        .get_investigation(id)?
        .context("investigation not found")?;
    let mut state = state_from(&record);
    if let Some(restore_id) = arguments
        .get("restore_checkpoint_id")
        .and_then(|value| value.as_str())
    {
        let checkpoint = state
            .checkpoints
            .iter()
            .find(|checkpoint| checkpoint.id == restore_id)
            .cloned()
            .context("checkpoint not found")?;
        state.frontier = checkpoint.frontier;
        state.visits = checkpoint.visits;
        state.claims = checkpoint.claims;
        record.state = serde_json::to_value(&state)?;
        record.updated_at = utc_now();
        ws.save_investigation(&record)?;
        return Ok(serde_json::json!({
            "investigation_id": record.id,
            "restored_checkpoint_id": restore_id,
            "stats": stats(&state),
        }));
    }
    let checkpoint = CheckpointRecord {
        id: Uuid::new_v4().to_string(),
        note: arguments
            .get("note")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string(),
        created_at: utc_now().to_rfc3339(),
        frontier: state.frontier.clone(),
        visits: state.visits.clone(),
        claims: state.claims.clone(),
    };
    let checkpoint_id = checkpoint.id.clone();
    state.checkpoints.push(checkpoint);
    if state.checkpoints.len() > 50 {
        let drop = state.checkpoints.len() - 50;
        state.checkpoints.drain(0..drop);
    }
    record.state = serde_json::to_value(&state)?;
    record.updated_at = utc_now();
    ws.save_investigation(&record)?;
    Ok(serde_json::json!({
        "investigation_id": record.id,
        "checkpoint_id": checkpoint_id,
        "stats": stats(&state),
    }))
}

pub(crate) fn report(ws: &Workspace, arguments: &serde_json::Value) -> Result<serde_json::Value> {
    let id = arguments
        .get("investigation_id")
        .or_else(|| arguments.get("id"))
        .and_then(|value| value.as_str())
        .context("investigation_report requires `investigation_id`")?;
    let record = ws
        .get_investigation(id)?
        .context("investigation not found")?;
    let state = state_from(&record);
    let counts = stats(&state);
    let mut body = String::new();
    body.push_str(&format!("# Investigation {}\n\n", record.id));
    body.push_str(&format!("- subject: {}\n", record.subject));
    body.push_str(&format!("- goal: {}\n", record.goal));
    body.push_str(&format!("- status: {}\n", record.status));
    body.push_str(&format!(
        "- pending frontier: {}\n",
        counts["frontier_pending"]
    ));
    body.push_str(&format!(
        "- visited targets: {}\n",
        counts["visited_targets"]
    ));
    body.push_str(&format!("- claims: {}\n", counts["claims"]));
    body.push_str(&format!("- checkpoints: {}\n\n", counts["checkpoints"]));
    body.push_str("## Pending frontier\n");
    if state.frontier.iter().all(|item| item.status != "pending") {
        body.push_str("- none\n");
    }
    for item in state
        .frontier
        .iter()
        .filter(|item| item.status == "pending")
    {
        body.push_str(&format!(
            "- [{}] {} :: {} (score={:.2}, tokens={})\n",
            item.kind,
            item.target,
            item.reason,
            item.score(&state.visits),
            item.estimated_tokens
        ));
    }
    body.push_str("\n## Claims\n");
    if state.claims.is_empty() {
        body.push_str("- none\n");
    }
    for claim in &state.claims {
        body.push_str(&format!(
            "- [{}] {} (origins {}/{}; evidence: {})\n",
            claim.status,
            claim.claim,
            claim.independent_origin_count,
            claim.required_origins,
            if claim.evidence_ids.is_empty() {
                "none".to_string()
            } else {
                claim.evidence_ids.join(", ")
            }
        ));
    }
    body.push_str("\n## Visits\n");
    if state.visits.is_empty() {
        body.push_str("- none\n");
    }
    for (key, visit) in &state.visits {
        body.push_str(&format!(
            "- {} via {} ({} visit(s), ~{} tokens)\n",
            key, visit.tool_name, visit.visits, visit.tokens_spent
        ));
    }
    let report = Report {
        id: format!("investigation-report-{}", record.id),
        topic: record.goal.clone(),
        body: body.clone(),
        evidence_ids: state
            .claims
            .iter()
            .flat_map(|claim| claim.evidence_ids.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    };
    let artifact = ws.save_report(&report)?;
    Ok(serde_json::json!({
        "investigation_id": record.id,
        "report": report,
        "artifact": artifact,
        "stats": counts,
    }))
}
