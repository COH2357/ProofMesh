//! Deterministic recheck suggestions after a pinned toolkit entry changes.
//!
//! This module is pure domain logic. A later service can persist the
//! `ReactivationStore` entries under their stable `suggestion_id` or call
//! `reactivation_suggestion` while projecting a versioned toolkit change.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const REUSE_SCHEMA: &str = "pm.research_reuse.v1";

/// A historical route's pinned use of one toolkit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResearchRouteToolUse {
    pub project_id: String,
    pub task_id: String,
    pub target_version: i64,
    pub route_id: String,
    pub entry_id: String,
    pub module: String,
    pub revision: String,
    /// Free-form scope keys, for example `all_finite` or `fixed_shift`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Exact declarations used by the route. If a change names its affected
    /// declarations, at least one of these must intersect that set.
    #[serde(default)]
    pub declarations: Vec<String>,
    /// Stable pointer to the route evidence, receipt or discussion.
    pub evidence_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolkitChangeKind {
    Updated,
    Retracted,
}

/// Versioned input from the toolkit index or retrieval layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolkitChangeEvent {
    pub event_id: String,
    pub entry_id: String,
    pub module: String,
    pub change: ToolkitChangeKind,
    /// The revision whose dependents must be reconsidered.
    pub from_revision: String,
    /// New revision for an update; a retraction has no replacement revision.
    pub to_revision: Option<String>,
    /// Only routes with at least one matching scope key are selected.
    pub affected_scopes: Vec<String>,
    /// If empty, the entry changed outside a declaration-level cut and the
    /// match is module-wide. Otherwise a route must use at least one listed
    /// declaration.
    #[serde(default)]
    pub changed_declarations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedResearchRoute {
    pub project_id: String,
    pub task_id: String,
    pub target_version: i64,
    pub route_id: String,
    pub pinned_revision: String,
    pub matched_scopes: Vec<String>,
    pub matched_declarations: Vec<String>,
    pub evidence_ref: String,
}

/// One suggestion for one change event, with all affected routes attached.
///
/// Its id is derived only from the event id so repeated deliveries of the same
/// event stay idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactivationSuggestion {
    pub schema_version: u32,
    pub suggestion_id: String,
    pub event_id: String,
    pub entry_id: String,
    pub module: String,
    pub change: ToolkitChangeKind,
    pub from_revision: String,
    pub to_revision: Option<String>,
    pub reason: String,
    pub requires_revalidation: bool,
    pub affected_routes: Vec<AffectedResearchRoute>,
}

/// In-memory dedupe view for the stable suggestion id. A later service can
/// use the same id as a unique key instead of storing this struct verbatim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactivationStore {
    #[serde(default)]
    suggestions: BTreeMap<String, ReactivationSuggestion>,
}

fn nonempty(value: &str) -> bool {
    !value.trim().is_empty()
}

fn valid_event(event: &ToolkitChangeEvent) -> bool {
    if !nonempty(&event.event_id)
        || !nonempty(&event.entry_id)
        || !nonempty(&event.module)
        || !nonempty(&event.from_revision)
    {
        return false;
    }
    match event.change {
        ToolkitChangeKind::Updated => event
            .to_revision
            .as_deref()
            .is_some_and(|next| nonempty(next) && next != event.from_revision.as_str()),
        ToolkitChangeKind::Retracted => event.to_revision.is_none(),
    }
}

fn valid_route(route: &ResearchRouteToolUse) -> bool {
    nonempty(&route.project_id)
        && nonempty(&route.task_id)
        && nonempty(&route.route_id)
        && nonempty(&route.entry_id)
        && nonempty(&route.module)
        && nonempty(&route.revision)
        && nonempty(&route.evidence_ref)
}

fn sorted_unique<'a>(items: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    items
        .into_iter()
        .filter(|item| nonempty(item.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn matched_scopes(route: &ResearchRouteToolUse, event: &ToolkitChangeEvent) -> Vec<String> {
    let affected = event
        .affected_scopes
        .iter()
        .filter(|scope| nonempty(scope.as_str()))
        .cloned()
        .collect::<BTreeSet<String>>();
    sorted_unique(
        route
            .scopes
            .iter()
            .filter(|scope| affected.contains(scope.as_str())),
    )
}

fn matched_declarations(
    route: &ResearchRouteToolUse,
    event: &ToolkitChangeEvent,
) -> Option<Vec<String>> {
    let changed = event
        .changed_declarations
        .iter()
        .filter(|declaration| nonempty(declaration.as_str()))
        .cloned()
        .collect::<BTreeSet<String>>();
    if changed.is_empty() {
        return Some(Vec::new());
    }
    let matched = sorted_unique(
        route
            .declarations
            .iter()
            .filter(|declaration| changed.contains(declaration.as_str())),
    );
    (!matched.is_empty()).then_some(matched)
}

fn suggestion_id(event_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(REUSE_SCHEMA.as_bytes());
    digest.update([0]);
    digest.update(event_id.as_bytes());
    format!("{:x}", digest.finalize())
}

/// Produce at most one suggestion for this event.
///
/// Selection requires the same entry and module, the revision named by the
/// change, a matching scope key and (when the change lists them) a matching
/// declaration. A retraction has the same matching rules and no next revision.
pub fn reactivation_suggestion(
    event: &ToolkitChangeEvent,
    routes: &[ResearchRouteToolUse],
) -> Option<ReactivationSuggestion> {
    if !valid_event(event) {
        return None;
    }
    let mut affected_by_route: BTreeMap<&str, AffectedResearchRoute> = BTreeMap::new();
    for route in routes {
        if !valid_route(route)
            || route.entry_id != event.entry_id
            || route.module != event.module
            || route.revision != event.from_revision
        {
            continue;
        }
        let scopes = matched_scopes(route, event);
        if scopes.is_empty() {
            continue;
        }
        let Some(declarations) = matched_declarations(route, event) else {
            continue;
        };
        affected_by_route
            .entry(route.route_id.as_str())
            .or_insert_with(|| AffectedResearchRoute {
                project_id: route.project_id.clone(),
                task_id: route.task_id.clone(),
                target_version: route.target_version,
                route_id: route.route_id.clone(),
                pinned_revision: route.revision.clone(),
                matched_scopes: scopes,
                matched_declarations: declarations,
                evidence_ref: route.evidence_ref.clone(),
            });
    }
    if affected_by_route.is_empty() {
        return None;
    }
    let (reason, requires_revalidation) = match event.change {
        ToolkitChangeKind::Updated => ("toolkit_updated", true),
        ToolkitChangeKind::Retracted => ("toolkit_retracted", true),
    };
    Some(ReactivationSuggestion {
        schema_version: 1,
        suggestion_id: suggestion_id(&event.event_id),
        event_id: event.event_id.clone(),
        entry_id: event.entry_id.clone(),
        module: event.module.clone(),
        change: event.change,
        from_revision: event.from_revision.clone(),
        to_revision: event.to_revision.clone(),
        reason: reason.to_string(),
        requires_revalidation,
        affected_routes: affected_by_route.into_values().collect(),
    })
}

impl ReactivationStore {
    /// Insert a suggestion unless its stable id is already present.
    /// Returns true only when a new suggestion was added.
    pub fn accept(&mut self, suggestion: ReactivationSuggestion) -> bool {
        let id = suggestion.suggestion_id.clone();
        if self.suggestions.contains_key(&id) {
            return false;
        }
        self.suggestions.insert(id, suggestion);
        true
    }

    /// Evaluate one delivery and insert its suggestion if it is new.
    /// A repeated delivery of the same event returns false.
    pub fn accept_event(
        &mut self,
        event: &ToolkitChangeEvent,
        routes: &[ResearchRouteToolUse],
    ) -> bool {
        match reactivation_suggestion(event, routes) {
            Some(suggestion) => self.accept(suggestion),
            None => false,
        }
    }

    pub fn get(&self, suggestion_id: &str) -> Option<&ReactivationSuggestion> {
        self.suggestions.get(suggestion_id)
    }

    pub fn suggestions(&self) -> impl Iterator<Item = &ReactivationSuggestion> {
        self.suggestions.values()
    }

    pub fn len(&self) -> usize {
        self.suggestions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.suggestions.is_empty()
    }
}
