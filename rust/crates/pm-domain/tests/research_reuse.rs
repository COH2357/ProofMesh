use pm_domain::research_reuse::{
    reactivation_suggestion, ReactivationStore, ResearchRouteToolUse, ToolkitChangeEvent,
    ToolkitChangeKind,
};

const ENTRY: &str = "VaughanHeathBrownKitCore";
const MODULE: &str = "GoldbachCircleToolkit.VaughanHeathBrownKitCore";
const IDENTITY: &str = "GoldbachCircleToolkit.VaughanHeathBrownKitCore.vaughan_identity";
const FINITE_SUM: &str = "GoldbachCircleToolkit.VaughanHeathBrownKitCore.vaughan_finite_sum";

fn route(id: &str) -> ResearchRouteToolUse {
    ResearchRouteToolUse {
        project_id: "project-e3".into(),
        task_id: "task-e3".into(),
        target_version: 7,
        route_id: id.into(),
        entry_id: ENTRY.into(),
        module: MODULE.into(),
        revision: "rev-old".into(),
        scopes: vec!["all_finite".into()],
        declarations: vec![IDENTITY.into()],
        evidence_ref: format!("route-evidence:{id}"),
    }
}

fn update() -> ToolkitChangeEvent {
    ToolkitChangeEvent {
        event_id: "toolkit-event-1".into(),
        entry_id: ENTRY.into(),
        module: MODULE.into(),
        change: ToolkitChangeKind::Updated,
        from_revision: "rev-old".into(),
        to_revision: Some("rev-new".into()),
        affected_scopes: vec!["all_finite".into()],
        changed_declarations: vec![IDENTITY.into(), FINITE_SUM.into()],
    }
}

fn retract() -> ToolkitChangeEvent {
    ToolkitChangeEvent {
        event_id: "toolkit-retract-1".into(),
        entry_id: ENTRY.into(),
        module: MODULE.into(),
        change: ToolkitChangeKind::Retracted,
        from_revision: "rev-old".into(),
        to_revision: None,
        affected_scopes: vec!["all_finite".into()],
        changed_declarations: Vec::new(),
    }
}

#[test]
fn update_selects_only_matching_revision_and_scope() {
    let mut second = route("route-2");
    second.declarations = vec![FINITE_SUM.into()];
    let mut wrong_revision = route("route-wrong-revision");
    wrong_revision.revision = "rev-other".into();
    let mut wrong_scope = route("route-wrong-scope");
    wrong_scope.scopes = vec!["fixed_shift".into()];
    let mut wrong_module = route("route-wrong-module");
    wrong_module.module = "GoldbachCircleToolkit.AnotherKit".into();
    let mut wrong_declaration = route("route-wrong-declaration");
    wrong_declaration.declarations = vec!["Other.theorem".into()];
    let mut duplicate = route("route-1");
    duplicate.evidence_ref = "route-evidence:should-not-replace-first".into();

    let routes = vec![
        route("route-1"),
        second,
        wrong_revision,
        wrong_scope,
        wrong_module,
        wrong_declaration,
        duplicate,
    ];
    let suggestion = reactivation_suggestion(&update(), &routes).expect("matching routes exist");

    assert_eq!(suggestion.schema_version, 1);
    assert_eq!(suggestion.event_id, "toolkit-event-1");
    assert_eq!(suggestion.change, ToolkitChangeKind::Updated);
    assert_eq!(suggestion.from_revision, "rev-old");
    assert_eq!(suggestion.to_revision.as_deref(), Some("rev-new"));
    assert_eq!(suggestion.reason, "toolkit_updated");
    assert!(suggestion.requires_revalidation);
    assert_eq!(suggestion.affected_routes.len(), 2);
    assert_eq!(suggestion.affected_routes[0].route_id, "route-1");
    assert_eq!(
        suggestion.affected_routes[0].matched_declarations,
        vec![IDENTITY.to_string()]
    );
    assert_eq!(suggestion.affected_routes[0].pinned_revision, "rev-old");
    assert_eq!(
        suggestion.affected_routes[0].evidence_ref,
        "route-evidence:route-1"
    );
    assert_eq!(suggestion.affected_routes[1].route_id, "route-2");
    assert_eq!(
        suggestion.affected_routes[1].matched_declarations,
        vec![FINITE_SUM.to_string()]
    );
}

#[test]
fn version_scope_and_declaration_mismatches_do_not_trigger() {
    let mut wrong_revision = route("route-1");
    wrong_revision.revision = "rev-new".into();
    assert!(reactivation_suggestion(&update(), &[wrong_revision]).is_none());

    let mut wrong_scope = route("route-1");
    wrong_scope.scopes = vec!["fixed_shift".into()];
    assert!(reactivation_suggestion(&update(), &[wrong_scope]).is_none());

    let mut wrong_declaration = route("route-1");
    wrong_declaration.declarations = vec!["Other.theorem".into()];
    assert!(reactivation_suggestion(&update(), &[wrong_declaration]).is_none());

    let mut event = update();
    event.affected_scopes.clear();
    assert!(reactivation_suggestion(&event, &[route("route-1")]).is_none());
}

#[test]
fn module_wide_change_matches_scope_without_declaration_filter() {
    let mut event = update();
    event.changed_declarations.clear();
    let mut route = route("route-1");
    route.declarations.clear();
    let suggestion = reactivation_suggestion(&event, &[route])
        .expect("module-wide change still selects the route");
    assert!(suggestion.affected_routes[0]
        .matched_declarations
        .is_empty());
}

#[test]
fn retraction_locates_affected_routes_without_a_replacement_revision() {
    let mut second = route("route-2");
    second.declarations = vec!["Other.theorem".into()];
    let mut wrong_revision = route("route-wrong-revision");
    wrong_revision.revision = "rev-other".into();
    let mut wrong_scope = route("route-wrong-scope");
    wrong_scope.scopes = vec!["fixed_shift".into()];

    let suggestion = reactivation_suggestion(
        &retract(),
        &[route("route-1"), second, wrong_revision, wrong_scope],
    )
    .expect("retraction has affected routes");
    assert_eq!(suggestion.change, ToolkitChangeKind::Retracted);
    assert_eq!(suggestion.to_revision, None);
    assert_eq!(suggestion.reason, "toolkit_retracted");
    assert!(suggestion.requires_revalidation);
    assert_eq!(suggestion.affected_routes.len(), 2);
    assert_eq!(suggestion.affected_routes[0].route_id, "route-1");
    assert_eq!(suggestion.affected_routes[1].route_id, "route-2");
}

#[test]
fn repeated_event_delivery_adds_only_one_suggestion() {
    let routes = [route("route-1")];
    let first = reactivation_suggestion(&update(), &routes).expect("first delivery is actionable");
    let again = reactivation_suggestion(&update(), &routes).expect("same event remains actionable");
    assert_eq!(first.suggestion_id, again.suggestion_id);

    let mut store = ReactivationStore::default();
    assert!(store.accept_event(&update(), &routes));
    assert_eq!(store.len(), 1);
    assert!(!store.accept_event(&update(), &routes));
    assert_eq!(store.len(), 1);
    assert_eq!(
        store
            .get(&first.suggestion_id)
            .map(|item| item.event_id.as_str()),
        Some("toolkit-event-1")
    );

    let encoded = serde_json::to_string(&store).expect("serialize dedupe view");
    let decoded: ReactivationStore =
        serde_json::from_str(&encoded).expect("deserialize dedupe view");
    assert_eq!(decoded, store);
}

#[test]
fn malformed_version_transitions_are_ignored() {
    let mut update_without_target = update();
    update_without_target.to_revision = None;
    assert!(reactivation_suggestion(&update_without_target, &[route("route-1")]).is_none());

    let mut no_op_update = update();
    no_op_update.to_revision = Some("rev-old".into());
    assert!(reactivation_suggestion(&no_op_update, &[route("route-1")]).is_none());

    let mut retract_with_target = retract();
    retract_with_target.to_revision = Some("rev-new".into());
    assert!(reactivation_suggestion(&retract_with_target, &[route("route-1")]).is_none());
}
