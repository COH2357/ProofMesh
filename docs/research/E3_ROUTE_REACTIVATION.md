# E3 · 工具升级或撤回后的旧路线复查建议

状态：纯 domain 规则与合成夹具；本 PR 不接数据库、HTTP、MCP 或通知，也不冒充已经接入 E1/E4 的正式事件流。

关联：#725、#826（E3 第二段）。第一段 Lean 下游复用见 [PR #828](https://github.com/ProofMesh-org/ProofMesh/pull/828)。

## 输入

变更事件（`ToolkitChangeEvent`）：

- `event_id`：事件身份，用于 idempotency；
- `entry_id`、`module`：工具目录条目和它的 Lean 模块；
- `change=updated|retracted`；
- `from_revision`：发生变更的旧版本；
- `to_revision`：更新后的版本；撤回时为 `null`；
- `affected_scopes`：本次变更影响的适用范围集合；
- `changed_declarations`：受影响的精确声明。空集表示模块级变更。

旧路线使用记录（`ResearchRouteToolUse`）：

- `project_id`、`task_id`、`target_version`、`route_id`；
- `entry_id`、`module`、`revision`（路线当时固定的版本）；
- `scopes`、路线当时使用的 `declarations`；
- `evidence_ref`：定位路线证据、回执或讨论的引用。

字段名称和拟用规则已在 [#826 的接口说明评论](https://github.com/ProofMesh-org/ProofMesh/issues/826#issuecomment-7838282802) 中公开，若 E1/E4 的最终名称不同，只需在接线层做字段映射，不影响下面的匹配规则。

## 规则

`pm_domain::research_reuse::reactivation_suggestion(event, routes)` 返回至多一条建议，所有受影响路线都放在 `affected_routes` 中：

1. 事件必须有效：`event_id`、`entry_id`、`module`、`from_revision` 非空；更新必须有一个非空且不同于旧版本的新版本；撤回必须没有新版本。
2. 路线必须有效，并且 `entry_id`、`module` 都和事件完全相同，路线固定的 `revision` 必须等于事件的 `from_revision`。只引用了另一个版本的路线不会被这条事件误报。
3. 路线的 `scopes` 和事件的 `affected_scopes` 必须有非空交集。
4. 当事件的 `changed_declarations` 非空时，它必须与路线实际使用的 `declarations` 有非空交集；为空时按模块级变更处理。空字符串不会参与匹配。
5. 同一 `route_id` 在输入中重复出现时在建议中只保留一次；结果按 `route_id` 排序，`matched_scopes` 与 `matched_declarations` 也按稳定顺序排列。受影响的路线记录保留 `project_id`、`task_id`、`target_version` 与 `evidence_ref`。
6. 建议的 `suggestion_id` 由 `pm.research_reuse.v1\0event_id` 的 SHA-256 得出，只依赖于事件身份。`ReactivationStore::accept_event` 以该 id 去重：同一 `event_id` 重复投递只保留一条建议，返回 `false` 且不增加条目。
7. `updated` 的建议带 `to_revision=Some(new)`；`retracted` 的建议带 `to_revision=null`，并列出全部受影响的旧路线。建议均标记 `requires_revalidation=true`，`reason` 分别为 `toolkit_updated` / `toolkit_retracted`。

## 代码与验证

- 实现：`rust/crates/pm-domain/src/research_reuse.rs`
- 测试：`rust/crates/pm-domain/tests/research_reuse.rs`
- 测试覆盖：更新时命中正确的旧版本/范围/声明；版本、scope、模块或声明不符时不触发；同一 `route_id` 不重复；撤回定位全部受影响路线且没有替代版本；同一事件重复投递只保留一条建议；非法版本迁移被忽略；建议/去重视图可以 JSON 往返。

隔离环境复跑：

```powershell
cargo test --locked --manifest-path rust/Cargo.toml -p pm-domain --test research_reuse
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo clippy --locked --manifest-path rust/Cargo.toml -p pm-domain --all-targets -- -D warnings
```

本 PR 的 Rust CI 会执行 workspace 级别的格式、clippy 和测试；本地验证结果记录在 PR 正文的“验证”一节。

本次 PR #830 的 Rust CI（[run 50285176155](https://github.com/ProofMesh-org/ProofMesh/actions/runs/50285176155)）通过：格式检查、clippy、workspace 测试和后续原生 PG/HTTP 回归全部通过。`tests/research_reuse.rs` 的 6 个用例均通过：

```text
test malformed_version_transitions_are_ignored ... ok
test retraction_locates_affected_routes_without_a_replacement_revision ... ok
test module_wide_change_matches_scope_without_declaration_filter ... ok
test update_selects_only_matching_revision_and_scope ... ok
test version_scope_and_declaration_mismatches_do_not_trigger ... ok
test repeated_event_delivery_adds_only_one_suggestion ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

本机 Windows 环境没有 MSVC linker，因此真实编译/测试证据来自上面的 CI，而不是本机自述。

## 边界

- 目前只有纯函数和内存去重视图，没有 PostgreSQL 表、路由或收件箱事件。需要持久化时，把 `suggestion_id` 作为唯一键即可复用同一幂等语义。
- 输入是索引/检索层的变更事件和路线依赖快照；没有真实 E4 事件源之前，测试只用合成事件与公开 Vaughan 条目。
- 该规则只给 Planner 生成复查建议，不自动更改证明树、路线状态或任何正式裁决。
