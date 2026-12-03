// ===========================
// 任务生命周期、风险验证与 Agent 节点类型定义
// ===========================
declare namespace API {
  interface RootTask {
    ID: string;
    TenantID: string;
    UserID: string;
    Name: string;
    OriginalTargets: string;
    Status: string;
    TotalChunks: number;
    CompletedChunks: number;
    TotalTargets: number;
    CompletedTargets: number;
    ProgressDone?: number;
    Config: string;
    Priority?: number;
    Capacity?: number;
    RunningTasks?: number;
    RuleVersion?: string;
    CurrentConfigVersion?: number;
    ProjectID?: string;
    CreatedAt: string;
    UpdatedAt: string;
    ArchivedAt?: string | null;
  }

  interface CreateTaskRequest {
    project_id: string;
    name?: string;
    targets: string | string[];
    config?: Record<string, unknown> | string;
    priority?: number;
    timeout_sec?: number;
    agent_selector?: Record<string, string>;
    agent_selector_rules?: AgentSelectorRules;
    skip_unsupported?: boolean;
  }

  interface InvalidTarget {
    target: string;
    reason: string;
  }

  interface ValidateTargetsRequest {
    targets: string | string[];
    config?: Record<string, unknown> | string;
  }

  interface ValidateTargetsResponse {
    valid: string[];
    invalid: InvalidTarget[];
    summary: Record<string, unknown>;
  }

  interface CreateTaskResponse {
    status: string;
    task_id: string;
    replayed: boolean;
    config_version?: number;
    skipped_targets?: InvalidTarget[];
  }

  interface AppendTargetsResponse {
    status: 'appended' | 'unchanged';
    replayed: boolean;
    new_subtasks: number;
    new_batches: number;
    new_targets: number;
    duplicate_targets: number;
    config_version: number;
    total_chunks: number;
    total_targets: number;
    project_scope_added?: number;
    project_seeds_added?: number;
    dispatched?: number;
    dispatch_pending?: number;
  }

  interface TaskSelectorPreviewRequest {
    project_id: string;
    targets: string | string[];
    config?: Record<string, unknown> | string;
    agent_selector?: Record<string, string>;
    agent_selector_rules?: AgentSelectorRules;
  }

  interface AgentSelectorRules {
    match?: Record<string, string | string[]>;
    not_match?: Record<string, string | string[]>;
  }

  interface TaskSelectorPreview {
    matched_nodes: number;
    available_slots: number;
    reasons: string[];
    effective_selectors: Record<string, string>[];
    groups?: TaskSelectorPreviewGroup[];
    target_summary?: Record<string, unknown>;
  }

  interface TaskSelectorPreviewGroup {
    target_type: string;
    target_count: number;
    batch_count: number;
    selector: Record<string, string>;
    selector_rules?: AgentSelectorRules;
    matched_nodes: number;
    available_slots: number;
    immediate_batches?: number;
    waiting_batches?: number;
    reasons: string[];
    nodes: TaskSelectorPreviewNode[];
  }

  interface TaskSelectorPreviewNode {
    agent_id: string;
    status: string;
    capacity: number;
    running_tasks: number;
    available_slots: number;
    matched: boolean;
    reason?: string;
  }

  interface PassiveCollectionProgress {
    active: boolean;
    state: string;
    domains_total: number;
    domains_done: number;
    updated_at: string;
    held_batches: {
      batch_id: string;
      attempt_id: string;
      state: string;
      domains: string[];
      domains_done: number;
      updated_at: string;
    }[];
    results?: {
      domain: string;
      count: number;
      subdomains: string[];
    }[];
  }

  interface SubTaskSummary {
    id: string;
    batch_id?: string;
    attempt_no?: number;
    parent_attempt_id?: string;
    trigger?: string;
    status: string;
    agent_id: string;
    failure_reason?: string;
    target_count: number;
    retry_count: number;
    max_retry: number;
    priority: number;
    timeout_sec: number;
    config_version: number;
    rule_version?: string;
    started_at?: string | null;
    finished_at?: string | null;
    created_at: string;
    updated_at: string;
    progress_phase?: string;
    progress_done?: number;
    progress_total?: number;
    progress_rate?: number;
    progress_eta_ms?: number;
    progress_updated_at?: string | null;
  }

  interface TaskBatchSummary {
    id: string;
    sequence: number;
    kind: string;
    target_type: string;
    target_count: number;
    status: string;
    display_status: string;
    control_state: 'active' | 'paused' | 'stopping' | 'stopped' | string;
    config_version: number;
    rule_version?: string;
    priority: number;
    timeout_sec: number;
    current_attempt_no: number;
    attempt_count: number;
    latest_attempt_id: string;
    agent_id?: string;
    failure_reason?: string;
    retry_count: number;
    max_retry: number;
    started_at?: string | null;
    finished_at?: string | null;
    created_at: string;
    updated_at: string;
    archived_at?: string | null;
  }

  interface TaskBatchList {
    task_id: string;
    items: TaskBatchSummary[];
  }

  interface TaskBatchMutationResponse extends MessageResponse {
    status: string;
    attempt_id?: string;
    attempt_no?: number;
    dispatch_pending?: number;
    archived_at?: string;
    already_archived?: boolean;
    already_paused?: boolean;
    already_stopped?: boolean;
  }

  interface TaskBatchRetryResponse extends TaskBatchMutationResponse {
    replayed: boolean;
  }

  interface TaskCoverageExplanationSource {
    task_id: string;
    task_name: string;
    batch_id: string;
    attempt_id: string;
  }

  interface TaskCoverageExplanationItem {
    link_type: 'executed' | 'reused' | 'in_flight' | string;
    status: string;
    normalized_target: string;
    stage: string;
    network_zone: string;
    source: TaskCoverageExplanationSource;
    reason: string;
    created_at: string;
  }

  interface TaskCoverageInvalidationItem {
    normalized_target: string;
    stage: string;
    status: string;
    reason: string;
    fingerprints?: string[];
    matched_pocs?: string[];
    source: TaskCoverageExplanationSource;
    invalidated_at: string;
    valid_until?: string | null;
  }

  interface TaskCoverageExplanation {
    schema_version: 'argus.task-coverage-explanation/v1' | string;
    summary: {
      executed_work_items: number;
      reused_stages: number;
      in_flight_work_items: number;
      skipped_stages?: number;
      failed_stages?: number;
      invalidated_stages: number;
      not_reusable_stages?: number;
      expired_stages: number;
      saved_stages: number;
      saved_targets: number;
    };
    items: TaskCoverageExplanationItem[];
    invalidations: TaskCoverageInvalidationItem[];
    items_truncated: boolean;
    invalidations_truncated: boolean;
  }

  interface TaskRetryResponse extends MessageResponse {
    status: string;
    replayed: boolean;
    retried_batches: number;
    completed_skipped: number;
    paused_skipped: number;
    dispatch_pending: number;
  }

  interface TaskTimingEvent {
    kind: 'process_startup' | 'rule_prepare' | 'context_init' | 'stage' | string;
    stage?: string;
    outcome: 'success' | 'negative' | 'failed' | 'skipped' | string;
    duration_ns?: number;
    duration_ms?: number;
    started_at?: string;
    finished_at?: string;
  }

  interface TaskTimingAttempt {
    attempt_id: string;
    available: boolean;
    unavailable_reason?: 'not_executed' | 'not_reported' | 'pending' | string;
    events?: TaskTimingEvent[];
  }

  interface TaskTimingProjection {
    attempts: TaskTimingAttempt[];
    truncated: boolean;
  }

  interface TaskDetailResponse {
    task: {
      id: string;
      name: string;
      project_id?: string;
      status: string;
      priority: number;
      total_chunks: number;
      completed_chunks: number;
      total_targets: number;
      completed_targets: number;
      progress_done?: number;
      timeout_sec: number;
      original_targets: string;
      config: Record<string, unknown> | string;
      rule_version: string;
      current_config_version: number;
      created_at: string;
      updated_at: string;
      archived_at?: string | null;
    };
    sub_tasks: SubTaskSummary[];
    batches?: TaskBatchSummary[];
    attempts?: SubTaskSummary[];
    status_distribution: Record<string, number>;
    passive_collection?: PassiveCollectionProgress;
    reason_stats: {
      status: string;
      reason: string;
      count: number;
      target_count: number;
    }[];
    coverage_explanation?: TaskCoverageExplanation;
    timing?: TaskTimingProjection;
    audits: {
      id: number;
      operator_id: string;
      batch_id?: string;
      attempt_id?: string;
      action: 'pause' | 'resume' | 'stop' | 'archive' | 'config_update' | 'batch_append' | string;
      before_status: string;
      after_status: string;
      details: Record<string, unknown>;
      created_at: string;
    }[];
    result_stats: {
      assets: number;
      fingerprints: number;
      vulns: number;
      severity: Record<string, number>;
    };
  }

  interface RiskValidationPreviewAsset {
    target: string;
    url: string;
    protocol: string;
    port: number;
    title: string;
    service: string;
  }

  interface RiskValidationPreviewCandidate {
    asset: RiskValidationPreviewAsset;
    endpoint: string;
    products: string[];
    match_types: string[];
    workflow_sources: string[];
    poc_name: string;
    poc_file: string;
    severity: string;
    execution_class: 'detection' | 'verification';
    risk_level: 'unknown' | 'info' | 'low' | 'medium' | 'high';
    requires_second_confirmation: boolean;
    poc_content_hash: string;
    template_request_estimate: number;
    estimated_requests: number;
    estimate_basis: 'template_upper_bound' | 'fallback_one_request' | string;
  }

  interface RiskValidationPreviewExcluded {
    product: string;
    poc_name: string;
    reason: 'missing_poc' | 'poc_not_approved' | 'invalid_poc_governance' | 'unsupported_match_type' | string;
    workflow: string;
  }

  interface RiskValidationPreviewResponse {
    task: { id: string; name: string; project_id: string };
    task_rule_version: string;
    rule_version: string;
    config_version: number;
    generated_at: string;
    plan_hash: string;
    summary: {
      fingerprint_hits: number;
      unique_assets: number;
      products: number;
      workflow_rules: number;
      poc_rules: number;
      candidates: number;
      estimated_requests: number;
      second_confirmation_required: boolean;
      second_confirmation_items: number;
      unmatched_products: number;
      excluded_mappings: number;
    };
    items: RiskValidationPreviewCandidate[];
    unmatched_products: string[];
    excluded: RiskValidationPreviewExcluded[];
    page: number;
    page_size: number;
    total: number;
    has_more: boolean;
  }

  interface RiskValidationPreviewRequest {
    specified_pocs?: string[];
  }

  interface RiskValidationSelection {
    endpoint: string;
    poc_file: string;
    poc_content_hash: string;
  }

  interface ExecuteRiskValidationRequest {
    plan_hash: string;
    specified_pocs?: string[];
    selected?: RiskValidationSelection[];
    confirmed: boolean;
    second_confirmation: boolean;
  }

  interface ExecuteRiskValidationResponse extends MessageResponse {
    status: 'scheduled' | string;
    task_id: string;
    batch_id: string;
    attempt_id: string;
    candidate_count: number;
    target_count: number;
    poc_count: number;
    estimated_requests: number;
    config_version: number;
    rule_version: string;
    dispatch_pending: number;
    replayed: boolean;
  }

  interface TaskConfigRevision {
    version: number;
    config: Record<string, unknown>;
    config_hash: string;
    priority: number;
    timeout_sec: number;
    agent_selector: Record<string, string>;
    agent_selector_rules: AgentSelectorRules;
    created_by: string;
    change_note: string;
    created_at: string;
  }

  interface TaskConfigRevisionList {
    task_id: string;
    current_config_version: number;
    items: TaskConfigRevision[];
  }

  interface UpdateTaskConfigRequest {
    config?: Record<string, unknown>;
    priority?: number;
    timeout_sec?: number;
    agent_selector?: Record<string, string>;
    agent_selector_rules?: AgentSelectorRules;
    change_note?: string;
    policy?: ScanPolicy;
    plan_hash?: string;
  }

  interface UpdateTaskConfigResponse {
    status: string;
    unchanged: boolean;
    current_config_version: number;
    revision: TaskConfigRevision;
    policy_hash?: string;
    plan_hash?: string;
  }

  interface AgentNode {
    AgentID: string;
    IP: string;
    Status: string;
    EgressOnline?: boolean;
    Token: string;
    TokenExpiresAt?: string;
    TokenRevokedAt?: string;
    LastTokenRotatedAt?: string;
    Tags: string;
    Version: string;
    Capacity: number;
    RunningTasks: number;
    RunningTaskIDs?: string;
    RunningTaskIds?: string;
    RunningTaskDetails?: {
      task_id: string;
      targets: string[];
      target_count: number;
      target_preview: string[];
    }[];
    RuleVersion: string;
    OS?: string;
    Arch?: string;
    CPUUsage?: number;
    MemUsage?: number;
    LastBeat: number;
    CreatedAt: string;
  }
}
