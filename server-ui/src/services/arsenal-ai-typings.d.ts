// ===========================
// 弹药库治理、字典、AI Copilot 与 Yaksha EXP 类型定义
// ===========================
declare namespace API {
  interface Arsenal {
    ID: string;
    TenantID: string;
    Type: string;
    FileName: string;
    Content: string;
    Hash: string;
    PreviousHash: string;
    PreviousContent?: string;
    Version: number;
    State: string;
    CreatedAt: string;
    UpdatedAt: string;
  }

  interface ManifestItem {
    type: string;
    file_name: string;
    hash: string;
    updated_at: string;
  }

  interface ArsenalManifest {
    rule_version: string;
    items: ManifestItem[];
  }

  interface ActiveFingerprintClassification {
    id: string;
    product: string;
    behavior_kind: 'cookie' | 'header' | 'query';
    declared_profile?: string;
    computed_profile: 'safe' | 'controlled';
    auto_eligible: boolean;
    max_requests: number;
    reasons?: string[];
  }

  interface ActiveFingerprintRule {
    ArtifactID: string;
    SourceFile: string;
    Name: string;
    ProductName: string;
    ContentHash: string;
    Version: number;
    State: string;
    Enabled: boolean;
    DeclaredAutoProfile: string;
    ComputedAutoProfile: 'safe' | 'controlled';
    AutoEligible: boolean;
    MaxRequests: number;
    ClassificationReason: string;
    DownstreamValidations: string[];
    UpdatedAt: string;
  }

  interface ArsenalEvent {
    ID: number;
    ArtifactID: string;
    Type: string;
    FileName: string;
    Version: number;
    Hash: string;
    State: string;
    Action: string;
    ActorID: string;
    Content: string;
    Details: string;
    CreatedAt: string;
  }

  interface BehaviorProbeDebugResponse {
    classification: ActiveFingerprintClassification;
    transcript: {
      status: string;
      logs?: Record<string, unknown>[];
      results?: Record<string, unknown>[];
      complete?: Record<string, unknown>;
      matched_products?: string[];
    };
  }

  interface PocRuleMetadata {
    id: number;
    tenant_id: string;
    artifact_id: string;
    source_file: string;
    name: string;
    target_product: string;
    cve: string;
    compatibility_status: string;
    source_version: string;
    content_hash: string;
    severity: string;
    execution_class: 'detection' | 'verification';
    risk_level: 'unknown' | 'info' | 'low' | 'medium' | 'high';
    requires_confirmation: boolean;
    requires_second_confirmation: boolean;
    tags: string;
    author: string;
    description: string;
    version: number;
    state: string;
    enabled: boolean;
    created_at: string;
    updated_at: string;
  }

  interface CopilotPendingAction {
    action_type: string;
    title: string;
    summary: string;
    risk_level: 'low' | 'medium' | 'high' | string;
    params: Record<string, unknown>;
    preview?: string;
    required_role?: string;
    confirm_label?: string;
  }

  interface CopilotActionResult {
    status: string;
    message: string;
    action_type: string;
    object?: Record<string, unknown>;
  }

  interface CopilotPromptProfile {
    module: string;
    label: string;
    description: string;
    aliases?: string[];
    max_turns: number;
    tools: string[];
    prompt: string;
    system_prompt: string;
  }

  interface CopilotActionSpec {
    action_type: string;
    risk_level: string;
    required_role: string;
    params: string[];
    description: string;
  }

  interface CopilotPromptRegistry {
    version: number;
    base_prompt: string;
    default: CopilotPromptProfile;
    profiles: CopilotPromptProfile[];
    actions?: CopilotActionSpec[];
    source: string;
    reference: string;
  }

  interface DebugPocRequest {
    agent_id: string;
    poc_content: string;
    target_url: string;
    proxy?: string;
    timeout_sec?: number;
  }

  interface DebugFingerprintRequest {
    agent_id: string;
    target_url: string;
    proxy?: string;
    timeout_sec?: number;
    include_dir?: boolean;
    include_poc?: boolean;
    custom_only?: boolean;
    custom_product?: string;
    custom_rule?: string;
    custom_rules?: string[];
    custom_wf_product?: string;
    custom_wf_types?: string;
    custom_wf_pocs?: string;
    custom_poc_content?: string;
  }

  interface DebugEvent {
    type: 'debug_log' | 'debug_result' | 'debug_complete';
    session_id: string;
    agent_id?: string;
    tenant_id?: string;
    timestamp: number;
    level?: string;
    message?: string;
    matched?: boolean;
    template_id?: string;
    severity?: string;
    matched_at?: string;
    request?: string;
    response?: string;
    extracted?: string[];
    duration_ms?: number;
    error?: string;
  }

  interface AIAnalysisIssue {
    severity: 'info' | 'warning' | 'error' | 'critical' | string;
    category: string;
    message: string;
    line?: number;
    suggestion?: string;
  }

  interface AIDuplicateCandidate {
    file_name: string;
    name: string;
    severity?: string;
    content_hash?: string;
    reason: string;
    score: number;
  }

  interface AIAnalyzeRequest {
    action?: 'review' | 'generate' | 'debug';
    type?: string;
    file_name?: string;
    content: string;
    force?: boolean;
    context?: unknown;
  }

  interface AIAnalysisResult {
    suggestion: 'Approve' | 'Revise' | 'Reject' | string;
    confidence: number;
    summary: string;
    reason: string;
    issues: AIAnalysisIssue[];
    duplicate_candidates: AIDuplicateCandidate[];
    content_hash: string;
    cached: boolean;
    provider: string;
    model: string;
  }

  interface AIConfig {
    base_url: string;
    api_key?: string;
    model: string;
    has_api_key?: boolean;
    api_key_masked?: string;
  }

  interface AIModelInfo {
    id: string;
    object?: string;
    owned_by?: string;
  }

  // ======================== Dictionary API ========================

  interface WorkflowItem {
    product: string;
    type: string[];
    pocs: string[];
  }

  interface WorkflowSummary extends WorkflowItem {
    poc_count: number;
    missing_pocs: string[];
    missing_poc_count: number;
    fingerprint_bound: boolean;
    fingerprint_rule_count: number;
    is_general_poc: boolean;
    state: string;
    enabled: boolean;
    content_hash: string;
    version: number;
    updated_at: string;
  }

  interface WorkflowStats {
    total: number;
    fp_missing: number;
    poc_missing: number;
    total_pocs: number;
    fingerprint_rules: number;
  }

  interface WorkflowSummaryPage extends PagedResponse<WorkflowSummary> {
    stats?: WorkflowStats;
  }

  interface FingerprintItem {
    product: string;
    rules: string[];
  }

  interface FingerprintSummary {
    product: string;
    rules?: string[];
    rule_count: number;
    state: string;
    enabled: boolean;
    version: number;
    updated_at: string;
  }

  interface DirItem {
    product: string;
    paths: string[];
  }

  interface ApiKeyEntry {
    provider: string;
    keys: string[];
  }

  // ======================== Yaksha EXP ========================

  interface Exp {
    id: string;
    name: string;
    product_name?: string;
    parent_exp_id?: string;
    variant_key?: string;
    description: string;
    risk_level: 'low' | 'medium' | 'high' | 'critical';
    status: 'draft' | 'published' | 'deprecated';
    active_revision?: number;
    created_by: string;
    created_at: string;
    updated_at: string;
  }

  interface ExpList { items: Exp[]; total: number; page: number; page_size: number; }
  interface CreateExpRequest { name: string; product_name?: string; parent_exp_id?: string; variant_key?: string; description?: string; risk_level: Exp['risk_level']; }
  interface ExpDependencyRef { exp_id: string; revision: number; source_sha256: string; }
  interface ExpAssetRef { asset_id: string; version: number; sha256: string; }
  interface CreateExpRevisionRequest { source: string; dependencies: ExpDependencyRef[]; assets: ExpAssetRef[]; test_cases: ExpTestCaseInput[]; test_receipt: string; }

  interface ExpControlFlowStep {
    id: string;
    kind: string;
    operation: string;
    label: string;
    expression?: string;
    inputs?: string[];
    outputs?: string[];
    depends_on?: string[];
    line: number;
    column: number;
  }

  interface ExpInspection {
    valid: boolean;
    source_sha256: string;
    parameters: ExpCLIParam[];
    dependencies: Array<{ exp_id: string; revision: number }>;
    asset_refs: Array<{ asset_id: string }>;
    control_flow: ExpControlFlowStep[];
    diagnostics: Array<{ severity: string; code: string; message: string; line: number; column: number }>;
  }

  interface ExpDraftPackage { source: string; dependencies: ExpDependencyRef[]; assets: ExpAssetRef[]; test_cases: ExpTestCaseInput[]; }
  interface ExpDraftTestResult { runtime_response: YakshaResult; test_receipt: string; expires_at: string; }

  interface ExpCLIParam {
    name: string;
    type?: string;
    input_type?: 'host_port' | 'url';
    required?: boolean;
    default?: unknown;
    has_default?: boolean;
    help?: string;
    verbose_name?: string;
    group?: string;
    multiple_select?: boolean;
    options?: Array<{ label: string; value: string }>;
  }

  interface ExpRevision {
    exp_id: string;
    revision: number;
    status: string;
    source_sha256: string;
    source_size: number;
    cli_schema: ExpCLIParam[];
    inspect_summary: Record<string, unknown>;
    validate_summary: Record<string, unknown>;
    test_cases_sha256?: string;
    tests_passed_at?: string;
    published_at?: string;
    created_at: string;
  }

  interface ExpSealedPackage {
    exp_id: string;
    revision: number;
    source_sha256: string;
    script: string;
    dependency_refs: ExpDependencyRef[];
    asset_refs: ExpAssetRef[];
    dependencies: Array<ExpDependencyRef & { script: string }>;
    assets: Array<{ asset_id: string; sha256: string; encoding: string; content: string }>;
  }

  interface ExpAsset {
    asset_id: string;
    version: number;
    sha256: string;
    size: number;
    media_type: string;
    created_at: string;
  }

  interface CreateExpAssetRequest { asset_id: string; media_type?: string; encoding: 'utf8' | 'base64'; content: string; }
  interface ExpTestCase { id: string; exp_id: string; revision: number; name: string; params: Record<string, unknown>; fixture: Record<string, unknown>; expect: Record<string, unknown>; enabled: boolean; }
  interface ExpTestCaseInput { name: string; params: Record<string, unknown>; fixture: Record<string, unknown>; expect: Record<string, unknown>; enabled: boolean; }
  interface ExpEgress { mode: 'disabled' | 'direct' | 'socks5' | 'agent'; socks5_proxy?: string; agent_id?: string; risk_confirmed?: boolean; }
  interface ExpRunRequest { action: 'test' | 'debug' | 'run'; source_sha256: string; params?: Record<string, unknown>; timeout_ms?: number; network_targets?: string[]; egress: ExpEgress; risk_confirmed?: boolean; }
  interface YakshaResult { status?: string; result?: unknown; logs?: unknown[]; evidence?: unknown[]; trace?: unknown; calls?: unknown[]; [key: string]: unknown; }
  interface ExpRun { id: string; exp_id: string; revision: number; action: string; status: string; egress_mode: string; agent_id?: string; result_summary: Record<string, unknown>; artifact_sha256?: string; artifact_expires_at?: string; error_code?: string; created_at: string; }
  interface ExpRunList { items: ExpRun[]; total: number; page: number; page_size: number; }
}
