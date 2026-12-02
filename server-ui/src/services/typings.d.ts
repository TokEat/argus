// ===========================
// 通用、认证、项目、用户与构建日志类型定义
// ===========================
declare namespace API {
  interface PaginatedResponse<T> {
    data: T[];
    page: number;
    page_size: number;
    total: number;
  }

  interface PagedResponse<T> {
    items: T[];
    total: number;
    page: number;
    page_size: number;
    has_more: boolean;
    rule_version?: string;
    generated_at?: string;
    stats?: AssetKindStats;
  }

  interface MessageResponse {
    message?: string;
    status?: string;
    error?: string;
    job_id?: number;
  }

  // ======================== Auth & Stats ========================

  interface LoginRequest {
    tenant_id: string;
    password: string;
  }

  interface LoginResponse {
    token: string;
  }

  interface DashboardStats {
    tasks: number;
    nodes: number;
    assets: number;
    fingerprints: number;
    vulns: number;
  }

  interface TrendPoint {
    date: string;
    count: number;
  }

  interface SeverityCount {
    severity: string;
    count: number;
  }

  interface TaskStats {
    task_id: string;
    task_name: string;
    asset_count: number;
    fp_count: number;
    vuln_count: number;
  }

  // ======================== Project ========================

  interface Project {
    ID: string;
    TenantID: string;
    OwnerUserID?: string;
    Name: string;
    Description: string;
    Status: string;
    SeedTargets?: string;
    Scope?: string;
    DefaultConfig?: string;
    NodeAffinity?: string;
    owner_username?: string;
    access_level?: 'admin' | 'owner' | 'operator' | 'viewer' | 'member';
    member_user_ids?: string[];
    members?: ProjectMember[];
    CreatedAt: string;
  }

  interface ProjectMember {
    user_id: string;
    role: 'viewer' | 'operator' | 'owner';
  }

  // ======================== User / Role / Quota ========================

  interface User {
    id: number;
    tenant_id: string;
    username: string;
    role: string;
    status: string;
    exp_authorized: boolean;
    created_at: string;
    updated_at: string;
  }

  interface CreateUserRequest {
    username: string;
    password: string;
    role?: string;
    tenant_id?: string;
    exp_authorized?: boolean;
  }

  interface UpdateUserRequest {
    role?: string;
    status?: string;
    password?: string;
    exp_authorized?: boolean;
  }

  interface RoleDefinition {
    id?: number;
    name: string;
    label: string;
    description: string;
    base_role: 'viewer' | 'operator' | 'admin' | string;
    permissions: string[];
    builtin: boolean;
    created_at?: string;
    updated_at?: string;
  }

  interface RoleListResponse {
    roles: RoleDefinition[];
    matrix: Record<string, string[]>;
    base_roles: string[];
  }

  interface RoleRequest {
    name?: string;
    label?: string;
    description?: string;
    base_role: 'viewer' | 'operator' | 'admin' | string;
    permissions?: string[];
  }

  interface TenantQuotaUsage {
    active_tasks: number;
    running_subtasks: number;
    tasks_today: number;
  }

  interface TenantQuota {
    tenant_id: string;
    max_concurrent_tasks: number;
    max_running_sub_tasks: number;
    daily_task_limit: number;
    usage: TenantQuotaUsage;
    created_at?: string;
    updated_at?: string;
  }

  interface TenantQuotaRequest {
    max_concurrent_tasks: number;
    max_running_sub_tasks: number;
    daily_task_limit: number;
  }

  // ======================== Build & Agent Logs ========================

  interface BuildArtifact {
    name: string;
    size: number;
    platform: string;
    arch: string;
    mod_time: string;
  }

  interface BuildRequest {
    platform: string;
    arch: string;
    pack?: boolean;
    components?: string[];
  }

  interface BuildJob {
    id: number;
    platform: string;
    arch: string;
    pack: boolean;
    components?: string[];
    status: 'queued' | 'running' | 'success' | 'failed' | 'canceled';
    artifact?: string;
    artifacts?: string[];
    log_tail?: string;
    error?: string;
    started_at?: string;
    finished_at?: string;
    created_at: string;
    updated_at: string;
  }

  interface AgentCommands {
    cancel_tasks: string[];
    reload_rules: boolean;
  }

  interface AgentLog {
    ID: number;
    TenantID?: string;
    AgentID: string;
    Level: string;
    Message: string;
    Timestamp: number;
    CreatedAt: string;
  }

  interface AgentLogSummary {
    agents?: string[];
    level_counts: {
      level: string;
      count: number;
    }[];
    recent_errors: AgentLog[];
    retention_days: number;
  }

  interface AgentLogRetention {
    retention_days: number;
    deleted?: number;
  }

  interface AgentLogAlertRule {
    id: number;
    tenant_id: string;
    name: string;
    agent_id?: string;
    level?: string;
    keyword?: string;
    enabled: boolean;
    created_at: string;
    updated_at: string;
  }

  interface AgentLogAlertEvent {
    id: number;
    tenant_id: string;
    rule_id: number;
    agent_id: string;
    level: string;
    message: string;
    log_id: number;
    created_at: string;
  }

  interface AgentLogArchive {
    id: number;
    tenant_id: string;
    day: string;
    storage_key: string;
    log_count: number;
    status: string;
    error?: string;
    created_at: string;
  }
}
