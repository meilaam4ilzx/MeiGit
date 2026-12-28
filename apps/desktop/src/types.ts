export type Role = "owner" | "collaborator";
export type StatusTone = "safe" | "warning" | "blocked";
export type TabId = "sync" | "activity" | "locks" | "settings";
export type ScreenMode = "login" | "home" | "project";

export interface GitHubUser {
  id: number;
  login: string;
  display_name: string;
  avatar_url?: string | null;
}

export interface RepoMember {
  login: string;
  display_name: string;
  role: Role;
}

export interface ProjectSummary {
  id: string;
  name: string;
  full_name: string;
  owner_login: string;
  is_private: boolean;
  is_collab: boolean;
  clone_url: string;
  default_branch: string;
  my_role: Role;
  local_path?: string | null;
  members: RepoMember[];
}

export interface DeviceFlowStart {
  device_code: string;
  user_code: string;
  verification_uri: string;
  expires_in_secs: number;
  interval_secs: number;
}
export interface RemoteChangedFile {
  path: string;
  status: string;
  direction: "ahead" | "behind";
}

export interface RepoTreeEntry {
  path: string;
  name: string;
  is_dir: boolean;
  depth: number;
  is_locked: boolean;
  locked_pattern?: string | null;
}

export interface DependencyNote {
  source_file: string;
  referenced_target: string;
  touches_locked: boolean;
  note: string;
}

export interface SyncRulesFile {
  schema_version: number;
  project_id: string;
  project_name: string;
  rules_version: number;
  key_epoch: number;
  updated_at_utc: string;
  updated_by: string;
  locked_paths: string[];
  allowed_paths: string[];
  model_groups: Record<string, string[]>;
  member_scopes: Record<string, string[]>;
  approval_required_members: string[];
  advisory_rules: string[];
  ai_excluded_paths: string[];
  cloud_ai_enabled: boolean;
  lfs_patterns: string[];
  symlink_policy: string;
  frozen: boolean;
  signature_b64?: string | null;
}

export interface AiConfig {
  provider: "none" | "gemini" | "openai" | "anthropic" | "local_open_ai_compatible";
  model: string;
  endpoint_override?: string | null;
  max_diff_chars: number;
  timeout_secs: number;
}

export interface QueuedPost {
  id: string;
  models: string[];
  comment: string;
  queued_at_utc: string;
}

export interface SavePointInfo {
  name: string;
  tag: string;
  oid: string;
  utc_timestamp: string;
  note: string;
}

export interface FileChange {
  path: string;
  old_path?: string | null;
  kind: "added" | "modified" | "deleted" | "renamed";
  is_binary: boolean;
  size_bytes: number;
  model_name: string;
  rule_blocked: boolean;
  block_reason?: string | null;
}

export interface ModelGroup {
  name: string;
  display_label: string;
  files: FileChange[];
  blocked: boolean;
  block_reason?: string | null;
  dependency_warnings: string[];
  claimed_by?: string | null;
}

export interface ActivityEntry {
  seq: number;
  action_id: string;
  action_kind: string;
  author: string;
  utc_timestamp: string;
  summary: string;
  comment: string;
  models: string[];
  affected_paths: string[];
  commit_oid: string;
  approval_status: "direct" | "pending" | "approved" | "rejected";
  backup_filename?: string | null;
}

export interface BackupManifest {
  action_id: string;
  action_label: string;
  model_name: string;
  author: string;
  utc_timestamp: string;
  source_os: string;
  zip_filename: string;
  files: { path: string; size_bytes: number; existed_before: boolean }[];
}

export interface ApprovalItem {
  id: string;
  author: string;
  models: string[];
  comment: string;
  summary: string;
  submitted_at_utc: string;
  status: "pending" | "approved" | "rejected";
}

export interface MemberInfo {
  member_id: string;
  display_name: string;
  role: Role;
  path_scopes: string[];
  requires_approval: boolean;
  last_seen_utc: string;
  unposted_changes: number;
  updates_behind: number;
}

export interface SavePoint {
  id: string;
  name: string;
  commit_oid: string;
  created_by: string;
  created_at_utc: string;
}

export interface TreeRuleNode {
  path: string;
  label: string;
  mode: "locked" | "allowed";
  note?: string;
}

export interface HealthCheckItem {
  id: string;
  label: string;
  tone: StatusTone;
  detail: string;
  fix_action_id?: string | null;
  fix_label?: string | null;
  auto_safe: boolean;
}
