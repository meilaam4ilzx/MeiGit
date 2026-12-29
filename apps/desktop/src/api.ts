import type {
  ActivityEntry,
  AiConfig,
  BackupManifest,
  DependencyNote,
  DeviceFlowStart,
  HealthCheckItem,
  ModelGroup,
  ProjectSummary,
  QueuedPost,
  RemoteChangedFile,
  RepoTreeEntry,
  SavePointInfo,
  SyncRulesFile,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export interface SshProfile {
  host: string;
  port: number;
  user: string;
  root_dir: string;
  key_path?: string | null;
  display_name?: string | null;
  remember?: boolean;
  password?: string | null;
}

export interface SshProjectEntry {
  name: string;
  path: string;
  is_git: boolean;
  runnable?: boolean;
  start_hint?: string | null;
}

export interface SshStatusFile {
  code: string;
  path: string;
}

export interface SshCommitEntry {
  short_oid: string;
  author: string;
  date: string;
  message: string;
}

export interface SshCommandResult {
  exit_code: number;
  stdout: string;
  stderr: string;
}

export interface SshBackupEntry {
  name: string;
  size_bytes: number;
  modified: string;
}

export interface SshActivityEntry {
  ts: string;
  actor: string;
  action: string;
  target: string;
  project?: string;
  detail?: string;
  commit_oid?: string;
  source?: string;
}

export interface SshFileWithMtime {
  content: string;
  mtime: string;
}

export interface SshWriteResult {
  ok: boolean;
  conflict: boolean;
  current_mtime: string;
}

export interface SshSearchHit {
  path: string;
  line: number;
  text: string;
}

export interface SshPresenceEntry {
  actor: string;
  file: string;
  ts_epoch: number;
}

export interface SshProcessEntry {
  pid: number;
  cpu: string;
  mem: string;
  etime: string;
  cwd: string;
  cmd: string;
}

export interface SshServerMetrics {
  uptime: string;
  node_version: string;
  cpu_pct: number;
  mem_used_mb: number;
  mem_total_mb: number;
  disk_used_gb: number;
  disk_total_gb: number;
  net_rx_bytes: number;
  net_tx_bytes: number;
}

export interface SshMemberLogin {
  ts: string;
  actor: string;
  ssh_user: string;
  os: string;
}

export interface SshRichCommit {
  oid: string;
  short_oid: string;
  author: string;
  date: string;
  subject: string;
  files_changed: number;
  insertions: number;
  deletions: number;
}

export interface SshCommitFile {
  status: string;
  path: string;
}

export interface SshCommitDetail {
  oid: string;
  short_oid: string;
  author: string;
  date: string;
  subject: string;
  body: string;
  files: SshCommitFile[];
  diff: string;
}

export interface SshBranchesInfo {
  current: string;
  branches: string[];
}

export interface SshTagEntry {
  name: string;
  date: string;
  message: string;
}

export interface SshStashEntry {
  index: string;
  message: string;
}

export interface SshBlameLine {
  line: number;
  short_oid: string;
  author: string;
  date: string;
}

export interface SshIssueComment {
  author: string;
  ts: string;
  body: string;
}

export interface SshIssueEntry {
  id: number;
  title: string;
  body: string;
  label: string;
  status: string;
  assignee: string;
  author: string;
  ts: string;
  comments: SshIssueComment[];
}

export interface SshCommitComment {
  oid: string;
  author: string;
  ts: string;
  body: string;
}

export interface SshProjectRules {
  locked_paths: string[];
  webhook_url: string;
  webhook_enabled: boolean;
}

export interface SshEnvPair {
  key: string;
  value: string;
}

export interface SshSyncRunResult {
  mirror_dir: string;
  launched_with: string;
}

export const isTauriRuntime = (): boolean =>
  typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

export const bridge = {
  async getBootstrap(): Promise<{
    configured: boolean;
    os: string;
    default_vault_dir: string;
    workspace_dir: string;
    recovery_message?: string | null;
    github_user?: { id: number; login: string; display_name: string; avatar_url?: string | null } | null;
  }> {
    if (!isTauriRuntime()) {
      return {
        configured: false,
        os: navigator.userAgent.toLowerCase().includes("win") ? "windows" : "linux",
        default_vault_dir: "~/MeiGitProjects/_app_data/backups",
        workspace_dir: "~/MeiGitProjects",
      };
    }
    return tauriInvoke("get_bootstrap");
  },

  async githubLoginStart(): Promise<DeviceFlowStart> {
    if (!isTauriRuntime()) {
      return {
        device_code: "mock-device-code",
        user_code: "MEIG-4821",
        verification_uri: "https://github.com/login/device",
        expires_in_secs: 900,
        interval_secs: 5,
      };
    }
    return tauriInvoke("github_login_start");
  },

  async githubLoginPoll(deviceCode: string): Promise<{ status: string; user?: { id: number; login: string; display_name: string }; role?: string }> {
    if (!isTauriRuntime()) {
      return { status: "pending" };
    }
    return tauriInvoke("github_login_poll", { deviceCode });
  },

  async githubLoginWithToken(token: string): Promise<{ id: number; login: string; display_name: string; avatar_url?: string | null }> {
    if (!isTauriRuntime()) {
      throw new Error("Chỉ hỗ trợ trong ứng dụng desktop MeiGit.");
    }
    return tauriInvoke("login_github_with_token", { token });
  },

  async listGitHubProjects(): Promise<ProjectSummary[] | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("list_github_projects");
  },

  async listRepoBranches(fullName: string): Promise<string[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_repo_branches", { fullName });
  },

  async pickProjectFolder(title?: string): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("pick_project_folder", { title: title ?? null });
  },

  async getRememberedProjectFolders(): Promise<
    Record<
      string,
      {
        last_branch?: string | null;
        default_folder?: string | null;
        branches: Record<string, string>;
      }
    >
  > {
    if (!isTauriRuntime()) return {};
    return tauriInvoke("get_remembered_project_folders");
  },

  async openGitHubProject(
    project: ProjectSummary,
    branch?: string,
    localRepoPath?: string,
    forceClone?: boolean
  ): Promise<{
    project_folder: string;
    repo_path: string;
    vault_path: string;
    active_branch: string;
    remote_status: { ahead: number; behind: number; unpushed_commits: string[] };
    remote_files: RemoteChangedFile[];
    rules: SyncRulesFile;
    ai_config: AiConfig;
    offline_queue: QueuedPost[];
    savepoints: SavePointInfo[];
    models: ModelGroup[];
    activity: ActivityEntry[];
    backups: BackupManifest[];
    recovery_message?: string | null;
  }> {
    return tauriInvoke("open_github_project", {
      project,
      branch: branch ?? null,
      localRepoPath: localRepoPath ?? null,
      forceClone: forceClone ?? false,
    });
  },

  async pushSingleCommit(commitOid: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("push_single_commit", { commitOid });
  },

  async mergeRemoteUpdates(): Promise<{
    updated: boolean;
    summary: string;
    conflicting_files: string[];
  } | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("merge_remote_updates");
  },

  async overwriteRemoteOwner(): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("overwrite_remote_owner");
  },

  async listRemoteChangedFiles(): Promise<RemoteChangedFile[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_remote_changed_files");
  },

  async getFileDiff(
    path: string,
    isUntracked: boolean,
    scope: string
  ): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("get_file_diff", { path, isUntracked, scope });
  },

  async postSelectedPaths(paths: string[], comment: string) {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("post_selected_paths", { paths, comment });
  },

  async previewPost(models: string[]) {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("preview_post", { models });
  },

  async undoLastPull(): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("undo_last_pull");
  },

  async undoCommit(commitOid: string, actionId: string) {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("undo_commit", { commitOid, actionId });
  },

  async exportActivityFile(format: "csv" | "html"): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("export_activity_file", { format });
  },

  async getRulesFile(): Promise<SyncRulesFile | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_rules_file");
  },

  async saveRulesFile(rules: SyncRulesFile): Promise<SyncRulesFile | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("save_rules_file", { rules });
  },

  async listRepoTree(): Promise<RepoTreeEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_repo_tree");
  },

  async scanRepoDependencies(): Promise<DependencyNote[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("scan_repo_dependencies");
  },

  async listSavePoints(): Promise<SavePointInfo[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_savepoints");
  },

  async createSavePoint(name: string, note: string): Promise<SavePointInfo | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("create_savepoint", { name, note });
  },

  async restoreSavePoint(name: string): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("restore_savepoint", { name });
  },

  async listOfflineQueue(): Promise<QueuedPost[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("list_offline_queue");
  },

  async queueOfflinePost(models: string[], comment: string): Promise<QueuedPost | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("queue_offline_post", { models, comment });
  },

  async removeOfflineQueueItem(id: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("remove_offline_queue_item", { id });
  },

  async resolveConflict(mode: "mine" | "theirs" | "both", paths: string[]): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("resolve_conflict", { mode, paths });
  },

  async saveAiSettings(
    provider: string,
    model: string,
    endpointOverride?: string,
    apiKey?: string
  ): Promise<string> {
    if (!isTauriRuntime()) return "preview";
    return tauriInvoke("save_ai_settings", {
      provider,
      model,
      endpointOverride: endpointOverride || null,
      apiKey: apiKey || null,
    });
  },

  async compareWithRemote(): Promise<{
    ahead: number;
    behind: number;
    unpushed_commits: string[];
  }> {
    if (!isTauriRuntime()) return { ahead: 0, behind: 0, unpushed_commits: [] };
    return tauriInvoke("compare_with_remote");
  },

  async pushUnpushedCommits(): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("push_unpushed_commits");
  },

  async openWorkspaceFolder(): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("open_workspace_folder");
  },

  async openProjectFolder(repoPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("open_project_folder", { repoPath });
  },

  async listLocalStorage(): Promise<{
    workspace_dir: string;
    app_data_bytes: number;
    total_bytes: number;
    items: {
      folder_name: string;
      full_path: string;
      repo_bytes: number;
      backups_bytes: number;
      total_bytes: number;
      backup_count: number;
    }[];
  }> {
    if (!isTauriRuntime()) {
      return { workspace_dir: "~/MeiGitProjects", app_data_bytes: 0, total_bytes: 0, items: [] };
    }
    return tauriInvoke("list_local_storage");
  },

  async openStorageItem(folderName: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("open_storage_item", { folderName });
  },

  async deleteLocalBackups(folderName: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("delete_local_backups", { folderName });
  },

  async deleteLocalProject(folderName: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("delete_local_project", { folderName });
  },

  async logoutGitHub(): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("logout_github");
  },

  async connectWithInvite(inviteKey: string, projectFolder: string) {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("connect_with_invite", {
      inviteKey,
      projectFolder,
    });
  },

  async scanModels(): Promise<ModelGroup[] | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("scan_models");
  },

  async postSelected(models: string[], comment: string) {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("post_selected", { models, comment });
  },

  async getUpdates() {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_updates");
  },

  async restoreProtectedFiles() {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("restore_protected_files");
  },

  async listActivity(): Promise<ActivityEntry[] | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("list_activity");
  },

  async listBackups(query?: string): Promise<BackupManifest[] | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("list_backups", { query: query || null });
  },

  async restoreBackup(zipFilename: string) {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("restore_backup", { zipFilename });
  },

  async runHealthCheck(): Promise<HealthCheckItem[] | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("run_health_check");
  },

  async openBackupFolder(): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("open_backup_folder");
  },

  async exportDiagnostics(): Promise<string> {
    if (!isTauriRuntime()) {
      return JSON.stringify(
        {
          mode: "preview",
          os: navigator.userAgent.toLowerCase().includes("win") ? "windows" : "linux",
          secrets_redacted: true,
          rules_version: 4,
        },
        null,
        2
      );
    }
    return tauriInvoke("export_diagnostics");
  },

  async saveAiKey(apiKey: string, passphrase?: string): Promise<string> {
    if (!isTauriRuntime()) return "OS keychain (preview mode)";
    return tauriInvoke("save_ai_key", { apiKey, passphrase: passphrase || null });
  },

  async getSshProfile(): Promise<SshProfile | null> {
    if (!isTauriRuntime()) return null;
    return tauriInvoke("get_ssh_profile");
  },

  async sshConnectAndList(profile: SshProfile, recordLogin = true): Promise<SshProjectEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_connect_and_list", { profile, recordLogin });
  },

  async logoutSsh(): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("logout_ssh");
  },

  async sshListFiles(profile: SshProfile, projectPath: string): Promise<string[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_list_files", { profile, projectPath });
  },

  async sshReadFile(profile: SshProfile, projectPath: string, relPath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_read_file", { profile, projectPath, relPath });
  },

  async sshWriteFile(profile: SshProfile, projectPath: string, relPath: string, content: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_write_file", { profile, projectPath, relPath, content });
  },

  async sshGitStatus(profile: SshProfile, projectPath: string): Promise<SshStatusFile[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_status", { profile, projectPath });
  },

  async sshGitLog(profile: SshProfile, projectPath: string): Promise<SshCommitEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_log", { profile, projectPath });
  },

  async sshRunCommand(profile: SshProfile, projectPath: string, command: string): Promise<SshCommandResult> {
    if (!isTauriRuntime()) return { exit_code: 0, stdout: "", stderr: "" };
    return tauriInvoke("ssh_run_command", { profile, projectPath, command });
  },

  async sshGitDiff(profile: SshProfile, projectPath: string, relPath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_git_diff", { profile, projectPath, relPath });
  },

  async sshBackupList(profile: SshProfile, projectPath: string): Promise<SshBackupEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_backup_list", { profile, projectPath });
  },

  async sshBackupCreate(profile: SshProfile, projectPath: string, label?: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_backup_create", { profile, projectPath, label: label || null });
  },

  async sshBackupRestore(profile: SshProfile, projectPath: string, archiveName: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_backup_restore", { profile, projectPath, archiveName });
  },

  async sshActivityList(profile: SshProfile, projectPath: string): Promise<SshActivityEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_activity_list", { profile, projectPath });
  },

  async sshReadFileWithMtime(profile: SshProfile, projectPath: string, relPath: string): Promise<SshFileWithMtime> {
    if (!isTauriRuntime()) return { content: "", mtime: "0" };
    return tauriInvoke("ssh_read_file_with_mtime", { profile, projectPath, relPath });
  },

  async sshWriteFileChecked(
    profile: SshProfile,
    projectPath: string,
    relPath: string,
    content: string,
    expectedMtime?: string | null,
    force = false
  ): Promise<SshWriteResult> {
    if (!isTauriRuntime()) return { ok: true, conflict: false, current_mtime: "0" };
    return tauriInvoke("ssh_write_file_checked", {
      profile,
      projectPath,
      relPath,
      content,
      expectedMtime: expectedMtime ?? null,
      force,
    });
  },

  async sshMkdir(profile: SshProfile, projectPath: string, relPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_mkdir", { profile, projectPath, relPath });
  },

  async sshRename(profile: SshProfile, projectPath: string, oldRel: string, newRel: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_rename", { profile, projectPath, oldRel, newRel });
  },

  async sshDelete(profile: SshProfile, projectPath: string, relPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_delete", { profile, projectPath, relPath });
  },

  async sshCopy(profile: SshProfile, projectPath: string, srcRel: string, dstRel: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_copy", { profile, projectPath, srcRel, dstRel });
  },

  async sshSearch(profile: SshProfile, projectPath: string, query: string): Promise<SshSearchHit[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_search", { profile, projectPath, query });
  },

  async sshBackupFiles(profile: SshProfile, projectPath: string, archiveName: string): Promise<string[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_backup_files", { profile, projectPath, archiveName });
  },

  async sshBackupRestoreFile(profile: SshProfile, projectPath: string, archiveName: string, relPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_backup_restore_file", { profile, projectPath, archiveName, relPath });
  },

  async sshPresencePing(profile: SshProfile, projectPath: string, activeFile?: string | null): Promise<SshPresenceEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_presence_ping", { profile, projectPath, activeFile: activeFile ?? null });
  },

  async sshListProcesses(profile: SshProfile): Promise<SshProcessEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_list_processes", { profile });
  },

  async sshStopProcess(profile: SshProfile, pid: number): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_stop_process", { profile, pid });
  },

  async sshStartProcess(profile: SshProfile, projectPath: string, command: string): Promise<number> {
    if (!isTauriRuntime()) return 0;
    return tauriInvoke("ssh_start_process", { profile, projectPath, command });
  },

  async sshServerMetrics(profile: SshProfile): Promise<SshServerMetrics> {
    if (!isTauriRuntime()) {
      return {
        uptime: "0m",
        node_version: "N/A",
        cpu_pct: 0,
        mem_used_mb: 0,
        mem_total_mb: 0,
        disk_used_gb: 0,
        disk_total_gb: 0,
        net_rx_bytes: 0,
        net_tx_bytes: 0,
      };
    }
    return tauriInvoke("ssh_server_metrics", { profile });
  },

  async sshListMemberLogins(profile: SshProfile): Promise<SshMemberLogin[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_list_member_logins", { profile });
  },

  async sshHistoryAll(profile: SshProfile, projectPaths: string[]): Promise<SshActivityEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_history_all", { profile, projectPaths });
  },

  async sshGitInit(profile: SshProfile, projectPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_init", { profile, projectPath });
  },

  async sshGitCommitAll(profile: SshProfile, projectPath: string, message: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_git_commit_all", { profile, projectPath, message });
  },

  async sshGitHistoryRich(profile: SshProfile, projectPath: string, limit = 60): Promise<SshRichCommit[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_history_rich", { profile, projectPath, limit });
  },

  async sshGitFileHistory(profile: SshProfile, projectPath: string, relPath: string): Promise<SshRichCommit[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_file_history", { profile, projectPath, relPath });
  },

  async sshGitCommitDetail(profile: SshProfile, projectPath: string, oid: string): Promise<SshCommitDetail> {
    if (!isTauriRuntime()) {
      return { oid, short_oid: oid.slice(0, 7), author: "", date: "", subject: "", body: "", files: [], diff: "" };
    }
    return tauriInvoke("ssh_git_commit_detail", { profile, projectPath, oid });
  },

  async sshGitRevertCommit(profile: SshProfile, projectPath: string, oid: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_revert_commit", { profile, projectPath, oid });
  },

  async sshGitRestoreFileAt(profile: SshProfile, projectPath: string, oid: string, relPath: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_restore_file_at", { profile, projectPath, oid, relPath });
  },

  async sshGitBranches(profile: SshProfile, projectPath: string): Promise<SshBranchesInfo> {
    if (!isTauriRuntime()) return { current: "", branches: [] };
    return tauriInvoke("ssh_git_branches", { profile, projectPath });
  },

  async sshGitCreateBranch(profile: SshProfile, projectPath: string, name: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_create_branch", { profile, projectPath, name });
  },

  async sshGitCheckoutBranch(profile: SshProfile, projectPath: string, name: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_checkout_branch", { profile, projectPath, name });
  },

  async sshGitDeleteBranch(profile: SshProfile, projectPath: string, name: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_delete_branch", { profile, projectPath, name });
  },

  async sshGitMergeBranch(profile: SshProfile, projectPath: string, sourceBranch: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_git_merge_branch", { profile, projectPath, sourceBranch });
  },

  async sshGitTagsList(profile: SshProfile, projectPath: string): Promise<SshTagEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_tags_list", { profile, projectPath });
  },

  async sshGitCreateRelease(profile: SshProfile, projectPath: string, tagName: string, message: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_git_create_release", { profile, projectPath, tagName, message });
  },

  async sshGitStashList(profile: SshProfile, projectPath: string): Promise<SshStashEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_stash_list", { profile, projectPath });
  },

  async sshGitStashSave(profile: SshProfile, projectPath: string, message: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_stash_save", { profile, projectPath, message });
  },

  async sshGitStashPop(profile: SshProfile, projectPath: string, stashRef: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_git_stash_pop", { profile, projectPath, stashRef });
  },

  async sshGitBlame(profile: SshProfile, projectPath: string, relPath: string): Promise<SshBlameLine[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_git_blame", { profile, projectPath, relPath });
  },

  async sshIssuesList(profile: SshProfile, projectPath: string): Promise<SshIssueEntry[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_issues_list", { profile, projectPath });
  },

  async sshIssueCreate(profile: SshProfile, projectPath: string, title: string, body: string, label: string, assignee: string): Promise<SshIssueEntry> {
    return tauriInvoke("ssh_issue_create", { profile, projectPath, title, body, label, assignee });
  },

  async sshIssueUpdateStatus(profile: SshProfile, projectPath: string, id: number, status: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_issue_update_status", { profile, projectPath, id, status });
  },

  async sshIssueComment(profile: SshProfile, projectPath: string, id: number, body: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_issue_comment", { profile, projectPath, id, body });
  },

  async sshCommitCommentsList(profile: SshProfile, projectPath: string, oid: string): Promise<SshCommitComment[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_commit_comments_list", { profile, projectPath, oid });
  },

  async sshCommitCommentAdd(profile: SshProfile, projectPath: string, oid: string, body: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_commit_comment_add", { profile, projectPath, oid, body });
  },

  async sshRulesGet(profile: SshProfile, projectPath: string): Promise<SshProjectRules> {
    if (!isTauriRuntime()) return { locked_paths: [], webhook_url: "", webhook_enabled: false };
    return tauriInvoke("ssh_rules_get", { profile, projectPath });
  },

  async sshRulesSave(profile: SshProfile, projectPath: string, rules: SshProjectRules): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_rules_save", { profile, projectPath, rules });
  },

  async sshWebhookTest(profile: SshProfile, projectPath: string, webhookUrl: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_webhook_test", { profile, projectPath, webhookUrl });
  },

  async sshEnvRead(profile: SshProfile, projectPath: string): Promise<SshEnvPair[]> {
    if (!isTauriRuntime()) return [];
    return tauriInvoke("ssh_env_read", { profile, projectPath });
  },

  async sshEnvSave(profile: SshProfile, projectPath: string, pairs: SshEnvPair[]): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("ssh_env_save", { profile, projectPath, pairs });
  },

  async sshDownloadFile(profile: SshProfile, projectPath: string, relPath: string): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_download_file", { profile, projectPath, relPath });
  },

  async sshUploadFileB64(
    profile: SshProfile,
    projectPath: string,
    targetDir: string,
    fileName: string,
    contentB64: string
  ): Promise<string> {
    if (!isTauriRuntime()) return "";
    return tauriInvoke("ssh_upload_file_b64", { profile, projectPath, targetDir, fileName, contentB64 });
  },

  async sshSyncAndRunLocal(
    profile: SshProfile,
    projectPath: string,
    runCmd: string,
    targetDir?: string | null
  ): Promise<SshSyncRunResult> {
    if (!isTauriRuntime()) return { mirror_dir: "", launched_with: "preview" };
    return tauriInvoke("ssh_sync_and_run_local", {
      profile,
      projectPath,
      runCmd,
      targetDir: targetDir ?? null,
    });
  },

  async resetLocalState(): Promise<void> {
    if (!isTauriRuntime()) return;
    await tauriInvoke("reset_local_state");
  },
};
