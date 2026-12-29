import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  bridge,
  type SshActivityEntry,
  type SshBackupEntry,
  type SshBlameLine,
  type SshBranchesInfo,
  type SshCommitComment,
  type SshCommitDetail,
  type SshIssueEntry,
  type SshMemberLogin,
  type SshPresenceEntry,
  type SshProcessEntry,
  type SshProfile,
  type SshProjectEntry,
  type SshProjectRules,
  type SshRichCommit,
  type SshSearchHit,
  type SshStashEntry,
  type SshStatusFile,
  type SshTagEntry,
} from "./api";
import { IconFolder, IconSync } from "./icons";
import { EnvManagerModal, IssuesSidebar, RulesModal } from "./ProjectModals";
import { ServerMonitorPanel } from "./ServerMonitorPanel";

interface Props {
  profile: SshProfile;
  projects: SshProjectEntry[];
  onDisconnect: () => void;
  onRefreshProjects: (silent?: boolean) => Promise<void>;
  showToast: (msg: string, kind?: "info" | "mcp" | "success" | "warn", onClick?: () => void) => void;
}

interface OpenTab {
  path: string;
  content: string;
  saved: string;
  mtime: string;
}

interface TermEntry {
  id: number;
  cwd: string;
  cmd: string;
  stdout: string;
  stderr: string;
  exitCode: number;
}

interface TermTab {
  id: number;
  title: string;
  cwd: string;
  input: string;
  running: boolean;
  entries: TermEntry[];
  history: string[];
  historyIdx: number;
}

interface TreeNode {
  name: string;
  path: string;
  isDir: boolean;
  children: TreeNode[];
}

type SideMode = "files" | "find" | "changes" | "backups" | "activity" | "issues";

const CWD_MARKER = "__MEIGIT_CWD__=";

const MCP_CONFIG_SNIPPET = JSON.stringify(
  {
    mcpServers: {
      meigit: {
        command: "meigit-mcp",
        args: [],
      },
    },
  },
  null,
  2
);

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fileDotColor(name: string): string {
  const ext = name.includes(".") ? name.split(".").pop()?.toLowerCase() || "" : "";
  const map: Record<string, string> = {
    ts: "#3b82f6",
    tsx: "#60a5fa",
    js: "#eab308",
    jsx: "#facc15",
    rs: "#f97316",
    py: "#22c55e",
    json: "#a855f7",
    css: "#ec4899",
    html: "#ef4444",
    md: "#94a3b8",
    yml: "#14b8a6",
    yaml: "#14b8a6",
    sh: "#4ade80",
    java: "#f59e0b",
  };
  return map[ext] || "#52525b";
}

function parseUnifiedToSplit(text: string): Array<{ left: string; leftType: string; right: string; rightType: string }> {
  const rows: Array<{ left: string; leftType: string; right: string; rightType: string }> = [];
  for (const line of text.split("\n")) {
    if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff ") || line.startsWith("index ")) {
      continue;
    }
    if (line.startsWith("@@")) {
      rows.push({ left: line, leftType: "hunk", right: line, rightType: "hunk" });
    } else if (line.startsWith("-")) {
      rows.push({ left: line.slice(1), leftType: "del", right: "", rightType: "empty" });
    } else if (line.startsWith("+")) {
      const last = rows[rows.length - 1];
      if (last && last.leftType === "del" && last.rightType === "empty") {
        last.right = line.slice(1);
        last.rightType = "add";
      } else {
        rows.push({ left: "", leftType: "empty", right: line.slice(1), rightType: "add" });
      }
    } else {
      const content = line.startsWith(" ") ? line.slice(1) : line;
      rows.push({ left: content, leftType: "ctx", right: content, rightType: "ctx" });
    }
  }
  return rows;
}

function buildTree(paths: string[]): TreeNode[] {
  const root: TreeNode[] = [];
  const dirMap = new Map<string, TreeNode>();

  for (const raw of paths) {
    const parts = raw.split("/").filter(Boolean);
    let currentList = root;
    let accum = "";

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      accum = accum ? `${accum}/${part}` : part;
      const isLast = i === parts.length - 1;
      if (isLast) {
        currentList.push({ name: part, path: accum, isDir: false, children: [] });
      } else {
        let dir = dirMap.get(accum);
        if (!dir) {
          dir = { name: part, path: accum, isDir: true, children: [] };
          dirMap.set(accum, dir);
          currentList.push(dir);
        }
        currentList = dir.children;
      }
    }
  }

  const sortNodes = (nodes: TreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    for (const n of nodes) {
      if (n.isDir) sortNodes(n.children);
    }
  };
  sortNodes(root);
  return root;
}

export function SshWorkspaceView({
  profile,
  projects,
  onDisconnect,
  onRefreshProjects,
  showToast,
}: Props) {
  const [selectedProject, setSelectedProject] = useState<SshProjectEntry | null>(null);
  const [sideMode, setSideMode] = useState<SideMode>("files");
  const [sidebarW, setSidebarW] = useState<number>(() => {
    const n = Number(localStorage.getItem("meigit.sidebarW"));
    return Number.isFinite(n) && n >= 180 && n <= 480 ? n : 252;
  });
  const [termH, setTermH] = useState<number>(() => {
    const n = Number(localStorage.getItem("meigit.termH"));
    return Number.isFinite(n) && n >= 120 && n <= 520 ? n : 230;
  });

  const [files, setFiles] = useState<string[]>([]);
  const [statusFiles, setStatusFiles] = useState<SshStatusFile[]>([]);
  const [backups, setBackups] = useState<SshBackupEntry[]>([]);
  const [expandedBackup, setExpandedBackup] = useState<{ name: string; files: string[] } | null>(null);
  const [richCommits, setRichCommits] = useState<SshRichCommit[]>([]);
  const [fileHistoryFilter, setFileHistoryFilter] = useState<string | null>(null);
  const [commitDetail, setCommitDetail] = useState<SshCommitDetail | null>(null);
  const [commitComments, setCommitComments] = useState<SshCommitComment[]>([]);
  const [newCommitComment, setNewCommitComment] = useState("");
  const [commitMsg, setCommitMsg] = useState("");
  const [branchesInfo, setBranchesInfo] = useState<SshBranchesInfo>({ current: "", branches: [] });
  const [newBranchName, setNewBranchName] = useState("");
  const [tags, setTags] = useState<SshTagEntry[]>([]);
  const [newTagName, setNewTagName] = useState("");
  const [stashes, setStashes] = useState<SshStashEntry[]>([]);
  const [issues, setIssues] = useState<SshIssueEntry[]>([]);
  const [rules, setRules] = useState<SshProjectRules>({ locked_paths: [], webhook_url: "", webhook_enabled: false });
  const [showBlame, setShowBlame] = useState(false);
  const [blameLines, setBlameLines] = useState<SshBlameLine[]>([]);
  const [showEnvModal, setShowEnvModal] = useState(false);
  const [showRulesModal, setShowRulesModal] = useState(false);
  const [showRunModal, setShowRunModal] = useState(false);
  const [runTargetDir, setRunTargetDir] = useState("");
  const [runCmdText, setRunCmdText] = useState("");
  const [presence, setPresence] = useState<SshPresenceEntry[]>([]);
  const uploadInputRef = useRef<HTMLInputElement | null>(null);
  const uploadDirRef = useRef<string>("");
  const [processes, setProcesses] = useState<SshProcessEntry[]>([]);
  const [homeTab, setHomeTab] = useState<"workspace" | "members" | "history">("workspace");
  const [memberLogins, setMemberLogins] = useState<SshMemberLogin[]>([]);
  const [historyAll, setHistoryAll] = useState<SshActivityEntry[]>([]);
  const [historyFilter, setHistoryFilter] = useState<"all" | "mcp" | "add" | "save" | "delete" | "backup">("all");
  const [selectedHistory, setSelectedHistory] = useState<SshActivityEntry | null>(null);
  const [historyCommitDetail, setHistoryCommitDetail] = useState<SshCommitDetail | null>(null);
  const [historyFileDiff, setHistoryFileDiff] = useState<string | null>(null);
  const [historyDetailLoading, setHistoryDetailLoading] = useState(false);

  const [searchQuery, setSearchQuery] = useState("");
  const [searchHits, setSearchHits] = useState<SshSearchHit[]>([]);
  const [backupLabel, setBackupLabel] = useState("");
  const [diffView, setDiffView] = useState<{ path: string; text: string } | null>(null);
  const [diffSplit, setDiffSplit] = useState(false);

  const [fileQuery, setFileQuery] = useState("");
  const [expandedDirs, setExpandedDirs] = useState<Set<string>>(new Set());
  const [tabs, setTabs] = useState<OpenTab[]>([]);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [showNewFile, setShowNewFile] = useState(false);
  const [newFileName, setNewFileName] = useState("");
  const [showMcpModal, setShowMcpModal] = useState(false);
  const [showQuickOpen, setShowQuickOpen] = useState(false);
  const [quickQuery, setQuickQuery] = useState("");
  const [conflictPrompt, setConflictPrompt] = useState<{ path: string; content: string; currentMtime: string } | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; path: string; isDir: boolean } | null>(null);
  const [fsClipboard, setFsClipboard] = useState<{ path: string; op: "copy" | "cut" } | null>(null);
  const [editorMenu, setEditorMenu] = useState<{ x: number; y: number } | null>(null);
  const [termMenu, setTermMenu] = useState<{ x: number; y: number } | null>(null);
  const editorRef = useRef<HTMLTextAreaElement | null>(null);

  const [showTerminal, setShowTerminal] = useState(true);
  const [termTabs, setTermTabs] = useState<TermTab[]>([]);
  const [activeTermId, setActiveTermId] = useState<number>(1);
  const termEndRef = useRef<HTMLDivElement | null>(null);
  const termInputRef = useRef<HTMLInputElement | null>(null);
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const nextEntryId = useRef(1);
  const nextTermId = useRef(2);

  const myActor = (profile.display_name || profile.user).trim();

  // Refs for smooth, jitter-free auto-reload and change-detection toasts
  const projectsRef = useRef(projects);
  projectsRef.current = projects;
  const selectedProjectRef = useRef(selectedProject);
  selectedProjectRef.current = selectedProject;
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;
  const activePathRef = useRef(activePath);
  activePathRef.current = activePath;
  const fileHistoryFilterRef = useRef(fileHistoryFilter);
  fileHistoryFilterRef.current = fileHistoryFilter;
  const onRefreshProjectsRef = useRef(onRefreshProjects);
  onRefreshProjectsRef.current = onRefreshProjects;
  const showToastRef = useRef(showToast);
  showToastRef.current = showToast;
  const myActorRef = useRef(myActor);
  myActorRef.current = myActor;

  const homePollBusyRef = useRef(false);
  const projPollBusyRef = useRef(false);
  const warnedDirtyMtimeRef = useRef<Map<string, string>>(new Map());

  const seenHistoryKeysRef = useRef<Set<string> | null>(null);
  const seenMemberKeysRef = useRef<Set<string> | null>(null);
  const seenProjectPathsRef = useRef<Set<string> | null>(null);
  const seenCommitOidsRef = useRef<Set<string> | null>(null);
  const seenIssueIdsRef = useRef<Set<number> | null>(null);
  const seenBackupNamesRef = useRef<Set<string> | null>(null);
  const prevProjPathRef = useRef<string | null>(null);

  const sigRef = useRef<Record<string, string>>({});
  const setIfChanged = <T,>(key: string, next: T, setter: (v: T) => void): boolean => {
    const sig = JSON.stringify(next);
    if (sigRef.current[key] === sig) return false;
    sigRef.current[key] = sig;
    setter(next);
    return true;
  };

  const formatTs = (raw: string) => raw.replace("T", " ").replace("Z", "").replace(/\.\d+$/, "");
  const historyKey = (h: SshActivityEntry) => `${h.ts}|${h.actor}|${h.action}|${h.project || ""}|${h.target}`;
  const historyActionMeta = (action: string) => {
    if (action === "delete") return { color: "#f87171", badge: "− xóa" };
    if (action === "add" || action === "mkdir" || action === "copy" || action === "mcp-mkdir" || action === "mcp-copy") return { color: "#4ade80", badge: "+ thêm" };
    if (action === "save" || action === "mcp-rename") return { color: "#60a5fa", badge: "~ sửa" };
    if (action === "mcp-cmd") return { color: "#c084fc", badge: "$ cmd" };
    if (action === "mcp-read") return { color: "#d8b4fe", badge: "◉ đọc" };
    if (action === "mcp-list" || action === "mcp-projects") return { color: "#c084fc", badge: "≡ list" };
    if (action === "mcp-search") return { color: "#c084fc", badge: "⌕ tìm" };
    if (action === "mcp-git") return { color: "#a78bfa", badge: "⎇ git" };
    if (action === "mcp-backup") return { color: "#fb923c", badge: "◫ bk" };
    if (action === "mcp-issue") return { color: "#38bdf8", badge: "# task" };
    if (action === "mcp-proc" || action === "mcp-monitor") return { color: "#4ade80", badge: "● sys" };
    if (action === "mcp-rules") return { color: "#fbbf24", badge: "⛨ rule" };
    if (action === "mcp-env") return { color: "#fbbf24", badge: "⚿ env" };
    if (action === "mcp-error") return { color: "#f87171", badge: "! lỗi" };
    if (action.startsWith("restore")) return { color: "#fb923c", badge: action };
    return { color: "#60a5fa", badge: action };
  };

  const activeTab = useMemo(
    () => tabs.find((t) => t.path === activePath) ?? null,
    [tabs, activePath]
  );

  const activeTerm = useMemo(
    () => termTabs.find((t) => t.id === activeTermId) ?? termTabs[0] ?? null,
    [termTabs, activeTermId]
  );

  const isDirty = activeTab !== null && activeTab.content !== activeTab.saved;
  const lineCount = useMemo(() => (activeTab ? activeTab.content.split("\n").length : 1), [activeTab]);

  const filteredFiles = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    return q ? files.filter((f) => f.toLowerCase().includes(q)) : files;
  }, [files, fileQuery]);

  const quickMatches = useMemo(() => {
    const q = quickQuery.trim().toLowerCase();
    return (q ? files.filter((f) => f.toLowerCase().includes(q)) : files).slice(0, 24);
  }, [files, quickQuery]);

  const treeNodes = useMemo(() => buildTree(filteredFiles), [filteredFiles]);

  const othersOnActiveFile = useMemo(
    () =>
      activeTab
        ? presence.filter((p) => p.file === activeTab.path && p.actor !== myActor)
        : [],
    [presence, activeTab, myActor]
  );

  const refreshAll = async (proj: SshProjectEntry, opts?: { silent?: boolean }) => {
    const silent = Boolean(opts?.silent);
    if (silent && projPollBusyRef.current) return;
    if (silent) projPollBusyRef.current = true;
    else setLoading(true);
    try {
      const [fileList, stList, bkList, rcList, brInfo, tgList, shList, issList, rl] = await Promise.all([
        bridge.sshListFiles(profile, proj.path),
        bridge.sshGitStatus(profile, proj.path).catch(() => []),
        bridge.sshBackupList(profile, proj.path).catch(() => []),
        fileHistoryFilterRef.current
          ? bridge.sshGitFileHistory(profile, proj.path, fileHistoryFilterRef.current).catch(() => [])
          : bridge.sshGitHistoryRich(profile, proj.path, 60).catch(() => []),
        bridge.sshGitBranches(profile, proj.path).catch(() => ({ current: "", branches: [] })),
        bridge.sshGitTagsList(profile, proj.path).catch(() => []),
        bridge.sshGitStashList(profile, proj.path).catch(() => []),
        bridge.sshIssuesList(profile, proj.path).catch(() => []),
        bridge.sshRulesGet(profile, proj.path).catch(() => ({ locked_paths: [], webhook_url: "", webhook_enabled: false })),
      ]);
      // Ignore stale responses if user switched away from this project
      if (selectedProjectRef.current?.path !== proj.path) return;

      const isNewProjectSeed = prevProjPathRef.current !== proj.path;
      if (isNewProjectSeed) {
        prevProjPathRef.current = proj.path;
        seenCommitOidsRef.current = new Set(rcList.map((c) => c.oid));
        seenIssueIdsRef.current = new Set(issList.map((i) => i.id));
        seenBackupNamesRef.current = new Set(bkList.map((b) => b.name));
      } else {
        if (!fileHistoryFilterRef.current && seenCommitOidsRef.current) {
          const freshCommits = rcList.filter((c) => !seenCommitOidsRef.current!.has(c.oid));
          for (const c of freshCommits.slice(0, 2)) {
            const isMcp = c.subject.startsWith("[MCP]") || c.author.toLowerCase().includes("mcp");
            if (isMcp || c.author !== myActorRef.current) {
              showToastRef.current(
                `${isMcp ? "MCP commit" : "Commit mới"}: ${c.author} · ${c.subject}`,
                isMcp ? "mcp" : "info",
                () => {
                  setSideMode("activity");
                  void openCommitDetail(c.oid);
                }
              );
            }
          }
          rcList.forEach((c) => seenCommitOidsRef.current!.add(c.oid));
        }
        if (seenIssueIdsRef.current) {
          const freshIssues = issList.filter((i) => !seenIssueIdsRef.current!.has(i.id));
          for (const iss of freshIssues.slice(0, 2)) {
            if (iss.author !== myActorRef.current) {
              showToastRef.current(`Task mới #${iss.id}: ${iss.title}`, "info", () => setSideMode("issues"));
            }
          }
          issList.forEach((i) => seenIssueIdsRef.current!.add(i.id));
        }
        if (seenBackupNamesRef.current) {
          const freshBks = bkList.filter((b) => !seenBackupNamesRef.current!.has(b.name));
          if (freshBks.length > 0 && silent) {
            showToastRef.current(`Backup mới: ${freshBks[0].name}`, "success", () => setSideMode("backups"));
          }
          bkList.forEach((b) => seenBackupNamesRef.current!.add(b.name));
        }
      }

      setIfChanged(`files:${proj.path}`, fileList, setFiles);
      setIfChanged(`status:${proj.path}`, stList, setStatusFiles);
      setIfChanged(`backups:${proj.path}`, bkList, setBackups);
      setIfChanged(`commits:${proj.path}:${fileHistoryFilterRef.current || ""}`, rcList, setRichCommits);
      setIfChanged(`branches:${proj.path}`, brInfo, setBranchesInfo);
      setIfChanged(`tags:${proj.path}`, tgList, setTags);
      setIfChanged(`stashes:${proj.path}`, shList, setStashes);
      setIfChanged(`issues:${proj.path}`, issList, setIssues);
      setIfChanged(`rules:${proj.path}`, rl, setRules);

      // Auto-reload active open file if remote mtime changed
      const ap = activePathRef.current;
      const curTab = ap ? tabsRef.current.find((t) => t.path === ap) : null;
      if (silent && ap && curTab) {
        try {
          const remote = await bridge.sshReadFileWithMtime(profile, proj.path, ap);
          if (selectedProjectRef.current?.path !== proj.path) return;
          if (remote.mtime && curTab.mtime && remote.mtime !== curTab.mtime) {
            if (curTab.content === curTab.saved) {
              setTabs((prev) =>
                prev.map((t) =>
                  t.path === ap && t.content === t.saved
                    ? { ...t, content: remote.content, saved: remote.content, mtime: remote.mtime }
                    : t
                )
              );
              warnedDirtyMtimeRef.current.delete(ap);
              showToastRef.current(`Tự cập nhật ${ap.split("/").pop() || ap} từ VPS`, "info");
            } else if (warnedDirtyMtimeRef.current.get(ap) !== remote.mtime) {
              warnedDirtyMtimeRef.current.set(ap, remote.mtime);
              showToastRef.current(
                `${ap.split("/").pop() || ap} đã đổi trên VPS (đang có bản sửa chưa lưu)`,
                "warn"
              );
            }
          }
        } catch {}
      }
    } catch (err) {
      if (!silent) showToast(`Lỗi đọc VPS: ${String(err)}`, "warn");
    } finally {
      if (silent) projPollBusyRef.current = false;
      else setLoading(false);
    }
  };

  const openProject = async (proj: SshProjectEntry) => {
    setSelectedProject(proj);
    setSideMode("files");
    setTabs([]);
    setActivePath(null);
    setDiffView(null);
    setCommitDetail(null);
    setFileHistoryFilter(null);
    setExpandedBackup(null);
    setExpandedDirs(new Set());
    setFileQuery("");
    const first: TermTab = {
      id: 1,
      title: "bash 1",
      cwd: proj.path,
      input: "",
      running: false,
      entries: [],
      history: [],
      historyIdx: -1,
    };
    setTermTabs([first]);
    setActiveTermId(1);
    setShowTerminal(true);
    await refreshAll(proj);
  };

  const openFile = async (relPath: string, projOverride?: SshProjectEntry) => {
    const proj = projOverride || selectedProject;
    if (!proj) return;
    setDiffView(null);
    const existing = projOverride ? undefined : tabs.find((t) => t.path === relPath);
    if (existing) {
      setActivePath(relPath);
      return;
    }
    setLoading(true);
    try {
      const res = await bridge.sshReadFileWithMtime(profile, proj.path, relPath);
      setTabs((prev) => {
        const filtered = prev.filter((t) => t.path !== relPath);
        return [...filtered, { path: relPath, content: res.content, saved: res.content, mtime: res.mtime }];
      });
      setActivePath(relPath);
    } catch (err) {
      showToast(`Không mở được tệp: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const reloadFile = async (relPath: string) => {
    if (!selectedProject) return;
    setLoading(true);
    try {
      const res = await bridge.sshReadFileWithMtime(profile, selectedProject.path, relPath);
      setTabs((prev) =>
        prev.map((t) => (t.path === relPath ? { ...t, content: res.content, saved: res.content, mtime: res.mtime } : t))
      );
      setConflictPrompt(null);
      showToast(`Đã tải lại ${relPath}`);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const saveActiveFile = async (force = false) => {
    if (!selectedProject || !activeTab) return;
    setLoading(true);
    try {
      const res = await bridge.sshWriteFileChecked(
        profile,
        selectedProject.path,
        activeTab.path,
        activeTab.content,
        activeTab.mtime,
        force
      );
      if (res.conflict) {
        setConflictPrompt({
          path: activeTab.path,
          content: activeTab.content,
          currentMtime: res.current_mtime,
        });
        return;
      }
      setConflictPrompt(null);
      setTabs((prev) =>
        prev.map((t) =>
          t.path === activeTab.path ? { ...t, saved: activeTab.content, mtime: res.current_mtime } : t
        )
      );
      const [stList, rcList] = await Promise.all([
        bridge.sshGitStatus(profile, selectedProject.path).catch(() => []),
        bridge.sshGitHistoryRich(profile, selectedProject.path, 60).catch(() => []),
      ]);
      setStatusFiles(stList);
      setRichCommits(rcList);
      showToast(`Đã lưu ${activeTab.path}`);
    } catch (err) {
      showToast(`Lỗi lưu: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const openCommitDetail = async (oid: string) => {
    if (!selectedProject) return;
    setLoading(true);
    try {
      const [detail, cmts] = await Promise.all([
        bridge.sshGitCommitDetail(profile, selectedProject.path, oid),
        bridge.sshCommitCommentsList(profile, selectedProject.path, oid).catch(() => []),
      ]);
      setDiffView(null);
      setCommitDetail(detail);
      setCommitComments(cmts);
    } catch (err) {
      showToast(`Lỗi tải commit: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const addCommitComment = async () => {
    if (!selectedProject || !commitDetail || !newCommitComment.trim()) return;
    try {
      await bridge.sshCommitCommentAdd(profile, selectedProject.path, commitDetail.oid, newCommitComment.trim());
      setNewCommitComment("");
      const cmts = await bridge.sshCommitCommentsList(profile, selectedProject.path, commitDetail.oid);
      setCommitComments(cmts);
    } catch (err) {
      showToast(String(err));
    }
  };

  const toggleBlame = async () => {
    if (!selectedProject || !activeTab) return;
    if (showBlame) {
      setShowBlame(false);
      return;
    }
    setLoading(true);
    try {
      const lines = await bridge.sshGitBlame(profile, selectedProject.path, activeTab.path);
      setBlameLines(lines);
      setShowBlame(true);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleSyncAndRunClient = () => {
    if (!selectedProject) return;
    const isWin = navigator.userAgent.toLowerCase().includes("win");
    const defCmd = isWin ? "gradlew.bat runClient" : "./gradlew runClient";
    setRunTargetDir(localStorage.getItem(`meigit.runClientDir.${selectedProject.path}`) || "");
    setRunCmdText(localStorage.getItem(`meigit.runClientCmd.${selectedProject.path}`) || defCmd);
    setShowRunModal(true);
  };

  const confirmSyncAndRun = async () => {
    if (!selectedProject || !runCmdText.trim()) return;
    const dir = runTargetDir.trim();
    const cmd = runCmdText.trim();
    localStorage.setItem(`meigit.runClientCmd.${selectedProject.path}`, cmd);
    if (dir) localStorage.setItem(`meigit.runClientDir.${selectedProject.path}`, dir);
    else localStorage.removeItem(`meigit.runClientDir.${selectedProject.path}`);
    setShowRunModal(false);
    setLoading(true);
    showToast("Đang sync code từ VPS về máy...");
    try {
      const res = await bridge.sshSyncAndRunLocal(
        profile,
        selectedProject.path,
        cmd,
        dir || null
      );
      showToast(`Đã chạy (${res.launched_with}) tại ${res.mirror_dir}`);
    } catch (err) {
      showToast(`Lỗi Sync & Run: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadFile = async (relPath: string) => {
    if (!selectedProject) return;
    setLoading(true);
    try {
      const saved = await bridge.sshDownloadFile(profile, selectedProject.path, relPath);
      showToast(`Đã tải về: ${saved}`);
    } catch (err) {
      showToast(`Lỗi tải file: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const triggerUpload = (targetDir: string) => {
    uploadDirRef.current = targetDir;
    uploadInputRef.current?.click();
  };

  const handleUploadChange = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file || !selectedProject) return;
    setLoading(true);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
      const b64 = btoa(bin);
      const uploaded = await bridge.sshUploadFileB64(
        profile,
        selectedProject.path,
        uploadDirRef.current,
        file.name,
        b64
      );
      await refreshAll(selectedProject);
      showToast(`Đã upload ${uploaded}`);
    } catch (err) {
      showToast(`Lỗi upload: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const toggleLockPath = async (relPath: string) => {
    if (!selectedProject) return;
    const exists = rules.locked_paths.includes(relPath);
    const next: SshProjectRules = {
      ...rules,
      locked_paths: exists
        ? rules.locked_paths.filter((x) => x !== relPath)
        : [...rules.locked_paths, relPath],
    };
    try {
      await bridge.sshRulesSave(profile, selectedProject.path, next);
      setRules(next);
      showToast(exists ? `Đã mở khóa ${relPath}` : `Đã khóa ${relPath}`);
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleGitInit = async () => {
    if (!selectedProject) return;
    setLoading(true);
    try {
      await bridge.sshGitInit(profile, selectedProject.path);
      setSelectedProject({ ...selectedProject, is_git: true });
      await refreshAll({ ...selectedProject, is_git: true });
      showToast("Đã bật Git tracking!");
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleCommitAll = async () => {
    if (!selectedProject || !commitMsg.trim()) return;
    setLoading(true);
    try {
      const hash = await bridge.sshGitCommitAll(profile, selectedProject.path, commitMsg.trim());
      setCommitMsg("");
      await refreshAll(selectedProject);
      showToast(`Đã commit ${hash}`);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleRevertCommit = async (oid: string) => {
    if (!selectedProject) return;
    if (!window.confirm(`Hoàn tác commit ${oid.slice(0, 7)}?`)) return;
    setLoading(true);
    try {
      await bridge.sshGitRevertCommit(profile, selectedProject.path, oid);
      setCommitDetail(null);
      await refreshAll(selectedProject);
      showToast(`Đã revert ${oid.slice(0, 7)}`);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleRestoreFileAt = async (oid: string, relPath: string) => {
    if (!selectedProject) return;
    if (!window.confirm(`Khôi phục ${relPath} về phiên bản ${oid.slice(0, 7)}?`)) return;
    setLoading(true);
    try {
      await bridge.sshGitRestoreFileAt(profile, selectedProject.path, oid, relPath);
      await refreshAll(selectedProject);
      if (tabs.some((t) => t.path === relPath)) await reloadFile(relPath);
      showToast(`Đã khôi phục ${relPath}`);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const openFileHistory = async (relPath: string) => {
    if (!selectedProject) return;
    setSideMode("activity");
    setFileHistoryFilter(relPath);
    setLoading(true);
    try {
      const list = await bridge.sshGitFileHistory(profile, selectedProject.path, relPath);
      setRichCommits(list);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const openDiff = async (relPath: string) => {
    if (!selectedProject) return;
    setCommitDetail(null);
    setLoading(true);
    try {
      const text = await bridge.sshGitDiff(profile, selectedProject.path, relPath);
      setDiffView({ path: relPath, text: text || "Không có thay đổi." });
    } catch (err) {
      showToast(`Lỗi diff: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const createBackup = async () => {
    if (!selectedProject) return;
    setLoading(true);
    try {
      const name = await bridge.sshBackupCreate(profile, selectedProject.path, backupLabel.trim() || undefined);
      setBackupLabel("");
      const bkList = await bridge.sshBackupList(profile, selectedProject.path);
      setBackups(bkList);
      showToast(`Đã tạo ${name}`);
    } catch (err) {
      showToast(`Lỗi backup: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const restoreBackup = async (archiveName: string) => {
    if (!selectedProject) return;
    if (!window.confirm(`Khôi phục ${archiveName} đè lên ${selectedProject.name}?`)) return;
    setLoading(true);
    try {
      await bridge.sshBackupRestore(profile, selectedProject.path, archiveName);
      setDiffView(null);
      await refreshAll(selectedProject);
      showToast(`Đã khôi phục ${archiveName}`);
    } catch (err) {
      showToast(`Lỗi khôi phục: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const toggleBackupFiles = async (archiveName: string) => {
    if (!selectedProject) return;
    if (expandedBackup?.name === archiveName) {
      setExpandedBackup(null);
      return;
    }
    try {
      const list = await bridge.sshBackupFiles(profile, selectedProject.path, archiveName);
      setExpandedBackup({ name: archiveName, files: list });
    } catch (err) {
      showToast(String(err));
    }
  };

  const restoreSingleBackupFile = async (archiveName: string, relPath: string) => {
    if (!selectedProject) return;
    if (!window.confirm(`Khôi phục riêng ${relPath}?`)) return;
    setLoading(true);
    try {
      await bridge.sshBackupRestoreFile(profile, selectedProject.path, archiveName, relPath);
      await refreshAll(selectedProject);
      if (tabs.some((t) => t.path === relPath)) {
        await reloadFile(relPath);
      }
      showToast(`Đã khôi phục ${relPath}`);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const runSearch = async () => {
    if (!selectedProject || !searchQuery.trim()) return;
    setLoading(true);
    try {
      const hits = await bridge.sshSearch(profile, selectedProject.path, searchQuery.trim());
      setSearchHits(hits);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleCreateFile = async (parentPrefix = "") => {
    if (!selectedProject) return;
    const raw = (parentPrefix ? `${parentPrefix}/${newFileName.trim()}` : newFileName.trim()).replace(/^\/+/, "");
    if (!raw) return;
    setLoading(true);
    try {
      await bridge.sshWriteFileChecked(profile, selectedProject.path, raw, "", null, true);
      setNewFileName("");
      setShowNewFile(false);
      await refreshAll(selectedProject);
      await openFile(raw);
      showToast(`Đã tạo ${raw}`);
    } catch (err) {
      showToast(`Lỗi tạo tệp: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const ctxCreateFile = async (dirPath: string) => {
    if (!selectedProject) return;
    const name = window.prompt("Tên tệp mới:");
    if (!name?.trim()) return;
    const rel = dirPath ? `${dirPath}/${name.trim()}` : name.trim();
    try {
      await bridge.sshWriteFileChecked(profile, selectedProject.path, rel, "", null, true);
      await refreshAll(selectedProject);
      await openFile(rel);
    } catch (err) {
      showToast(String(err));
    }
  };

  const ctxCreateFolder = async (dirPath: string) => {
    if (!selectedProject) return;
    const name = window.prompt("Tên thư mục mới:");
    if (!name?.trim()) return;
    const rel = dirPath ? `${dirPath}/${name.trim()}` : name.trim();
    try {
      await bridge.sshMkdir(profile, selectedProject.path, rel);
      await refreshAll(selectedProject);
    } catch (err) {
      showToast(String(err));
    }
  };

  const ctxRename = async (oldPath: string) => {
    if (!selectedProject) return;
    const next = window.prompt("Đổi tên thành:", oldPath);
    if (!next?.trim() || next.trim() === oldPath) return;
    try {
      await bridge.sshRename(profile, selectedProject.path, oldPath, next.trim());
      setTabs((prev) => prev.map((t) => (t.path === oldPath ? { ...t, path: next.trim() } : t)));
      if (activePath === oldPath) setActivePath(next.trim());
      await refreshAll(selectedProject);
      showToast(`Đã đổi tên`);
    } catch (err) {
      showToast(String(err));
    }
  };

  const ctxDelete = async (path: string) => {
    if (!selectedProject) return;
    if (!window.confirm(`Xóa ${path} trên VPS?`)) return;
    try {
      await bridge.sshDelete(profile, selectedProject.path, path);
      setTabs((prev) => prev.filter((t) => t.path !== path && !t.path.startsWith(`${path}/`)));
      if (activePath === path) setActivePath(null);
      await refreshAll(selectedProject);
      showToast(`Đã xóa ${path}`);
    } catch (err) {
      showToast(String(err));
    }
  };

  const closeTab = (path: string) => {
    setTabs((prev) => {
      const next = prev.filter((t) => t.path !== path);
      if (activePath === path) setActivePath(next.length > 0 ? next[next.length - 1].path : null);
      return next;
    });
  };

  const updateActiveContent = (val: string) => {
    if (!activePath) return;
    setTabs((prev) => prev.map((t) => (t.path === activePath ? { ...t, content: val } : t)));
  };

  const addTermTab = () => {
    if (!selectedProject) return;
    const id = nextTermId.current++;
    const nextTab: TermTab = {
      id,
      title: `bash ${id}`,
      cwd: activeTerm?.cwd || selectedProject.path,
      input: "",
      running: false,
      entries: [],
      history: [],
      historyIdx: -1,
    };
    setTermTabs((prev) => [...prev, nextTab]);
    setActiveTermId(id);
    setShowTerminal(true);
    window.setTimeout(() => termInputRef.current?.focus(), 30);
  };

  const closeTermTab = (id: number) => {
    setTermTabs((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((t) => t.id !== id);
      if (activeTermId === id) setActiveTermId(next[next.length - 1].id);
      return next;
    });
  };

  const patchTerm = (id: number, fn: (t: TermTab) => TermTab) => {
    setTermTabs((prev) => prev.map((t) => (t.id === id ? fn(t) : t)));
  };

  const runTerminalCommand = async () => {
    if (!selectedProject || !activeTerm || activeTerm.running) return;
    const cmd = activeTerm.input.trim();
    if (!cmd) return;
    const tid = activeTerm.id;
    const cwd = activeTerm.cwd || selectedProject.path;

    if (cmd === "clear") {
      patchTerm(tid, (t) => ({ ...t, input: "", entries: [], history: [...t.history, cmd], historyIdx: -1 }));
      return;
    }

    patchTerm(tid, (t) => ({
      ...t,
      input: "",
      running: true,
      history: [...t.history, cmd],
      historyIdx: -1,
    }));

    try {
      const wrapped = `${cmd}\n__rc=$?\nprintf '\\n${CWD_MARKER}%s\\n' "$(pwd)"\nexit $__rc`;
      const res = await bridge.sshRunCommand(profile, cwd, wrapped);
      let stdout = res.stdout;
      let nextCwd = cwd;
      const idx = stdout.lastIndexOf(CWD_MARKER);
      if (idx !== -1) {
        const after = stdout.slice(idx + CWD_MARKER.length).trim();
        if (after) nextCwd = after.split("\n")[0].trim();
        stdout = stdout.slice(0, idx).replace(/\n$/, "");
      }
      patchTerm(tid, (t) => ({
        ...t,
        cwd: nextCwd,
        running: false,
        entries: [...t.entries, { id: nextEntryId.current++, cwd, cmd, stdout, stderr: res.stderr, exitCode: res.exit_code }],
      }));
      if (/\b(touch|mkdir|rm|mv|cp|git|npm|cargo|pip|unzip|tar)\b/.test(cmd)) {
        void refreshAll(selectedProject);
      }
    } catch (err) {
      patchTerm(tid, (t) => ({
        ...t,
        running: false,
        entries: [...t.entries, { id: nextEntryId.current++, cwd, cmd, stdout: "", stderr: String(err), exitCode: -1 }],
      }));
    }
  };

  // Toast whenever a new project appears on VPS
  useEffect(() => {
    if (!seenProjectPathsRef.current) {
      if (projects.length > 0) {
        seenProjectPathsRef.current = new Set(projects.map((p) => p.path));
      }
      return;
    }
    const fresh = projects.filter((p) => !seenProjectPathsRef.current!.has(p.path));
    if (fresh.length > 0) {
      for (const p of fresh.slice(0, 2)) {
        showToastRef.current(`Project mới trên VPS: ${p.name}`, "success", () => void openProject(p));
      }
      projects.forEach((p) => seenProjectPathsRef.current!.add(p.path));
    }
  }, [projects]);

  // Smooth presence heartbeat every 10s
  useEffect(() => {
    if (!selectedProject) return;
    let alive = true;
    const ping = () => {
      bridge
        .sshPresencePing(profile, selectedProject.path, activePath)
        .then((list) => {
          if (alive) setIfChanged(`presence:${selectedProject.path}`, list, setPresence);
        })
        .catch(() => {});
    };
    ping();
    const timer = window.setInterval(ping, 10000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [selectedProject, activePath, profile]);

  useEffect(() => {
    termEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [activeTerm?.entries.length]);

  const ctxPaste = async (targetDir: string) => {
    if (!selectedProject || !fsClipboard) return;
    const baseName = fsClipboard.path.split("/").filter(Boolean).pop() || "copy";
    let dst = targetDir ? `${targetDir}/${baseName}` : baseName;
    if (fsClipboard.op === "copy" && dst === fsClipboard.path) {
      const dot = baseName.lastIndexOf(".");
      const renamed = dot > 0 ? `${baseName.slice(0, dot)}-copy${baseName.slice(dot)}` : `${baseName}-copy`;
      dst = targetDir ? `${targetDir}/${renamed}` : renamed;
    }
    setLoading(true);
    try {
      if (fsClipboard.op === "cut") {
        await bridge.sshRename(profile, selectedProject.path, fsClipboard.path, dst);
        setTabs((prev) => prev.map((t) => (t.path === fsClipboard.path ? { ...t, path: dst } : t)));
        if (activePath === fsClipboard.path) setActivePath(dst);
        setFsClipboard(null);
        showToast(`Đã di chuyển tới ${dst}`);
      } else {
        await bridge.sshCopy(profile, selectedProject.path, fsClipboard.path, dst);
        showToast(`Đã dán ${dst}`);
      }
      await refreshAll(selectedProject);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const close = () => {
      setCtxMenu(null);
      setEditorMenu(null);
      setTermMenu(null);
    };
    window.addEventListener("click", close);
    return () => window.removeEventListener("click", close);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        if (activeTab && isDirty && !diffView) {
          e.preventDefault();
          void saveActiveFile(false);
        }
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "p" && selectedProject) {
        e.preventDefault();
        setShowQuickOpen((v) => !v);
        setQuickQuery("");
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "f" && selectedProject) {
        e.preventDefault();
        setSideMode("find");
      } else if ((e.ctrlKey || e.metaKey) && e.key === "`" && selectedProject) {
        e.preventDefault();
        setShowTerminal((v) => !v);
        window.setTimeout(() => termInputRef.current?.focus(), 30);
      } else if (e.key === "Escape") {
        setShowQuickOpen(false);
        setShowMcpModal(false);
        setCtxMenu(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  });

  const startResizeSidebar = (e: MouseEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = sidebarW;
    const onMove = (ev: MouseEvent) => {
      const next = Math.min(480, Math.max(180, startW + (ev.clientX - startX)));
      setSidebarW(next);
      localStorage.setItem("meigit.sidebarW", String(next));
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const startResizeTerm = (e: MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startH = termH;
    const onMove = (ev: MouseEvent) => {
      const next = Math.min(520, Math.max(120, startH - (ev.clientY - startY)));
      setTermH(next);
      localStorage.setItem("meigit.termH", String(next));
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const toggleDir = (path: string) => {
    setExpandedDirs((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const renderTree = (nodes: TreeNode[], depth: number) =>
    nodes.map((node) => {
      const isExpanded = fileQuery.trim().length > 0 || expandedDirs.has(node.path);
      if (node.isDir) {
        return (
          <div key={node.path}>
            <button
              class="ide-tree-row"
              style={{ paddingLeft: `${8 + depth * 14}px` }}
              onClick={() => toggleDir(node.path)}
              onContextMenu={(e) => {
                e.preventDefault();
                setCtxMenu({ x: e.clientX, y: e.clientY, path: node.path, isDir: true });
              }}
              title={node.path}
            >
              <span class="ide-tree-chevron">{isExpanded ? "▾" : "▸"}</span>
              <IconFolder size={13} />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{node.name}</span>
            </button>
            {isExpanded && renderTree(node.children, depth + 1)}
          </div>
        );
      }
      const viewers = presence.filter((p) => p.file === node.path && p.actor !== myActor);
      return (
        <button
          key={node.path}
          class={`ide-tree-row ${!diffView && activePath === node.path ? "active" : ""}`}
          style={{ paddingLeft: `${22 + depth * 14}px` }}
          onClick={() => void openFile(node.path)}
          onContextMenu={(e) => {
            e.preventDefault();
            setCtxMenu({ x: e.clientX, y: e.clientY, path: node.path, isDir: false });
          }}
          title={viewers.length > 0 ? `${node.path} (${viewers.map((v) => v.actor).join(", ")})` : node.path}
        >
          <span class="ide-file-dot" style={{ background: fileDotColor(node.name) }} />
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", flex: 1 }}>{node.name}</span>
          {viewers.length > 0 && (
            <span class="mono" style={{ fontSize: "10px", color: "#60a5fa", flexShrink: 0 }}>
              {viewers[0].actor}
            </span>
          )}
        </button>
      );
    });

  const renderUnifiedDiff = (text: string) =>
    text.split("\n").map((line, i) => {
      let color = "#d4d4d8";
      let bg = "transparent";
      if (line.startsWith("+") && !line.startsWith("+++")) {
        color = "#4ade80";
        bg = "rgba(34,197,94,0.09)";
      } else if (line.startsWith("-") && !line.startsWith("---")) {
        color = "#f87171";
        bg = "rgba(239,68,68,0.09)";
      } else if (line.startsWith("@@")) {
        color = "#60a5fa";
      } else if (line.startsWith("diff ") || line.startsWith("index ")) {
        color = "#71717a";
      }
      return (
        <div key={i} style={{ color, background: bg, padding: "0 12px", minHeight: "19px", whiteSpace: "pre" }}>
          {line || " "}
        </div>
      );
    });

  const renderSplitDiff = (text: string) => {
    const rows = parseUnifiedToSplit(text);
    return (
      <div class="ide-diff-split">
        <div style={{ borderRight: "1px solid #27272a", overflowX: "auto" }}>
          {rows.map((r, i) => (
            <div
              key={i}
              style={{
                padding: "0 10px",
                minHeight: "19px",
                whiteSpace: "pre",
                color: r.leftType === "del" ? "#f87171" : r.leftType === "hunk" ? "#60a5fa" : "#d4d4d8",
                background: r.leftType === "del" ? "rgba(239,68,68,0.09)" : r.leftType === "empty" ? "#111113" : "transparent",
              }}
            >
              {r.left || " "}
            </div>
          ))}
        </div>
        <div style={{ overflowX: "auto" }}>
          {rows.map((r, i) => (
            <div
              key={i}
              style={{
                padding: "0 10px",
                minHeight: "19px",
                whiteSpace: "pre",
                color: r.rightType === "add" ? "#4ade80" : r.rightType === "hunk" ? "#60a5fa" : "#d4d4d8",
                background: r.rightType === "add" ? "rgba(34,197,94,0.09)" : r.rightType === "empty" ? "#111113" : "transparent",
              }}
            >
              {r.right || " "}
            </div>
          ))}
        </div>
      </div>
    );
  };

  const shortCwd = (activeTerm?.cwd || "").split("/").filter(Boolean).slice(-2).join("/") || "/";

  const refreshProcesses = async () => {
    try {
      const list = await bridge.sshListProcesses(profile);
      setIfChanged("processes", list, setProcesses);
    } catch {}
  };

  const refreshMembers = async () => {
    try {
      const list = await bridge.sshListMemberLogins(profile);
      if (!seenMemberKeysRef.current) {
        seenMemberKeysRef.current = new Set(list.map((m) => `${m.ts}|${m.actor}|${m.ssh_user}`));
      } else {
        const fresh = list.filter((m) => !seenMemberKeysRef.current!.has(`${m.ts}|${m.actor}|${m.ssh_user}`));
        for (const m of fresh.slice(0, 2)) {
          if (m.actor !== myActorRef.current) {
            showToastRef.current(`Thành viên: ${m.actor} vừa vào VPS`, "info", () => {
              setSelectedProject(null);
              setHomeTab("members");
            });
          }
        }
        list.forEach((m) => seenMemberKeysRef.current!.add(`${m.ts}|${m.actor}|${m.ssh_user}`));
      }
      setIfChanged("members", list, setMemberLogins);
    } catch {}
  };

  const refreshHistory = async () => {
    try {
      const paths = projectsRef.current.map((p) => p.path);
      const list = await bridge.sshHistoryAll(profile, paths);
      if (!seenHistoryKeysRef.current) {
        seenHistoryKeysRef.current = new Set(list.map(historyKey));
      } else {
        const fresh = list.filter((h) => !seenHistoryKeysRef.current!.has(historyKey(h)));
        for (const h of fresh.slice(0, 3)) {
          const mcp = isMcpEntry(h);
          if (mcp || h.actor !== myActorRef.current) {
            const meta = historyActionMeta(h.action);
            const tag = h.project ? ` [${h.project}]` : "";
            showToastRef.current(
              `${mcp ? "MCP" : h.actor} · ${meta.badge} ${h.target}${tag}`,
              mcp ? (h.action === "mcp-error" ? "warn" : "mcp") : h.action === "delete" ? "warn" : "info",
              () => void openHistoryEntry(h)
            );
          }
        }
        list.forEach((h) => seenHistoryKeysRef.current!.add(historyKey(h)));
      }
      setIfChanged("history", list, setHistoryAll);
    } catch {}
  };

  const isMcpEntry = (h: SshActivityEntry) =>
    h.source === "mcp" || h.action.startsWith("mcp") || h.actor.toLowerCase().includes("mcp");

  const findProjectForHistory = (h: SshActivityEntry) =>
    projects.find((p) => p.name === h.project || p.path === h.project || p.path.endsWith(`/${h.project}`));

  const extractHistoryOid = (h: SshActivityEntry): string => {
    if (h.commit_oid && /^[0-9a-f]{7,40}$/i.test(h.commit_oid.trim())) {
      return h.commit_oid.trim();
    }
    if (h.action === "commit" || h.action === "revert") {
      const m = h.target.trim().match(/^([0-9a-f]{7,40})\b/i);
      if (m) return m[1];
    }
    return "";
  };

  const openHistoryEntry = async (h: SshActivityEntry) => {
    setSelectedHistory(h);
    setHistoryCommitDetail(null);
    setHistoryFileDiff(null);
    const proj = findProjectForHistory(h);
    const oid = extractHistoryOid(h);
    if (proj && oid && proj.is_git) {
      setHistoryDetailLoading(true);
      try {
        const d = await bridge.sshGitCommitDetail(profile, proj.path, oid);
        setHistoryCommitDetail(d);
      } catch {
        setHistoryCommitDetail(null);
      } finally {
        setHistoryDetailLoading(false);
      }
      return;
    }
    if (proj && (h.action === "save" || h.action === "add") && !h.detail && proj.is_git && h.target && h.target !== "git init") {
      setHistoryDetailLoading(true);
      try {
        const diff = await bridge.sshGitDiff(profile, proj.path, h.target);
        if (diff.trim()) setHistoryFileDiff(diff);
      } catch {
        setHistoryFileDiff(null);
      } finally {
        setHistoryDetailLoading(false);
      }
    }
  };

  const filteredHistory = useMemo(() => {
    if (historyFilter === "all") return historyAll;
    if (historyFilter === "mcp") {
      return historyAll.filter((h) => isMcpEntry(h));
    }
    if (historyFilter === "add") {
      return historyAll.filter((h) => h.action === "add" || h.action === "mkdir" || h.action === "copy");
    }
    if (historyFilter === "save") {
      return historyAll.filter((h) => h.action === "save" || h.action === "rename");
    }
    if (historyFilter === "delete") {
      return historyAll.filter((h) => h.action === "delete");
    }
    return historyAll.filter((h) => h.action === "backup" || h.action === "restore" || h.action === "restore-file");
  }, [historyAll, historyFilter]);

  const uniqueMembers = useMemo(() => {
    const map = new Map<string, { actor: string; ssh_user: string; os: string; last_ts: string; count: number }>();
    for (const l of memberLogins) {
      const key = `${l.actor}::${l.ssh_user}`;
      const existing = map.get(key);
      if (!existing) {
        map.set(key, { actor: l.actor, ssh_user: l.ssh_user, os: l.os, last_ts: l.ts, count: 1 });
      } else {
        existing.count += 1;
      }
    }
    return Array.from(map.values());
  }, [memberLogins]);

  const stopProcess = async (pid: number) => {
    if (!window.confirm(`Tắt tiến trình PID ${pid}?`)) return;
    try {
      await bridge.sshStopProcess(profile, pid);
      showToast(`Đã tắt PID ${pid}`);
      window.setTimeout(() => void refreshProcesses(), 400);
    } catch (err) {
      showToast(String(err));
    }
  };

  const startProject = async (proj: SshProjectEntry) => {
    const key = `meigit.startCmd.${profile.host}.${proj.path}`;
    const saved = localStorage.getItem(key) || proj.start_hint || "";
    const cmd = window.prompt(`Lệnh chạy cho ${proj.name}:`, saved);
    if (!cmd?.trim()) return;
    localStorage.setItem(key, cmd.trim());
    try {
      const pid = await bridge.sshStartProcess(profile, proj.path, cmd.trim());
      showToast(`Đã bật ${proj.name} (PID ${pid})`);
      window.setTimeout(() => void refreshProcesses(), 700);
    } catch (err) {
      showToast(String(err));
    }
  };

  // Smooth global auto-reload: Home (3.5s) + Projects (8s) + Active Project IDE (4s) + focus/visibility
  useEffect(() => {
    void refreshProcesses();
    void refreshMembers();
    void refreshHistory();

    let projTicks = 0;
    const tick = () => {
      if (document.visibilityState === "hidden") return;
      const curProj = selectedProjectRef.current;
      projTicks += 1;
      if (!curProj) {
        if (homePollBusyRef.current) return;
        homePollBusyRef.current = true;
        const tasks: Promise<unknown>[] = [refreshHistory(), refreshMembers(), refreshProcesses()];
        if (projTicks % 2 === 0) {
          tasks.push(onRefreshProjectsRef.current(true));
        }
        void Promise.all(tasks).finally(() => {
          homePollBusyRef.current = false;
        });
      } else {
        void refreshAll(curProj, { silent: true });
        void refreshHistory();
        if (projTicks % 3 === 0) {
          void refreshMembers();
          void onRefreshProjectsRef.current(true);
        }
      }
    };

    const timer = window.setInterval(tick, 3500);
    const onFocus = () => tick();
    const onVis = () => {
      if (document.visibilityState === "visible") tick();
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [profile]);

  const historyModalNode = selectedHistory ? (() => {
    const histProj = findProjectForHistory(selectedHistory);
    const isMcp = isMcpEntry(selectedHistory);
    const canOpenFile = Boolean(
      histProj &&
      (selectedHistory.action === "save" || selectedHistory.action === "add") &&
      selectedHistory.target &&
      selectedHistory.target !== "git init"
    );
    const oid = extractHistoryOid(selectedHistory);
    return (
      <div class="ide-modal-backdrop" onClick={() => setSelectedHistory(null)}>
        <div
          class="ide-modal"
          style={{ width: "min(860px, 94vw)", maxHeight: "86vh", display: "flex", flexDirection: "column", gap: "10px" }}
          onClick={(e) => e.stopPropagation()}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "10px" }}>
            <div style={{ display: "flex", flexDirection: "column", gap: "4px", minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                <strong>{historyActionMeta(selectedHistory.action).badge}</strong>
                {isMcp && (
                  <span
                    class="mono"
                    style={{ fontSize: "10px", fontWeight: 700, color: "#e9d5ff", background: "#581c87", padding: "1px 6px", borderRadius: "4px" }}
                  >
                    MCP
                  </span>
                )}
                <span class="mono" style={{ fontSize: "11.5px", color: isMcp ? "#c084fc" : "#60a5fa", fontWeight: 600 }}>
                  {selectedHistory.actor}
                </span>
                {selectedHistory.project && (
                  <span class="mono" style={{ fontSize: "11.5px", color: "#a1a1aa" }}>[{selectedHistory.project}]</span>
                )}
                {oid && (
                  <span class="mono" style={{ fontSize: "11px", color: "#71717a" }}>#{oid.slice(0, 7)}</span>
                )}
              </div>
              <div class="mono" style={{ fontSize: "11px", color: "#71717a" }}>
                {formatTs(selectedHistory.ts)}
              </div>
            </div>
            <button class="ide-icon-btn" onClick={() => setSelectedHistory(null)}>×</button>
          </div>

          <div
            class="mono"
            style={{
              background: "#0f0f11",
              border: "1px solid #27272a",
              borderRadius: "4px",
              padding: "8px 10px",
              fontSize: "12px",
              color: "#e4e4e7",
              wordBreak: "break-word",
            }}
          >
            {selectedHistory.target}
          </div>

          <div style={{ flex: 1, minHeight: "120px", maxHeight: "55vh", overflow: "auto", background: "#0f0f11", border: "1px solid #27272a", borderRadius: "4px", padding: "8px 0" }}>
            {historyDetailLoading ? (
              <div class="mono" style={{ padding: "8px 12px", fontSize: "12px", color: "#a1a1aa" }}>Đang tải chi tiết...</div>
            ) : historyCommitDetail ? (
              <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                <div style={{ padding: "0 12px" }}>
                  <div style={{ fontSize: "13px", fontWeight: 600, color: "#f4f4f5" }}>{historyCommitDetail.subject}</div>
                  {historyCommitDetail.files.length > 0 && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "6px" }}>
                      {historyCommitDetail.files.map((cf) => (
                        <span
                          key={`${cf.status}-${cf.path}`}
                          class="mono"
                          style={{ fontSize: "11px", background: "#18181b", border: "1px solid #27272a", borderRadius: "4px", padding: "2px 6px", color: "#d4d4d8" }}
                        >
                          <span style={{ color: cf.status.startsWith("A") ? "#4ade80" : cf.status.startsWith("D") ? "#f87171" : "#fbbf24", marginRight: "5px" }}>
                            {cf.status}
                          </span>
                          {cf.path}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div class="mono" style={{ fontSize: "12px", lineHeight: "1.5" }}>
                  {diffSplit ? renderSplitDiff(historyCommitDetail.diff) : renderUnifiedDiff(historyCommitDetail.diff)}
                </div>
              </div>
            ) : selectedHistory.detail ? (
              <pre class="mono" style={{ margin: 0, padding: "2px 12px", fontSize: "12px", lineHeight: "1.5", color: "#d4d4d8", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                {selectedHistory.detail}
              </pre>
            ) : historyFileDiff ? (
              <div class="mono" style={{ fontSize: "12px", lineHeight: "1.5" }}>
                {renderUnifiedDiff(historyFileDiff)}
              </div>
            ) : (
              <div class="mono" style={{ padding: "8px 12px", fontSize: "12px", color: "#71717a" }}>
                Không có diff/log chi tiết cho mục này{histProj && !histProj.is_git ? " (project chưa bật Git tracking)." : "."}
              </div>
            )}
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <div>
              {historyCommitDetail && (
                <button class={`ide-icon-btn ${diffSplit ? "active" : ""}`} onClick={() => setDiffSplit((v) => !v)}>
                  {diffSplit ? "1 cột" : "2 cột"}
                </button>
              )}
            </div>
            <div style={{ display: "flex", gap: "6px" }}>
              {histProj && (
                <button
                  class="ide-icon-btn"
                  onClick={() => {
                    setSelectedHistory(null);
                    void openProject(histProj);
                  }}
                >
                  Mở project
                </button>
              )}
              {canOpenFile && histProj && (
                <button
                  class="ide-icon-btn primary"
                  onClick={() => {
                    const f = selectedHistory.target;
                    setSelectedHistory(null);
                    void (async () => {
                      await openProject(histProj);
                      await openFile(f, histProj);
                    })();
                  }}
                >
                  Mở tệp
                </button>
              )}
              <button class="ide-icon-btn" onClick={() => setSelectedHistory(null)}>Đóng</button>
            </div>
          </div>
        </div>
      </div>
    );
  })() : null;

  if (!selectedProject) {
    return (
      <div class="ide-picker">
        <div class="ide-topbar" style={{ padding: "0 12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "12px" }}>
            <strong>MeiGit</strong>
            <span class="mono" style={{ color: "#71717a" }}>
              {myActor} · {profile.user}@{profile.host}
            </span>
            <div style={{ display: "flex", gap: "4px", marginLeft: "8px" }}>
              <button
                class={`ide-icon-btn ${homeTab === "workspace" ? "active" : ""}`}
                onClick={() => setHomeTab("workspace")}
              >
                Workspace
              </button>
              <button
                class={`ide-icon-btn ${homeTab === "members" ? "active" : ""}`}
                onClick={() => { setHomeTab("members"); void refreshMembers(); }}
              >
                Members ({uniqueMembers.length})
              </button>
              <button
                class={`ide-icon-btn ${homeTab === "history" ? "active" : ""}`}
                onClick={() => { setHomeTab("history"); void refreshHistory(); }}
              >
                History ({historyAll.length})
              </button>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <span class="live-pill" title="Tự động đồng bộ mỗi vài giây">
              <span class="live-dot" />
              Live
            </span>
            <button class="ide-icon-btn" onClick={() => setShowMcpModal(true)}>MCP</button>
            <button class="ide-icon-btn" onClick={() => { void onRefreshProjects(false); void refreshProcesses(); void refreshMembers(); void refreshHistory(); }}>
              <IconSync size={12} /> Làm mới
            </button>
            <button class="ide-icon-btn" onClick={onDisconnect}>Đổi VPS</button>
          </div>
        </div>

        <div class="ide-picker-list" style={{ maxWidth: "980px" }}>
          {homeTab === "history" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                  {(
                    [
                      ["all", "Tất cả"],
                      ["mcp", "MCP"],
                      ["add", "Đã thêm"],
                      ["save", "Đã sửa"],
                      ["delete", "Đã xóa"],
                      ["backup", "Backup"],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      class={`ide-icon-btn ${historyFilter === key ? "active" : ""}`}
                      onClick={() => setHistoryFilter(key)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <button class="ide-icon-btn" onClick={() => void refreshHistory()}>
                  <IconSync size={11} /> Tải lại
                </button>
              </div>

              {filteredHistory.length === 0 ? (
                <div style={{ color: "#71717a", padding: "12px 0" }}>Chưa có lịch sử.</div>
              ) : (
                <div style={{ background: "#18181b", border: "1px solid #26262c", borderRadius: "8px", overflow: "hidden" }}>
                  {filteredHistory.map((h, idx) => {
                    const isMcp = isMcpEntry(h);
                    const { color, badge } = historyActionMeta(h.action);
                    return (
                      <button
                        key={`${h.ts}-${idx}`}
                        class="mono ide-picker-row"
                        onClick={() => void openHistoryEntry(h)}
                        style={{
                          gap: "12px",
                          padding: "9px 14px",
                          borderBottom: "1px solid #222228",
                          background: selectedHistory === h ? "#22222d" : undefined,
                          fontSize: "11.5px",
                          cursor: "pointer",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: 0, flex: 1 }}>
                          <span style={{ color, fontWeight: 600, minWidth: "58px" }}>{badge}</span>
                          {isMcp && (
                            <span
                              style={{
                                fontSize: "9.5px",
                                fontWeight: 700,
                                color: "#e9d5ff",
                                background: "#581c87",
                                padding: "1px 5px",
                                borderRadius: "4px",
                                letterSpacing: "0.03em",
                              }}
                            >
                              MCP
                            </span>
                          )}
                          <span style={{ color: isMcp ? "#c084fc" : "#60a5fa", fontWeight: 600, whiteSpace: "nowrap" }}>{h.actor}</span>
                          {h.project && (
                            <span style={{ color: "#71717a", whiteSpace: "nowrap" }}>[{h.project}]</span>
                          )}
                          <span style={{ color: "#e4e4e7", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={h.target}>
                            {h.target}
                          </span>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexShrink: 0 }}>
                          <span style={{ color: "#71717a", whiteSpace: "nowrap" }}>
                            {formatTs(h.ts)}
                          </span>
                          <span style={{ color: "#52525b", fontSize: "11px" }}>›</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          ) : homeTab === "members" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
              <div>
                <div style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#71717a", marginBottom: "8px" }}>
                  Thành viên đã truy cập ({uniqueMembers.length})
                </div>
                {uniqueMembers.length === 0 ? (
                  <div style={{ color: "#71717a", padding: "10px 0" }}>Chưa có dữ liệu đăng nhập.</div>
                ) : (
                  <div style={{ background: "#18181b", border: "1px solid #26262c", borderRadius: "8px", overflow: "hidden" }}>
                    {uniqueMembers.map((m) => (
                      <div
                        key={`${m.actor}-${m.ssh_user}`}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          padding: "10px 14px",
                          borderBottom: "1px solid #222228",
                          gap: "12px",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <span style={{ width: "8px", height: "8px", borderRadius: "50%", background: "#3b82f6", display: "inline-block" }} />
                          <strong style={{ fontSize: "13px" }}>{m.actor}</strong>
                          <span class="mono" style={{ color: "#71717a", fontSize: "11.5px" }}>{m.ssh_user} · {m.os}</span>
                        </div>
                        <div class="mono" style={{ fontSize: "11px", color: "#a1a1aa" }}>
                          {m.count} lần · {m.last_ts.replace("T", " ").replace("Z", "")}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <div style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#71717a", marginBottom: "8px" }}>
                  Lịch sử truy cập VPS ({memberLogins.length})
                </div>
                {memberLogins.length === 0 ? (
                  <div style={{ color: "#71717a", padding: "10px 0" }}>Trống.</div>
                ) : (
                  <div style={{ background: "#18181b", border: "1px solid #26262c", borderRadius: "8px", overflow: "hidden" }}>
                    {memberLogins.map((l, idx) => (
                      <div
                        key={`${l.ts}-${idx}`}
                        class="mono"
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          padding: "8px 14px",
                          borderBottom: "1px solid #222228",
                          fontSize: "11.5px",
                          gap: "12px",
                        }}
                      >
                        <span>
                          <span style={{ color: "#60a5fa", fontWeight: 600 }}>{l.actor}</span>{" "}
                          <span style={{ color: "#71717a" }}>({l.ssh_user} · {l.os})</span>
                        </span>
                        <span style={{ color: "#a1a1aa" }}>{l.ts.replace("T", " ").replace("Z", "")}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
          <>
          <div style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#71717a", marginBottom: "8px" }}>
            Thư mục trên VPS ({projects.length})
          </div>
          {projects.length === 0 ? (
            <div style={{ color: "#71717a", padding: "12px 0" }}>Trống ({profile.root_dir})</div>
          ) : (
            projects.map((p) => {
              const running = processes.filter(
                (pr) => pr.cwd === p.path || pr.cwd.startsWith(`${p.path}/`) || pr.cmd.includes(p.path)
              );
              return (
                <div key={p.path} class="ide-picker-row" style={{ gap: "10px" }}>
                  <button
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "10px",
                      flex: 1,
                      minWidth: 0,
                      background: "transparent",
                      border: "none",
                      color: "inherit",
                      textAlign: "left",
                      padding: 0,
                    }}
                    onClick={() => void openProject(p)}
                  >
                    <IconFolder size={14} />
                    <span>{p.name}</span>
                    {running.length > 0 && (
                      <span class="mono" style={{ fontSize: "10.5px", color: "#4ade80" }}>
                        ● Running ({running[0].pid})
                      </span>
                    )}
                    <span class="mono" style={{ color: "#71717a", marginLeft: "auto", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {p.path}
                    </span>
                  </button>
                  {running.length > 0 ? (
                    <button
                      class="ide-icon-btn"
                      style={{ color: "#f87171", borderColor: "#3f2020" }}
                      onClick={() => void stopProcess(running[0].pid)}
                    >
                      Stop
                    </button>
                  ) : p.runnable ? (
                    <button
                      class="ide-icon-btn"
                      style={{ color: "#4ade80", borderColor: "#1f3a2a" }}
                      title={p.start_hint || undefined}
                      onClick={() => void startProject(p)}
                    >
                      Start
                    </button>
                  ) : (
                    <span class="mono" style={{ fontSize: "10.5px", color: "#52525b", padding: "0 8px" }}>
                      static
                    </span>
                  )}
                </div>
              );
            })
          )}

          <ServerMonitorPanel
            profile={profile}
            processes={processes}
            onRefreshProcesses={refreshProcesses}
            onStopProcess={stopProcess}
          />
          </>
          )}
        </div>

        {historyModalNode}

        {showMcpModal && (
          <div class="ide-modal-backdrop" onClick={() => setShowMcpModal(false)}>
            <div class="ide-modal" onClick={(e) => e.stopPropagation()}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>MCP (meigit-mcp)</strong>
                <button class="ide-icon-btn" onClick={() => setShowMcpModal(false)}>×</button>
              </div>
              <pre class="mono" style={{ background: "#0f0f11", padding: "10px", borderRadius: "4px", border: "1px solid #27272a", margin: 0, overflow: "auto" }}>
                {MCP_CONFIG_SNIPPET}
              </pre>
              <button class="ide-icon-btn primary" style={{ alignSelf: "flex-end" }} onClick={() => { navigator.clipboard?.writeText(MCP_CONFIG_SNIPPET); showToast("Đã chép MCP JSON"); }}>
                Chép JSON
              </button>
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div class="ide-root">
      {/* Top Bar */}
      <div class="ide-topbar">
        <div class="ide-tabs">
          <button class="ide-tab" style={{ color: "#e4e4e7", fontWeight: 600 }} onClick={() => setSelectedProject(null)}>
            {selectedProject.name}
          </button>
          {diffView && (
            <button class="ide-tab active" onClick={() => setDiffView(null)}>
              <span>diff: {diffView.path.split("/").pop()}</span>
              <span class="ide-tab-close" onClick={(e) => { e.stopPropagation(); setDiffView(null); }}>×</span>
            </button>
          )}
          {tabs.map((t) => {
            const dirty = t.content !== t.saved;
            const label = t.path.split("/").pop() || t.path;
            return (
              <button
                key={t.path}
                class={`ide-tab ${!diffView && t.path === activePath ? "active" : ""}`}
                onClick={() => { setDiffView(null); setActivePath(t.path); }}
                title={t.path}
              >
                <span class="ide-file-dot" style={{ background: fileDotColor(label) }} />
                <span>{label}{dirty ? " •" : ""}</span>
                <span class="ide-tab-close" onClick={(e) => { e.stopPropagation(); closeTab(t.path); }}>×</span>
              </button>
            );
          })}
        </div>

        <div class="ide-topbar-actions">
          <span class="live-pill" title="Tự động đồng bộ & tải lại tệp mới">
            <span class="live-dot" />
            Live
          </span>
          {branchesInfo.current && (
            <button
              class="ide-icon-btn mono"
              style={{ color: "#60a5fa", fontSize: "11px" }}
              onClick={() => setSideMode("changes")}
              title="Nhánh hiện tại"
            >
              ⎇ {branchesInfo.current}
            </button>
          )}
          <button class="ide-icon-btn" onClick={() => { setShowQuickOpen(true); setQuickQuery(""); }} title="Mở nhanh (Ctrl+P)">
            Ctrl+P
          </button>
          {activeTab && !diffView && (
            <button class={`ide-icon-btn ${isDirty ? "primary" : ""}`} disabled={!isDirty || loading} onClick={() => void saveActiveFile(false)}>
              Lưu
            </button>
          )}
          <button class="ide-icon-btn" onClick={() => setShowEnvModal(true)}>Env</button>
          <button class="ide-icon-btn" onClick={() => setShowRulesModal(true)}>Rules</button>
          <button
            class="ide-icon-btn"
            style={{ color: "#4ade80" }}
            disabled={loading}
            onClick={() => void handleSyncAndRunClient()}
            title="Sync code từ VPS về máy & chạy runClient bằng GPU local"
          >
            Run Client
          </button>
          <button class="ide-icon-btn" disabled={loading} onClick={() => void createBackup()}>Backup</button>
          <button class={`ide-icon-btn ${showTerminal ? "active" : ""}`} onClick={() => { setShowTerminal((v) => !v); window.setTimeout(() => termInputRef.current?.focus(), 30); }}>
            Terminal
          </button>
          <button class="ide-icon-btn" onClick={() => setShowMcpModal(true)}>MCP</button>
          <button class="ide-icon-btn" onClick={onDisconnect}>Đổi VPS</button>
        </div>
      </div>

      {/* Main Split Body */}
      <div class="ide-body" style={{ gridTemplateColumns: `${sidebarW}px 4px 1fr` }}>
        {/* Left Sidebar */}
        <aside class="ide-sidebar">
          <div class="ide-sidebar-head" style={{ gap: "2px", padding: "5px" }}>
            {(["files", "find", "changes", "activity", "backups", "issues"] as SideMode[]).map((m) => (
              <button
                key={m}
                class={`ide-icon-btn ${sideMode === m ? "active" : ""}`}
                style={{ flex: 1, justifyContent: "center", padding: "0 2px", fontSize: "10px" }}
                onClick={() => setSideMode(m)}
              >
                {m === "files"
                  ? "Files"
                  : m === "find"
                  ? "Find"
                  : m === "changes"
                  ? `Git${statusFiles.length ? `(${statusFiles.length})` : ""}`
                  : m === "activity"
                  ? "Log"
                  : m === "backups"
                  ? `Bk${backups.length ? `(${backups.length})` : ""}`
                  : `Task${issues.filter((i) => i.status !== "done").length ? `(${issues.filter((i) => i.status !== "done").length})` : ""}`}
              </button>
            ))}
          </div>

          {sideMode === "files" && (
            <>
              <div style={{ display: "flex", borderBottom: "1px solid #27272a", alignItems: "center" }}>
                <input
                  class="ide-sidebar-search"
                  style={{ borderBottom: "none", flex: 1 }}
                  placeholder="Lọc tệp..."
                  value={fileQuery}
                  onInput={(e) => setFileQuery((e.currentTarget as HTMLInputElement).value)}
                />
                <button class="ide-icon-btn" style={{ height: "24px", padding: "0 5px" }} onClick={() => setShowNewFile((v) => !v)} title="Tệp mới">+</button>
                <button class="ide-icon-btn" style={{ height: "24px", padding: "0 5px" }} onClick={() => void ctxCreateFolder("")} title="Thư mục mới">D+</button>
                <button class="ide-icon-btn" style={{ height: "24px", padding: "0 5px" }} onClick={() => void refreshAll(selectedProject)} title="Làm mới">
                  <IconSync size={11} />
                </button>
              </div>
              {showNewFile && (
                <div style={{ display: "flex", borderBottom: "1px solid #27272a", padding: "4px 6px", gap: "4px" }}>
                  <input
                    class="ide-sidebar-search"
                    style={{ border: "1px solid #3f3f46", borderRadius: "3px", padding: "4px 6px" }}
                    autoFocus
                    placeholder="dir/file.txt"
                    value={newFileName}
                    onInput={(e) => setNewFileName((e.currentTarget as HTMLInputElement).value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleCreateFile();
                      if (e.key === "Escape") setShowNewFile(false);
                    }}
                  />
                  <button class="ide-icon-btn primary" onClick={() => void handleCreateFile()}>Tạo</button>
                </div>
              )}
              <div class="ide-tree">
                {treeNodes.length === 0 ? (
                  <div style={{ padding: "10px", fontSize: "12px", color: "#71717a" }}>{loading ? "Đang tải..." : "Không có tệp"}</div>
                ) : (
                  renderTree(treeNodes, 0)
                )}
              </div>
            </>
          )}

          {sideMode === "find" && (
            <>
              <div style={{ display: "flex", borderBottom: "1px solid #27272a", padding: "6px", gap: "4px" }}>
                <input
                  class="ide-sidebar-search"
                  style={{ border: "1px solid #3f3f46", borderRadius: "3px", padding: "4px 6px" }}
                  autoFocus
                  placeholder="Tìm chữ (Enter)..."
                  value={searchQuery}
                  onInput={(e) => setSearchQuery((e.currentTarget as HTMLInputElement).value)}
                  onKeyDown={(e) => { if (e.key === "Enter") void runSearch(); }}
                />
                <button class="ide-icon-btn primary" disabled={loading} onClick={() => void runSearch()}>Tìm</button>
              </div>
              <div class="ide-tree">
                {searchHits.length === 0 ? (
                  <div style={{ padding: "10px", fontSize: "12px", color: "#71717a" }}>Không có kết quả</div>
                ) : (
                  searchHits.map((h, i) => (
                    <button
                      key={`${h.path}-${h.line}-${i}`}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        width: "100%",
                        textAlign: "left",
                        background: "transparent",
                        border: "none",
                        borderBottom: "1px solid #232327",
                        padding: "6px 8px",
                        gap: "2px",
                      }}
                      class="ide-picker-row"
                      onClick={() => void openFile(h.path)}
                    >
                      <span class="mono" style={{ fontSize: "11px", color: "#60a5fa" }}>{h.path}:{h.line}</span>
                      <span class="mono" style={{ fontSize: "11px", color: "#a1a1aa", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", width: "100%" }}>{h.text}</span>
                    </button>
                  ))
                )}
              </div>
            </>
          )}

          {sideMode === "changes" && (
            <>
              <div class="ide-sidebar-head">
                <span>Source Control ({statusFiles.length})</span>
                <button class="ide-icon-btn" style={{ height: "20px", padding: "0 5px" }} onClick={() => void refreshAll(selectedProject)}>
                  <IconSync size={11} />
                </button>
              </div>
              {!selectedProject.is_git ? (
                <div style={{ padding: "10px", display: "flex", flexDirection: "column", gap: "8px" }}>
                  <div style={{ fontSize: "12px", color: "#a1a1aa" }}>Chưa bật Git tracking cho project này.</div>
                  <button class="ide-icon-btn primary" disabled={loading} onClick={() => void handleGitInit()}>
                    Bật Git Tracking
                  </button>
                </div>
              ) : (
                <div style={{ display: "flex", borderBottom: "1px solid #27272a", padding: "6px", gap: "4px" }}>
                  <input
                    class="ide-sidebar-search"
                    style={{ border: "1px solid #3f3f46", borderRadius: "3px", padding: "4px 6px" }}
                    placeholder="Commit message..."
                    value={commitMsg}
                    onInput={(e) => setCommitMsg((e.currentTarget as HTMLInputElement).value)}
                    onKeyDown={(e) => { if (e.key === "Enter") void handleCommitAll(); }}
                  />
                  <button class="ide-icon-btn primary" disabled={loading || !commitMsg.trim()} onClick={() => void handleCommitAll()}>
                    Commit
                  </button>
                </div>
              )}
              <div class="ide-tree">
                {statusFiles.length === 0 ? (
                  <div style={{ padding: "10px", fontSize: "12px", color: "#71717a" }}>Không có thay đổi</div>
                ) : (
                  statusFiles.map((s) => (
                    <div
                      key={`${s.code}-${s.path}`}
                      class={`ide-tree-row ${diffView?.path === s.path ? "active" : ""}`}
                      style={{ paddingLeft: "8px", justifyContent: "space-between", cursor: "pointer" }}
                      onClick={() => void openDiff(s.path)}
                    >
                      <span class="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", fontSize: "12px" }} title={s.path}>{s.path}</span>
                      <span class="mono" style={{ fontSize: "11px", color: s.code.includes("?") ? "#4ade80" : s.code.includes("D") ? "#f87171" : "#fbbf24", flexShrink: 0 }}>{s.code}</span>
                    </div>
                  ))
                )}

                {selectedProject.is_git && (
                  <>
                    {/* Branches */}
                    <div style={{ padding: "8px 8px 4px", fontSize: "10.5px", textTransform: "uppercase", color: "#a1a1aa", borderTop: "1px solid #27272a", marginTop: "6px" }}>
                      Branches ({branchesInfo.branches.length})
                    </div>
                    <div style={{ display: "flex", padding: "0 6px 6px", gap: "4px" }}>
                      <input
                        class="ide-sidebar-search"
                        style={{ flex: 1, border: "1px solid #3f3f46", borderRadius: "3px", padding: "3px 6px", fontSize: "11px" }}
                        placeholder="nhánh mới..."
                        value={newBranchName}
                        onInput={(e) => setNewBranchName((e.currentTarget as HTMLInputElement).value)}
                      />
                      <button
                        class="ide-icon-btn"
                        style={{ height: "22px", fontSize: "10.5px" }}
                        onClick={async () => {
                          if (!newBranchName.trim()) return;
                          try {
                            await bridge.sshGitCreateBranch(profile, selectedProject.path, newBranchName.trim());
                            setNewBranchName("");
                            await refreshAll(selectedProject);
                            showToast("Đã tạo nhánh");
                          } catch (err) { showToast(String(err)); }
                        }}
                      >
                        +
                      </button>
                    </div>
                    {branchesInfo.branches.map((br) => (
                      <div key={br} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "3px 8px", gap: "4px" }}>
                        <button
                          class="ide-icon-btn mono"
                          style={{
                            flex: 1,
                            justifyContent: "flex-start",
                            height: "21px",
                            fontSize: "11px",
                            color: br === branchesInfo.current ? "#4ade80" : "#d4d4d8",
                          }}
                          onClick={async () => {
                            if (br === branchesInfo.current) return;
                            try {
                              await bridge.sshGitCheckoutBranch(profile, selectedProject.path, br);
                              await refreshAll(selectedProject);
                              showToast(`→ ${br}`);
                            } catch (err) { showToast(String(err)); }
                          }}
                        >
                          {br === branchesInfo.current ? `● ${br}` : br}
                        </button>
                        {br !== branchesInfo.current && (
                          <>
                            <button
                              class="ide-icon-btn"
                              style={{ height: "20px", fontSize: "10px", padding: "0 4px" }}
                              onClick={async () => {
                                if (!window.confirm(`Merge '${br}' vào '${branchesInfo.current}'?`)) return;
                                try {
                                  await bridge.sshGitMergeBranch(profile, selectedProject.path, br);
                                  await refreshAll(selectedProject);
                                  showToast(`Merged ${br}`);
                                } catch (err) { showToast(String(err)); }
                              }}
                            >
                              Merge
                            </button>
                            <button
                              class="ide-icon-btn"
                              style={{ height: "20px", fontSize: "10px", padding: "0 4px", color: "#f87171" }}
                              onClick={async () => {
                                if (!window.confirm(`Xóa nhánh '${br}'?`)) return;
                                try {
                                  await bridge.sshGitDeleteBranch(profile, selectedProject.path, br);
                                  await refreshAll(selectedProject);
                                } catch (err) { showToast(String(err)); }
                              }}
                            >
                              ×
                            </button>
                          </>
                        )}
                      </div>
                    ))}

                    {/* Stash */}
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 8px 4px", fontSize: "10.5px", textTransform: "uppercase", color: "#a1a1aa", borderTop: "1px solid #27272a", marginTop: "6px" }}>
                      <span>Stash ({stashes.length})</span>
                      <button
                        class="ide-icon-btn"
                        style={{ height: "19px", fontSize: "10px", padding: "0 5px" }}
                        onClick={async () => {
                          try {
                            await bridge.sshGitStashSave(profile, selectedProject.path, "");
                            await refreshAll(selectedProject);
                            showToast("Đã stash");
                          } catch (err) { showToast(String(err)); }
                        }}
                      >
                        + Lưu tạm
                      </button>
                    </div>
                    {stashes.map((sh) => (
                      <div key={sh.index} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "3px 8px", gap: "4px" }}>
                        <span class="mono" style={{ fontSize: "10.5px", color: "#a1a1aa", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{sh.message}</span>
                        <button
                          class="ide-icon-btn"
                          style={{ height: "19px", fontSize: "10px", padding: "0 5px" }}
                          onClick={async () => {
                            try {
                              await bridge.sshGitStashPop(profile, selectedProject.path, sh.index);
                              await refreshAll(selectedProject);
                              showToast("Đã pop stash");
                            } catch (err) { showToast(String(err)); }
                          }}
                        >
                          Pop
                        </button>
                      </div>
                    ))}

                    {/* Tags / Releases */}
                    <div style={{ padding: "8px 8px 4px", fontSize: "10.5px", textTransform: "uppercase", color: "#a1a1aa", borderTop: "1px solid #27272a", marginTop: "6px" }}>
                      Releases ({tags.length})
                    </div>
                    <div style={{ display: "flex", padding: "0 6px 6px", gap: "4px" }}>
                      <input
                        class="ide-sidebar-search"
                        style={{ flex: 1, border: "1px solid #3f3f46", borderRadius: "3px", padding: "3px 6px", fontSize: "11px" }}
                        placeholder="v1.0.0"
                        value={newTagName}
                        onInput={(e) => setNewTagName((e.currentTarget as HTMLInputElement).value)}
                      />
                      <button
                        class="ide-icon-btn"
                        style={{ height: "22px", fontSize: "10.5px" }}
                        onClick={async () => {
                          if (!newTagName.trim()) return;
                          try {
                            const arc = await bridge.sshGitCreateRelease(profile, selectedProject.path, newTagName.trim(), "");
                            setNewTagName("");
                            await refreshAll(selectedProject);
                            showToast(`Release + ${arc}`);
                          } catch (err) { showToast(String(err)); }
                        }}
                      >
                        Tag
                      </button>
                    </div>
                    {tags.slice(0, 10).map((tg) => (
                      <div key={tg.name} class="mono" style={{ display: "flex", justifyContent: "space-between", padding: "2px 8px", fontSize: "10.5px", color: "#d4d4d8" }}>
                        <span style={{ color: "#fbbf24" }}>{tg.name}</span>
                        <span style={{ color: "#71717a" }}>{tg.date}</span>
                      </div>
                    ))}
                  </>
                )}
              </div>
            </>
          )}

          {sideMode === "backups" && (
            <>
              <div style={{ display: "flex", borderBottom: "1px solid #27272a", padding: "6px", gap: "4px" }}>
                <input
                  class="ide-sidebar-search"
                  style={{ border: "1px solid #3f3f46", borderRadius: "3px", padding: "4px 6px" }}
                  placeholder="Tên backup..."
                  value={backupLabel}
                  onInput={(e) => setBackupLabel((e.currentTarget as HTMLInputElement).value)}
                  onKeyDown={(e) => { if (e.key === "Enter") void createBackup(); }}
                />
                <button class="ide-icon-btn primary" disabled={loading} onClick={() => void createBackup()}>Tạo</button>
              </div>
              <div class="ide-tree">
                {backups.length === 0 ? (
                  <div style={{ padding: "10px", fontSize: "12px", color: "#71717a" }}>Chưa có backup</div>
                ) : (
                  backups.map((b) => (
                    <div key={b.name} style={{ padding: "7px 8px", borderBottom: "1px solid #232327", display: "flex", flexDirection: "column", gap: "4px" }}>
                      <div class="mono" style={{ fontSize: "11.5px", color: "#e4e4e7" }}>{b.name}</div>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "4px" }}>
                        <span class="mono" style={{ fontSize: "10px", color: "#71717a" }}>{formatBytes(b.size_bytes)} · {b.modified}</span>
                        <div style={{ display: "flex", gap: "3px" }}>
                          <button class="ide-icon-btn" style={{ height: "20px", fontSize: "10.5px", padding: "0 5px" }} onClick={() => void toggleBackupFiles(b.name)}>
                            {expandedBackup?.name === b.name ? "Ẩn" : "Tệp"}
                          </button>
                          <button class="ide-icon-btn" style={{ height: "20px", fontSize: "10.5px", padding: "0 5px" }} disabled={loading} onClick={() => void restoreBackup(b.name)}>
                            All
                          </button>
                        </div>
                      </div>
                      {expandedBackup?.name === b.name && (
                        <div style={{ maxHeight: "180px", overflowY: "auto", borderTop: "1px solid #27272a", marginTop: "4px", paddingTop: "4px" }}>
                          {expandedBackup.files.map((fp) => (
                            <div key={fp} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "2px 0", gap: "4px" }}>
                              <span class="mono" style={{ fontSize: "10.5px", color: "#a1a1aa", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{fp}</span>
                              <button class="ide-icon-btn" style={{ height: "18px", fontSize: "10px", padding: "0 4px" }} onClick={() => void restoreSingleBackupFile(b.name, fp)}>
                                Khôi phục
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))
                )}

              </div>
            </>
          )}

          {sideMode === "activity" && (
            <>
              <div class="ide-sidebar-head">
                <span>{fileHistoryFilter ? "File History" : `Commits (${richCommits.length})`}</span>
                <div style={{ display: "flex", gap: "2px" }}>
                  {fileHistoryFilter && (
                    <button
                      class="ide-icon-btn"
                      style={{ height: "20px", fontSize: "10px", padding: "0 5px" }}
                      onClick={() => {
                        setFileHistoryFilter(null);
                        void refreshAll(selectedProject);
                      }}
                    >
                      Tất cả
                    </button>
                  )}
                  <button class="ide-icon-btn" style={{ height: "20px", padding: "0 5px" }} onClick={() => void refreshAll(selectedProject)}>
                    <IconSync size={11} />
                  </button>
                </div>
              </div>
              {fileHistoryFilter && (
                <div class="mono" style={{ padding: "4px 8px", fontSize: "10.5px", color: "#60a5fa", borderBottom: "1px solid #27272a", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {fileHistoryFilter}
                </div>
              )}
              {!selectedProject.is_git ? (
                <div style={{ padding: "10px", display: "flex", flexDirection: "column", gap: "8px" }}>
                  <div style={{ fontSize: "12px", color: "#a1a1aa" }}>Chưa có lịch sử Git trên project này.</div>
                  <button class="ide-icon-btn primary" disabled={loading} onClick={() => void handleGitInit()}>
                    Bật Git Tracking
                  </button>
                </div>
              ) : (
                <div class="ide-tree">
                  {richCommits.length === 0 ? (
                    <div style={{ padding: "10px", fontSize: "12px", color: "#71717a" }}>Chưa có commit</div>
                  ) : (
                    richCommits.map((c) => (
                      <button
                        key={c.oid}
                        class={`ide-picker-row ${commitDetail?.oid === c.oid ? "active" : ""}`}
                        style={{
                          flexDirection: "column",
                          alignItems: "stretch",
                          gap: "3px",
                          padding: "8px",
                          background: commitDetail?.oid === c.oid ? "#1e3a5f" : "transparent",
                        }}
                        onClick={() => void openCommitDetail(c.oid)}
                      >
                        <div style={{ fontSize: "12px", color: "#f4f4f5", fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {c.subject}
                        </div>
                        <div class="mono" style={{ display: "flex", justifyContent: "space-between", fontSize: "10.5px", gap: "6px" }}>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: "5px", color: c.subject.startsWith("[MCP]") || c.author.toLowerCase().includes("mcp") ? "#c084fc" : "#60a5fa", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {(c.subject.startsWith("[MCP]") || c.author.toLowerCase().includes("mcp")) && (
                              <span style={{ fontSize: "9px", fontWeight: 700, color: "#e9d5ff", background: "#581c87", padding: "0 4px", borderRadius: "3px" }}>
                                MCP
                              </span>
                            )}
                            {c.author}
                          </span>
                          <span style={{ color: "#71717a", whiteSpace: "nowrap" }}>{c.short_oid}</span>
                        </div>
                        <div class="mono" style={{ display: "flex", justifyContent: "space-between", fontSize: "10px", color: "#71717a" }}>
                          <span>{c.date.slice(0, 16)}</span>
                          <span>
                            {c.files_changed}f{" "}
                            <span style={{ color: "#4ade80" }}>+{c.insertions}</span>{" "}
                            <span style={{ color: "#f87171" }}>−{c.deletions}</span>
                          </span>
                        </div>
                      </button>
                    ))
                  )}
                </div>
              )}
            </>
          )}
          {sideMode === "issues" && (
            <IssuesSidebar
              profile={profile}
              projectPath={selectedProject.path}
              issues={issues}
              onReload={async () => {
                const list = await bridge.sshIssuesList(profile, selectedProject.path).catch(() => []);
                setIssues(list);
              }}
              showToast={showToast}
            />
          )}
        </aside>

        {/* Vertical Resizer */}
        <div class="ide-resizer-v" onMouseDown={startResizeSidebar} />

        {/* Center Editor / Diff + Bottom Multi-tab Terminal */}
        <main class="ide-main">
          {!diffView && !commitDetail && activeTab && (
            <div class="ide-breadcrumb">
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <span>{activeTab.path.split("/").join(" / ")}</span>
                {rules.locked_paths.some((lp) => activeTab.path === lp || activeTab.path.startsWith(`${lp}/`)) && (
                  <span style={{ color: "#f87171", fontSize: "10.5px" }}>Locked</span>
                )}
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                {othersOnActiveFile.length > 0 && (
                  <span class="ide-presence-pill">
                    {othersOnActiveFile.map((o) => o.actor).join(", ")} đang mở
                  </span>
                )}
                {selectedProject.is_git && (
                  <button
                    class={`ide-icon-btn ${showBlame ? "active" : ""}`}
                    style={{ height: "20px", fontSize: "10.5px" }}
                    onClick={() => void toggleBlame()}
                  >
                    Blame
                  </button>
                )}
              </span>
            </div>
          )}

          <div class="ide-editor-wrap">
            {commitDetail ? (
              <div style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0, overflow: "hidden" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "12px", padding: "10px 14px", borderBottom: "1px solid #27272a", background: "#18181b" }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: "14px", fontWeight: 600, color: "#fff" }}>{commitDetail.subject}</div>
                    {commitDetail.body && (
                      <div style={{ fontSize: "12px", color: "#a1a1aa", marginTop: "4px", whiteSpace: "pre-wrap" }}>{commitDetail.body}</div>
                    )}
                    <div class="mono" style={{ fontSize: "11px", color: "#71717a", marginTop: "4px" }}>
                      <span style={{ color: "#60a5fa", fontWeight: 600 }}>{commitDetail.author}</span> · {commitDetail.date} · {commitDetail.short_oid}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "4px", flexShrink: 0 }}>
                    <button class={`ide-icon-btn ${diffSplit ? "active" : ""}`} onClick={() => setDiffSplit((v) => !v)}>
                      {diffSplit ? "1 cột" : "2 cột"}
                    </button>
                    <button class="ide-icon-btn" style={{ color: "#f87171", borderColor: "#3f2020" }} disabled={loading} onClick={() => void handleRevertCommit(commitDetail.oid)}>
                      Revert
                    </button>
                    <button class="ide-icon-btn" onClick={() => setCommitDetail(null)}>Đóng</button>
                  </div>
                </div>
                {commitDetail.files.length > 0 && (
                  <div style={{ maxHeight: "140px", overflowY: "auto", borderBottom: "1px solid #27272a", background: "#141416", padding: "4px 14px" }}>
                    {commitDetail.files.map((cf) => (
                      <div key={`${cf.status}-${cf.path}`} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "3px 0", gap: "8px" }}>
                        <span class="mono" style={{ fontSize: "11.5px", color: "#d4d4d8", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          <span style={{ color: cf.status.startsWith("A") ? "#4ade80" : cf.status.startsWith("D") ? "#f87171" : "#fbbf24", marginRight: "8px" }}>{cf.status}</span>
                          {cf.path}
                        </span>
                        <div style={{ display: "flex", gap: "4px", flexShrink: 0 }}>
                          <button class="ide-icon-btn" style={{ height: "20px", fontSize: "10.5px" }} onClick={() => void openFile(cf.path)}>Mở</button>
                          <button class="ide-icon-btn" style={{ height: "20px", fontSize: "10.5px" }} onClick={() => void handleRestoreFileAt(commitDetail.oid, cf.path)}>Khôi phục</button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
                <div class="mono" style={{ flex: 1, overflow: "auto", padding: "6px 0", fontSize: "12.5px", lineHeight: "1.5" }}>
                  {diffSplit ? renderSplitDiff(commitDetail.diff) : renderUnifiedDiff(commitDetail.diff)}
                </div>
                <div style={{ borderTop: "1px solid #27272a", background: "#18181b", padding: "8px 14px", display: "flex", flexDirection: "column", gap: "6px", maxHeight: "160px", overflowY: "auto" }}>
                  <div style={{ fontSize: "10.5px", textTransform: "uppercase", color: "#a1a1aa" }}>
                    Review Comments ({commitComments.length})
                  </div>
                  {commitComments.map((cc, i) => (
                    <div key={i} class="mono" style={{ fontSize: "11.5px", color: "#e4e4e7" }}>
                      <span style={{ color: "#60a5fa", fontWeight: 600 }}>{cc.author}</span>{" "}
                      <span style={{ color: "#71717a", fontSize: "10px" }}>{cc.ts.replace("T", " ").replace("Z", "")}</span>
                      <div>{cc.body}</div>
                    </div>
                  ))}
                  <div style={{ display: "flex", gap: "6px" }}>
                    <input
                      class="input mono"
                      style={{ flex: 1, fontSize: "12px", padding: "4px 8px" }}
                      placeholder="Thêm bình luận review..."
                      value={newCommitComment}
                      onInput={(e) => setNewCommitComment((e.currentTarget as HTMLInputElement).value)}
                      onKeyDown={(e) => { if (e.key === "Enter") void addCommitComment(); }}
                    />
                    <button class="ide-icon-btn primary" onClick={() => void addCommitComment()}>Gửi</button>
                  </div>
                </div>
              </div>
            ) : diffView ? (
              <div style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0, overflow: "hidden" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "6px 12px", borderBottom: "1px solid #27272a", background: "#18181b", fontSize: "12px" }}>
                  <span class="mono">{diffView.path}</span>
                  <div style={{ display: "flex", gap: "4px" }}>
                    <button class={`ide-icon-btn ${diffSplit ? "active" : ""}`} onClick={() => setDiffSplit((v) => !v)}>
                      {diffSplit ? "1 cột" : "2 cột"}
                    </button>
                    <button class="ide-icon-btn" onClick={() => void openFile(diffView.path)}>Mở sửa</button>
                    <button class="ide-icon-btn" onClick={() => setDiffView(null)}>Đóng</button>
                  </div>
                </div>
                <div class="mono" style={{ flex: 1, overflow: "auto", padding: "6px 0", fontSize: "12.5px", lineHeight: "1.5" }}>
                  {diffSplit ? renderSplitDiff(diffView.text) : renderUnifiedDiff(diffView.text)}
                </div>
              </div>
            ) : activeTab ? (
              <>
                <div ref={gutterRef} class="ide-gutter" style={showBlame ? { width: "178px", paddingRight: "8px" } : undefined}>
                  {Array.from({ length: lineCount }, (_, i) => {
                    const bl = showBlame ? blameLines.find((b) => b.line === i + 1) : null;
                    return (
                      <div key={i} style={{ display: "flex", justifyContent: "flex-end", gap: "8px", overflow: "hidden", whiteSpace: "nowrap" }}>
                        {showBlame && (
                          <span style={{ color: "#60a5fa", fontSize: "10.5px", overflow: "hidden", textOverflow: "ellipsis", maxWidth: "124px" }}>
                            {bl ? `${bl.author} ${bl.date.slice(5)}` : ""}
                          </span>
                        )}
                        <span>{i + 1}</span>
                      </div>
                    );
                  })}
                </div>
                <textarea
                  ref={editorRef}
                  class="ide-editor"
                  spellcheck={false}
                  value={activeTab.content}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setEditorMenu({ x: e.clientX, y: e.clientY });
                  }}
                  onInput={(e) => updateActiveContent((e.currentTarget as HTMLTextAreaElement).value)}
                  onScroll={(e) => {
                    if (gutterRef.current) gutterRef.current.scrollTop = (e.currentTarget as HTMLTextAreaElement).scrollTop;
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Tab") {
                      e.preventDefault();
                      const el = e.currentTarget as HTMLTextAreaElement;
                      const start = el.selectionStart;
                      const end = el.selectionEnd;
                      updateActiveContent(activeTab.content.slice(0, start) + "  " + activeTab.content.slice(end));
                      window.requestAnimationFrame(() => { el.selectionStart = el.selectionEnd = start + 2; });
                    }
                  }}
                />
              </>
            ) : (
              <div class="ide-empty">
                <div class="mono">{selectedProject.name}</div>
                <div>Ctrl+P mở tệp · Ctrl+Shift+F tìm · Ctrl+` terminal</div>
              </div>
            )}
          </div>

          {showTerminal && activeTerm && (
            <>
              <div class="ide-resizer-h" onMouseDown={startResizeTerm} />
              <section class="ide-terminal" style={{ height: `${termH}px` }}>
                <div class="ide-terminal-head">
                  <div class="ide-term-tabs">
                    {termTabs.map((tt) => (
                      <button
                        key={tt.id}
                        class={`ide-icon-btn ${tt.id === activeTerm.id ? "active" : ""}`}
                        style={{ height: "22px", fontSize: "11px" }}
                        onClick={() => setActiveTermId(tt.id)}
                      >
                        {tt.title}
                        {termTabs.length > 1 && (
                          <span style={{ marginLeft: "4px", color: "#71717a" }} onClick={(e) => { e.stopPropagation(); closeTermTab(tt.id); }}>×</span>
                        )}
                      </button>
                    ))}
                    <button class="ide-icon-btn" style={{ height: "22px", fontSize: "12px", padding: "0 6px" }} onClick={addTermTab} title="Tab terminal mới">+</button>
                  </div>
                  <div style={{ display: "flex", gap: "4px" }}>
                    <button class="ide-icon-btn" style={{ height: "20px", fontSize: "11px" }} onClick={() => patchTerm(activeTerm.id, (t) => ({ ...t, entries: [] }))}>Clear</button>
                    <button class="ide-icon-btn" style={{ height: "20px", fontSize: "12px" }} onClick={() => setShowTerminal(false)}>×</button>
                  </div>
                </div>
                <div
                  class="ide-terminal-out"
                  onClick={() => termInputRef.current?.focus()}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setTermMenu({ x: e.clientX, y: e.clientY });
                  }}
                >
                  {activeTerm.entries.map((entry) => (
                    <div key={entry.id} style={{ marginBottom: "8px" }}>
                      <div class="ide-term-cmd">{profile.user}@{profile.host}:{entry.cwd}$ {entry.cmd}</div>
                      {entry.stdout && <div>{entry.stdout}</div>}
                      {entry.stderr && <div class="ide-term-err">{entry.stderr}</div>}
                      {entry.exitCode !== 0 && <div class="ide-term-meta">[exit {entry.exitCode}]</div>}
                    </div>
                  ))}
                  {activeTerm.running && <div class="ide-term-meta">Đang chạy...</div>}
                  <div ref={termEndRef} />
                </div>
                <div class="ide-terminal-in">
                  <span class="ide-terminal-prompt" title={activeTerm.cwd}>{shortCwd}$</span>
                  <input
                    ref={termInputRef}
                    class="ide-terminal-input"
                    placeholder="Nhập lệnh..."
                    value={activeTerm.input}
                    disabled={activeTerm.running}
                    onInput={(e) => patchTerm(activeTerm.id, (t) => ({ ...t, input: (e.currentTarget as HTMLInputElement).value }))}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        void runTerminalCommand();
                      } else if (e.key === "ArrowUp") {
                        e.preventDefault();
                        if (activeTerm.history.length === 0) return;
                        const nextIdx = activeTerm.historyIdx === -1 ? activeTerm.history.length - 1 : Math.max(0, activeTerm.historyIdx - 1);
                        patchTerm(activeTerm.id, (t) => ({ ...t, historyIdx: nextIdx, input: t.history[nextIdx] }));
                      } else if (e.key === "ArrowDown") {
                        e.preventDefault();
                        if (activeTerm.historyIdx === -1) return;
                        const nextIdx = activeTerm.historyIdx + 1;
                        if (nextIdx >= activeTerm.history.length) {
                          patchTerm(activeTerm.id, (t) => ({ ...t, historyIdx: -1, input: "" }));
                        } else {
                          patchTerm(activeTerm.id, (t) => ({ ...t, historyIdx: nextIdx, input: t.history[nextIdx] }));
                        }
                      }
                    }}
                  />
                </div>
              </section>
            </>
          )}
        </main>
      </div>

      {/* Status Bar */}
      <footer class="ide-statusbar">
        <span>{myActor} · {profile.user}@{profile.host}:{profile.port}</span>
        <span>{files.length} tệp · {statusFiles.length} đổi · {backups.length} backup</span>
      </footer>

      {/* Context Menu */}
      {ctxMenu && (
        <div class="ide-ctx-menu" style={{ left: `${ctxMenu.x}px`, top: `${ctxMenu.y}px` }} onClick={(e) => e.stopPropagation()}>
          {!ctxMenu.isDir && (
            <>
              <button class="ide-ctx-item" onClick={() => { setCtxMenu(null); void openFile(ctxMenu.path); }}>Mở</button>
              <button class="ide-ctx-item" onClick={() => { setCtxMenu(null); void openFileHistory(ctxMenu.path); }}>Lịch sử tệp</button>
              <button class="ide-ctx-item" onClick={() => { setCtxMenu(null); void handleDownloadFile(ctxMenu.path); }}>Tải về máy</button>
            </>
          )}
          <button class="ide-ctx-item" onClick={() => { const d = ctxMenu.isDir ? ctxMenu.path : ctxMenu.path.split("/").slice(0, -1).join("/"); setCtxMenu(null); triggerUpload(d); }}>Upload từ máy</button>
          <button class="ide-ctx-item" onClick={() => { const d = ctxMenu.isDir ? ctxMenu.path : ctxMenu.path.split("/").slice(0, -1).join("/"); setCtxMenu(null); void ctxCreateFile(d); }}>Tệp mới</button>
          <button class="ide-ctx-item" onClick={() => { const d = ctxMenu.isDir ? ctxMenu.path : ctxMenu.path.split("/").slice(0, -1).join("/"); setCtxMenu(null); void ctxCreateFolder(d); }}>Thư mục mới</button>
          <button class="ide-ctx-item" onClick={() => { setFsClipboard({ path: ctxMenu.path, op: "copy" }); setCtxMenu(null); showToast(`Đã copy ${ctxMenu.path}`); }}>Copy</button>
          <button class="ide-ctx-item" onClick={() => { setFsClipboard({ path: ctxMenu.path, op: "cut" }); setCtxMenu(null); showToast(`Đã cut ${ctxMenu.path}`); }}>Cut</button>
          {fsClipboard && (
            <button class="ide-ctx-item" onClick={() => { const d = ctxMenu.isDir ? ctxMenu.path : ctxMenu.path.split("/").slice(0, -1).join("/"); setCtxMenu(null); void ctxPaste(d); }}>
              Paste ({fsClipboard.path.split("/").pop()})
            </button>
          )}
          <button class="ide-ctx-item" onClick={() => { setCtxMenu(null); void ctxRename(ctxMenu.path); }}>Đổi tên</button>
          <button class="ide-ctx-item" onClick={() => { navigator.clipboard?.writeText(ctxMenu.path); setCtxMenu(null); showToast("Đã chép path"); }}>Chép đường dẫn</button>
          <button class="ide-ctx-item" onClick={() => { const p = ctxMenu.path; setCtxMenu(null); void toggleLockPath(p); }}>
            {rules.locked_paths.includes(ctxMenu.path) ? "Mở khóa (Unlock)" : "Khóa (Soft-Lock)"}
          </button>
          <button class="ide-ctx-item danger" onClick={() => { setCtxMenu(null); void ctxDelete(ctxMenu.path); }}>Xóa</button>
        </div>
      )}

      {/* Editor Context Menu */}
      {editorMenu && activeTab && (
        <div class="ide-ctx-menu" style={{ left: `${editorMenu.x}px`, top: `${editorMenu.y}px` }} onClick={(e) => e.stopPropagation()}>
          <button class="ide-ctx-item" onClick={async () => {
            const el = editorRef.current;
            if (el) {
              const sel = el.value.slice(el.selectionStart, el.selectionEnd);
              if (sel) {
                await navigator.clipboard?.writeText(sel);
                updateActiveContent(el.value.slice(0, el.selectionStart) + el.value.slice(el.selectionEnd));
              }
            }
            setEditorMenu(null);
          }}>Cut (Ctrl+X)</button>
          <button class="ide-ctx-item" onClick={async () => {
            const el = editorRef.current;
            if (el) {
              const sel = el.value.slice(el.selectionStart, el.selectionEnd) || el.value;
              await navigator.clipboard?.writeText(sel);
              showToast("Đã copy");
            }
            setEditorMenu(null);
          }}>Copy (Ctrl+C)</button>
          <button class="ide-ctx-item" onClick={async () => {
            const el = editorRef.current;
            try {
              const clip = await navigator.clipboard?.readText();
              if (el && typeof clip === "string") {
                const start = el.selectionStart;
                const end = el.selectionEnd;
                updateActiveContent(el.value.slice(0, start) + clip + el.value.slice(end));
                window.requestAnimationFrame(() => { el.selectionStart = el.selectionEnd = start + clip.length; el.focus(); });
              }
            } catch {
              document.execCommand("paste");
            }
            setEditorMenu(null);
          }}>Paste (Ctrl+V)</button>
          <button class="ide-ctx-item" onClick={() => { editorRef.current?.select(); setEditorMenu(null); }}>Select All (Ctrl+A)</button>
          <button class="ide-ctx-item" onClick={() => { setEditorMenu(null); void saveActiveFile(false); }}>Lưu (Ctrl+S)</button>
        </div>
      )}

      {/* Terminal Context Menu */}
      {termMenu && activeTerm && (
        <div class="ide-ctx-menu" style={{ left: `${termMenu.x}px`, top: `${termMenu.y}px` }} onClick={(e) => e.stopPropagation()}>
          <button class="ide-ctx-item" onClick={async () => {
            const sel = window.getSelection()?.toString();
            const text = sel || activeTerm.entries.map((en) => `$ ${en.cmd}\n${en.stdout}${en.stderr}`).join("\n\n");
            await navigator.clipboard?.writeText(text);
            setTermMenu(null);
            showToast("Đã copy log terminal");
          }}>Copy</button>
          <button class="ide-ctx-item" onClick={async () => {
            try {
              const clip = await navigator.clipboard?.readText();
              if (typeof clip === "string") {
                patchTerm(activeTerm.id, (t) => ({ ...t, input: t.input + clip }));
              }
            } catch {}
            setTermMenu(null);
            window.setTimeout(() => termInputRef.current?.focus(), 20);
          }}>Paste</button>
          <button class="ide-ctx-item" onClick={() => { patchTerm(activeTerm.id, (t) => ({ ...t, entries: [] })); setTermMenu(null); }}>Clear</button>
        </div>
      )}

      {/* Quick Open (Ctrl+P) */}
      {showQuickOpen && (
        <div class="ide-modal-backdrop" onClick={() => setShowQuickOpen(false)}>
          <div class="ide-modal" onClick={(e) => e.stopPropagation()}>
            <input
              class="input mono"
              autoFocus
              placeholder="Tìm nhanh tệp..."
              value={quickQuery}
              onInput={(e) => setQuickQuery((e.currentTarget as HTMLInputElement).value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && quickMatches.length > 0) {
                  setShowQuickOpen(false);
                  void openFile(quickMatches[0]);
                }
              }}
            />
            <div style={{ maxHeight: "280px", overflowY: "auto" }}>
              {quickMatches.map((f) => (
                <button key={f} class="ide-picker-row" style={{ padding: "7px 8px" }} onClick={() => { setShowQuickOpen(false); void openFile(f); }}>
                  <span class="mono" style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                    <span class="ide-file-dot" style={{ background: fileDotColor(f) }} />
                    {f}
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Save Conflict Modal */}
      {conflictPrompt && (
        <div class="ide-modal-backdrop" onClick={() => setConflictPrompt(null)}>
          <div class="ide-modal" onClick={(e) => e.stopPropagation()}>
            <strong>Xung đột ghi tệp</strong>
            <div class="mono" style={{ fontSize: "12px", color: "#a1a1aa" }}>
              {conflictPrompt.path} đã thay đổi trên VPS.
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "6px" }}>
              <button class="ide-icon-btn" onClick={() => setConflictPrompt(null)}>Hủy</button>
              <button class="ide-icon-btn" onClick={() => void reloadFile(conflictPrompt.path)}>Tải lại từ VPS</button>
              <button class="ide-icon-btn primary" onClick={() => void saveActiveFile(true)}>Ghi đè</button>
            </div>
          </div>
        </div>
      )}

      {/* Hidden file input for Upload to VPS */}
      <input
        ref={uploadInputRef}
        type="file"
        style={{ display: "none" }}
        onChange={(e) => void handleUploadChange(e)}
      />

      {/* MCP Modal */}
      {showEnvModal && (
        <EnvManagerModal
          profile={profile}
          projectPath={selectedProject.path}
          onClose={() => setShowEnvModal(false)}
          showToast={showToast}
        />
      )}

      {showRulesModal && (
        <RulesModal
          profile={profile}
          projectPath={selectedProject.path}
          onSaved={(r) => setRules(r)}
          onClose={() => setShowRulesModal(false)}
          showToast={showToast}
        />
      )}

      {showRunModal && selectedProject && (
        <div class="ide-modal-backdrop" onClick={() => setShowRunModal(false)}>
          <div class="ide-modal" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong>Sync & Run Client ({selectedProject.name})</strong>
              <button class="ide-icon-btn" onClick={() => setShowRunModal(false)}>×</button>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              <label style={{ fontSize: "11px", color: "#a1a1aa" }}>
                Thư mục local (để trống = mặc định ~/MeiGitProjects/_vps_mirrors/{selectedProject.name})
              </label>
              <div style={{ display: "flex", gap: "6px" }}>
                <input
                  class="input mono"
                  style={{ flex: 1, fontSize: "12px" }}
                  placeholder="Chọn folder có sẵn để ghi đè hoặc lưu mới..."
                  value={runTargetDir}
                  onInput={(e) => setRunTargetDir((e.currentTarget as HTMLInputElement).value)}
                />
                <button
                  class="ide-icon-btn"
                  onClick={async () => {
                    try {
                      const picked = await bridge.pickProjectFolder("Chọn thư mục local để sync & chạy");
                      if (picked) setRunTargetDir(picked);
                    } catch (err) {
                      showToast(String(err));
                    }
                  }}
                >
                  Chọn folder
                </button>
              </div>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              <label style={{ fontSize: "11px", color: "#a1a1aa" }}>Lệnh chạy trên máy</label>
              <input
                class="input mono"
                style={{ fontSize: "12px" }}
                value={runCmdText}
                onInput={(e) => setRunCmdText((e.currentTarget as HTMLInputElement).value)}
                onKeyDown={(e) => { if (e.key === "Enter") void confirmSyncAndRun(); }}
              />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "6px" }}>
              <button class="ide-icon-btn" onClick={() => setShowRunModal(false)}>Hủy</button>
              <button class="ide-icon-btn primary" disabled={loading || !runCmdText.trim()} onClick={() => void confirmSyncAndRun()}>
                Sync & Run
              </button>
            </div>
          </div>
        </div>
      )}

      {historyModalNode}

      {showMcpModal && (
        <div class="ide-modal-backdrop" onClick={() => setShowMcpModal(false)}>
          <div class="ide-modal" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong>MCP (meigit-mcp)</strong>
              <button class="ide-icon-btn" onClick={() => setShowMcpModal(false)}>×</button>
            </div>
            <pre class="mono" style={{ background: "#0f0f11", padding: "10px", borderRadius: "4px", border: "1px solid #27272a", margin: 0, overflow: "auto" }}>
              {MCP_CONFIG_SNIPPET}
            </pre>
            <button class="ide-icon-btn primary" style={{ alignSelf: "flex-end" }} onClick={() => { navigator.clipboard?.writeText(MCP_CONFIG_SNIPPET); showToast("Đã chép MCP JSON"); }}>
              Chép JSON
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
