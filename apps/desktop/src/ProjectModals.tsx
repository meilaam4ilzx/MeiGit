import { useEffect, useState } from "preact/hooks";
import {
  bridge,
  type SshEnvPair,
  type SshIssueEntry,
  type SshProfile,
  type SshProjectRules,
} from "./api";

export function EnvManagerModal({
  profile,
  projectPath,
  onClose,
  showToast,
}: {
  profile: SshProfile;
  projectPath: string;
  onClose: () => void;
  showToast: (m: string) => void;
}) {
  const [pairs, setPairs] = useState<SshEnvPair[]>([]);
  const [revealed, setRevealed] = useState<Set<number>>(new Set());
  const [newKey, setNewKey] = useState("");
  const [newVal, setNewVal] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    bridge
      .sshEnvRead(profile, projectPath)
      .then((list) => setPairs(list))
      .catch((err) => showToast(String(err)));
  }, [profile, projectPath]);

  const toggleReveal = (i: number) => {
    setRevealed((prev) => {
      const next = new Set(prev);
      if (next.has(i)) next.delete(i);
      else next.add(i);
      return next;
    });
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      await bridge.sshEnvSave(profile, projectPath, pairs);
      showToast("Đã lưu .env");
      onClose();
    } catch (err) {
      showToast(String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div class="ide-modal-backdrop" onClick={onClose}>
      <div class="ide-modal" style={{ width: "min(640px, 94vw)" }} onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong>.env Secrets ({pairs.length})</strong>
          <button class="ide-icon-btn" onClick={onClose}>×</button>
        </div>

        <div style={{ maxHeight: "320px", overflowY: "auto", display: "flex", flexDirection: "column", gap: "6px" }}>
          {pairs.length === 0 ? (
            <div style={{ color: "#71717a", fontSize: "12px" }}>Chưa có biến môi trường nào trong .env</div>
          ) : (
            pairs.map((p, i) => (
              <div key={i} style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                <input
                  class="input mono"
                  style={{ width: "180px", fontSize: "12px" }}
                  value={p.key}
                  onInput={(e) => {
                    const v = (e.currentTarget as HTMLInputElement).value;
                    setPairs((prev) => prev.map((it, idx) => (idx === i ? { ...it, key: v } : it)));
                  }}
                />
                <input
                  class="input mono"
                  style={{ flex: 1, fontSize: "12px" }}
                  type={revealed.has(i) ? "text" : "password"}
                  value={p.value}
                  onInput={(e) => {
                    const v = (e.currentTarget as HTMLInputElement).value;
                    setPairs((prev) => prev.map((it, idx) => (idx === i ? { ...it, value: v } : it)));
                  }}
                />
                <button class="ide-icon-btn" onClick={() => toggleReveal(i)}>
                  {revealed.has(i) ? "Ẩn" : "Xem"}
                </button>
                <button
                  class="ide-icon-btn"
                  style={{ color: "#f87171" }}
                  onClick={() => setPairs((prev) => prev.filter((_, idx) => idx !== i))}
                >
                  ×
                </button>
              </div>
            ))
          )}
        </div>

        <div style={{ display: "flex", gap: "6px", borderTop: "1px solid #27272a", paddingTop: "8px" }}>
          <input
            class="input mono"
            style={{ width: "180px", fontSize: "12px" }}
            placeholder="KEY"
            value={newKey}
            onInput={(e) => setNewKey((e.currentTarget as HTMLInputElement).value)}
          />
          <input
            class="input mono"
            style={{ flex: 1, fontSize: "12px" }}
            placeholder="VALUE"
            value={newVal}
            onInput={(e) => setNewVal((e.currentTarget as HTMLInputElement).value)}
          />
          <button
            class="ide-icon-btn"
            onClick={() => {
              if (!newKey.trim()) return;
              setPairs((prev) => [...prev, { key: newKey.trim(), value: newVal }]);
              setNewKey("");
              setNewVal("");
            }}
          >
            + Thêm
          </button>
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: "6px" }}>
          <button class="ide-icon-btn" onClick={onClose}>Hủy</button>
          <button class="ide-icon-btn primary" disabled={saving} onClick={() => void handleSave()}>
            {saving ? "Đang lưu..." : "Lưu .env"}
          </button>
        </div>
      </div>
    </div>
  );
}

export function RulesModal({
  profile,
  projectPath,
  onSaved,
  onClose,
  showToast,
}: {
  profile: SshProfile;
  projectPath: string;
  onSaved: (rules: SshProjectRules) => void;
  onClose: () => void;
  showToast: (m: string) => void;
}) {
  const [rules, setRules] = useState<SshProjectRules>({
    locked_paths: [],
    webhook_url: "",
    webhook_enabled: false,
  });
  const [newLock, setNewLock] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    bridge
      .sshRulesGet(profile, projectPath)
      .then((r) => setRules(r))
      .catch(() => {});
  }, [profile, projectPath]);

  const handleSave = async () => {
    setBusy(true);
    try {
      await bridge.sshRulesSave(profile, projectPath, rules);
      onSaved(rules);
      showToast("Đã lưu Rules & Locks");
      onClose();
    } catch (err) {
      showToast(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTestWebhook = async () => {
    setBusy(true);
    try {
      await bridge.sshWebhookTest(profile, projectPath, rules.webhook_url);
      showToast("Đã gửi test webhook!");
    } catch (err) {
      showToast(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="ide-modal-backdrop" onClick={onClose}>
      <div class="ide-modal" style={{ width: "min(560px, 94vw)" }} onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong>Rules · Soft-Lock · Webhook</strong>
          <button class="ide-icon-btn" onClick={onClose}>×</button>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
          <div style={{ fontSize: "11px", color: "#a1a1aa", textTransform: "uppercase" }}>Đường dẫn khóa (Soft-Lock)</div>
          <div style={{ display: "flex", gap: "6px" }}>
            <input
              class="input mono"
              style={{ flex: 1, fontSize: "12px" }}
              placeholder=".env hoặc config/prod.json"
              value={newLock}
              onInput={(e) => setNewLock((e.currentTarget as HTMLInputElement).value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && newLock.trim()) {
                  setRules((r) => ({ ...r, locked_paths: Array.from(new Set([...r.locked_paths, newLock.trim()])) }));
                  setNewLock("");
                }
              }}
            />
            <button
              class="ide-icon-btn"
              onClick={() => {
                if (!newLock.trim()) return;
                setRules((r) => ({ ...r, locked_paths: Array.from(new Set([...r.locked_paths, newLock.trim()])) }));
                setNewLock("");
              }}
            >
              Khóa
            </button>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
            {rules.locked_paths.map((lp) => (
              <span
                key={lp}
                class="mono"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  padding: "2px 8px",
                  borderRadius: "4px",
                  background: "rgba(248,113,113,0.12)",
                  color: "#f87171",
                  fontSize: "11.5px",
                }}
              >
                {lp}
                <span
                  style={{ cursor: "pointer" }}
                  onClick={() => setRules((r) => ({ ...r, locked_paths: r.locked_paths.filter((x) => x !== lp) }))}
                >
                  ×
                </span>
              </span>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "6px", borderTop: "1px solid #27272a", paddingTop: "10px" }}>
          <label style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "12px", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={rules.webhook_enabled}
              onChange={(e) => setRules((r) => ({ ...r, webhook_enabled: (e.currentTarget as HTMLInputElement).checked }))}
            />
            Bật thông báo Discord / Webhook (commit, merge, release)
          </label>
          <div style={{ display: "flex", gap: "6px" }}>
            <input
              class="input mono"
              style={{ flex: 1, fontSize: "12px" }}
              placeholder="https://discord.com/api/webhooks/..."
              value={rules.webhook_url}
              onInput={(e) => setRules((r) => ({ ...r, webhook_url: (e.currentTarget as HTMLInputElement).value }))}
            />
            <button class="ide-icon-btn" disabled={busy || !rules.webhook_url.trim()} onClick={() => void handleTestWebhook()}>
              Test
            </button>
          </div>
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: "6px" }}>
          <button class="ide-icon-btn" onClick={onClose}>Hủy</button>
          <button class="ide-icon-btn primary" disabled={busy} onClick={() => void handleSave()}>Lưu</button>
        </div>
      </div>
    </div>
  );
}

export function IssuesSidebar({
  profile,
  projectPath,
  issues,
  onReload,
  showToast,
}: {
  profile: SshProfile;
  projectPath: string;
  issues: SshIssueEntry[];
  onReload: () => Promise<void>;
  showToast: (m: string) => void;
}) {
  const [title, setTitle] = useState("");
  const [label, setLabel] = useState("task");
  const [assignee, setAssignee] = useState("");
  const [filter, setFilter] = useState<"all" | "open" | "in_progress" | "done">("all");
  const [commentInputs, setCommentInputs] = useState<Record<number, string>>({});
  const [expanded, setExpanded] = useState<number | null>(null);

  const visible = filter === "all" ? issues : issues.filter((i) => i.status === filter);

  const create = async () => {
    if (!title.trim()) return;
    try {
      await bridge.sshIssueCreate(profile, projectPath, title.trim(), "", label, assignee.trim());
      setTitle("");
      setAssignee("");
      await onReload();
      showToast("Đã tạo task");
    } catch (err) {
      showToast(String(err));
    }
  };

  const cycleStatus = async (issue: SshIssueEntry) => {
    const next = issue.status === "open" ? "in_progress" : issue.status === "in_progress" ? "done" : "open";
    try {
      await bridge.sshIssueUpdateStatus(profile, projectPath, issue.id, next);
      await onReload();
    } catch (err) {
      showToast(String(err));
    }
  };

  const sendComment = async (id: number) => {
    const body = (commentInputs[id] || "").trim();
    if (!body) return;
    try {
      await bridge.sshIssueComment(profile, projectPath, id, body);
      setCommentInputs((p) => ({ ...p, [id]: "" }));
      await onReload();
    } catch (err) {
      showToast(String(err));
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div style={{ padding: "6px", borderBottom: "1px solid #27272a", display: "flex", flexDirection: "column", gap: "4px" }}>
        <input
          class="ide-sidebar-search"
          style={{ border: "1px solid #3f3f46", borderRadius: "3px", padding: "4px 6px" }}
          placeholder="Tiêu đề task / bug..."
          value={title}
          onInput={(e) => setTitle((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => { if (e.key === "Enter") void create(); }}
        />
        <div style={{ display: "flex", gap: "4px" }}>
          <select
            class="ide-sidebar-search"
            style={{ width: "86px", border: "1px solid #3f3f46", borderRadius: "3px", padding: "3px 4px" }}
            value={label}
            onChange={(e) => setLabel((e.currentTarget as HTMLSelectElement).value)}
          >
            <option value="task">task</option>
            <option value="bug">bug</option>
            <option value="feature">feature</option>
            <option value="urgent">urgent</option>
          </select>
          <input
            class="ide-sidebar-search"
            style={{ flex: 1, border: "1px solid #3f3f46", borderRadius: "3px", padding: "3px 6px" }}
            placeholder="Assignee"
            value={assignee}
            onInput={(e) => setAssignee((e.currentTarget as HTMLInputElement).value)}
          />
          <button class="ide-icon-btn primary" onClick={() => void create()}>+</button>
        </div>
        <div style={{ display: "flex", gap: "2px" }}>
          {(["all", "open", "in_progress", "done"] as const).map((st) => (
            <button
              key={st}
              class={`ide-icon-btn ${filter === st ? "active" : ""}`}
              style={{ flex: 1, justifyContent: "center", fontSize: "10px", height: "20px", padding: "0 2px" }}
              onClick={() => setFilter(st)}
            >
              {st === "in_progress" ? "wip" : st}
            </button>
          ))}
        </div>
      </div>

      <div class="ide-tree">
        {visible.length === 0 ? (
          <div style={{ padding: "10px", fontSize: "12px", color: "#71717a" }}>Trống</div>
        ) : (
          visible.map((iss) => {
            const labelColor = iss.label === "bug" || iss.label === "urgent" ? "#f87171" : iss.label === "feature" ? "#60a5fa" : "#a1a1aa";
            const stColor = iss.status === "done" ? "#4ade80" : iss.status === "in_progress" ? "#fbbf24" : "#d4d4d8";
            return (
              <div key={iss.id} style={{ padding: "7px 8px", borderBottom: "1px solid #232327", display: "flex", flexDirection: "column", gap: "4px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "6px" }}>
                  <span
                    style={{ fontSize: "12px", color: "#e4e4e7", cursor: "pointer", flex: 1 }}
                    onClick={() => setExpanded((e) => (e === iss.id ? null : iss.id))}
                  >
                    <span class="mono" style={{ color: "#71717a" }}>#{iss.id}</span> {iss.title}
                  </span>
                  <button
                    class="ide-icon-btn mono"
                    style={{ height: "18px", fontSize: "9.5px", padding: "0 4px", color: stColor }}
                    onClick={() => void cycleStatus(iss)}
                  >
                    {iss.status === "in_progress" ? "wip" : iss.status}
                  </button>
                </div>
                <div class="mono" style={{ display: "flex", justifyContent: "space-between", fontSize: "10px", color: "#71717a" }}>
                  <span style={{ color: labelColor }}>{iss.label}</span>
                  <span>{iss.assignee ? `@${iss.assignee}` : iss.author} · {iss.comments.length} cmt</span>
                </div>

                {expanded === iss.id && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "4px", marginTop: "4px", paddingTop: "4px", borderTop: "1px solid #27272a" }}>
                    {iss.comments.map((c, idx) => (
                      <div key={idx} class="mono" style={{ fontSize: "10.5px", color: "#d4d4d8" }}>
                        <span style={{ color: "#60a5fa" }}>{c.author}:</span> {c.body}
                      </div>
                    ))}
                    <div style={{ display: "flex", gap: "4px" }}>
                      <input
                        class="ide-sidebar-search"
                        style={{ flex: 1, border: "1px solid #3f3f46", borderRadius: "3px", padding: "3px 6px", fontSize: "11px" }}
                        placeholder="Bình luận..."
                        value={commentInputs[iss.id] || ""}
                        onInput={(e) => setCommentInputs((p) => ({ ...p, [iss.id]: (e.currentTarget as HTMLInputElement).value }))}
                        onKeyDown={(e) => { if (e.key === "Enter") void sendComment(iss.id); }}
                      />
                      <button class="ide-icon-btn" style={{ height: "22px", fontSize: "10.5px" }} onClick={() => void sendComment(iss.id)}>Gửi</button>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
