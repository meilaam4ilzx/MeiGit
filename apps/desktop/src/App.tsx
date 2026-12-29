import { useEffect, useRef, useState } from "preact/hooks";
import { bridge, type SshProfile, type SshProjectEntry } from "./api";
import { IconShield } from "./icons";
import { SshWorkspaceView } from "./SshWorkspaceView";

function parseSshTargetLine(raw: string): { user: string; host: string; port: number } | null {
  const tokens = raw.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return null;
  let port = 22;
  let target = "";
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === "ssh") continue;
    if (t === "-p" && i + 1 < tokens.length) {
      const p = Number(tokens[i + 1]);
      if (Number.isInteger(p) && p > 0 && p <= 65535) port = p;
      i++;
      continue;
    }
    if (t.startsWith("-")) continue;
    if (!target) target = t;
  }
  const at = target.indexOf("@");
  if (at <= 0 || at === target.length - 1) return null;
  const user = target.slice(0, at).trim();
  let host = target.slice(at + 1).trim();
  const colon = host.lastIndexOf(":");
  if (colon > 0 && /^\d+$/.test(host.slice(colon + 1))) {
    const p = Number(host.slice(colon + 1));
    if (p > 0 && p <= 65535) {
      port = p;
      host = host.slice(0, colon);
    }
  }
  if (!user || !host) return null;
  return { user, host, port };
}

export function App() {
  const [screen, setScreen] = useState<"connect" | "ssh">("connect");
  const [step, setStep] = useState<"target" | "password">("target");
  const [targetLine, setTargetLine] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [remember, setRemember] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  type ToastKind = "info" | "mcp" | "success" | "warn";
  type ToastItem = { id: number; msg: string; kind: ToastKind; onClick?: () => void };
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastIdRef = useRef(0);
  const [sshProfile, setSshProfile] = useState<SshProfile>({
    host: "",
    port: 22,
    user: "",
    root_dir: "~",
    key_path: "",
    remember: true,
  });
  const [sshProjects, setSshProjects] = useState<SshProjectEntry[]>([]);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);

  const dismissToast = (id: number) => {
    setToasts((curr) => curr.filter((t) => t.id !== id));
  };

  const showToast = (msg: string, kind: ToastKind = "info", onClick?: () => void) => {
    const id = ++toastIdRef.current;
    setToasts((curr) => [...curr.slice(-4), { id, msg, kind, onClick }]);
    window.setTimeout(() => {
      dismissToast(id);
    }, kind === "mcp" || kind === "warn" ? 5500 : 3800);
  };

  useEffect(() => {
    bridge
      .getSshProfile()
      .then(async (p) => {
        if (!p) return;
        setSshProfile(p);
        setDisplayName(p.display_name ?? "");
        setRemember(p.remember ?? true);
        const portPart = p.port && p.port !== 22 ? ` -p ${p.port}` : "";
        setTargetLine(`ssh ${p.user}@${p.host}${portPart}`);
        if (p.remember) {
          setLoading(true);
          try {
            const list = await bridge.sshConnectAndList(p);
            setSshProjects(list);
            setScreen("ssh");
          } catch (err) {
            setError(String(err));
          } finally {
            setLoading(false);
          }
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (step === "password") {
      window.setTimeout(() => passwordInputRef.current?.focus(), 20);
    }
  }, [step]);

  const handleNextStep = () => {
    const parsed = parseSshTargetLine(targetLine);
    if (!parsed) {
      setError("Nhập đúng: user@host (hoặc ssh user@host -p 2222)");
      return;
    }
    setError(null);
    setSshProfile((prev) => ({
      ...prev,
      user: parsed.user,
      host: parsed.host,
      port: parsed.port,
      root_dir: prev.root_dir?.trim() || "~",
    }));
    setStep("password");
  };

  const handleConnect = async () => {
    const parsed = parseSshTargetLine(targetLine);
    if (!parsed) {
      setStep("target");
      setError("Nhập đúng: user@host (hoặc ssh user@host -p 2222)");
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const cleaned: SshProfile = {
        host: parsed.host,
        port: parsed.port,
        user: parsed.user,
        root_dir: sshProfile.root_dir?.trim() || "~",
        key_path: sshProfile.key_path?.trim() || null,
        display_name: displayName.trim() || parsed.user,
        remember,
        password: password || null,
      };
      const list = await bridge.sshConnectAndList(cleaned);
      setSshProfile({ ...cleaned, password: null });
      setSshProjects(list);
      setPassword("");
      setScreen("ssh");
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      {screen === "ssh" ? (
        <SshWorkspaceView
          profile={sshProfile}
          projects={sshProjects}
          onDisconnect={async () => {
            await bridge.logoutSsh().catch(() => {});
            setSshProjects([]);
            setPassword("");
            setStep("target");
            setScreen("connect");
          }}
          onRefreshProjects={async (silent = false) => {
            try {
              const list = await bridge.sshConnectAndList(sshProfile, !silent);
              setSshProjects((prev) => {
                const same =
                  prev.length === list.length &&
                  prev.every((p, i) => p.path === list[i].path && p.is_git === list[i].is_git && p.runnable === list[i].runnable && p.start_hint === list[i].start_hint);
                return same ? prev : list;
              });
              if (!silent) showToast(`${list.length} thư mục`, "success");
            } catch (err) {
              if (!silent) showToast(String(err), "warn");
            }
          }}
          showToast={showToast}
        />
      ) : (
        <div class="onboard">
          <div class="onboard-panel">
            <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <div class="brand-mark">
                <IconShield size={14} />
              </div>
              <div>
                <div class="brand-name">MeiGit</div>
                <div class="project-sub">VPS SSH · MCP</div>
              </div>
            </div>

            {step === "target" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                <input
                  class="input mono"
                  autoFocus
                  placeholder="ssh user@host"
                  value={targetLine}
                  disabled={loading}
                  onInput={(e) => setTargetLine((e.currentTarget as HTMLInputElement).value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") handleNextStep();
                  }}
                />
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "8px",
                    fontSize: "12px",
                    color: "#a1a1aa",
                    cursor: "pointer",
                    userSelect: "none",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={remember}
                    onChange={(e) => setRemember((e.currentTarget as HTMLInputElement).checked)}
                  />
                  Remember
                </label>
                <button
                  class="btn btn-primary"
                  disabled={loading || !targetLine.trim()}
                  onClick={handleNextStep}
                >
                  {loading ? "Đang kết nối..." : "Tiếp tục"}
                </button>
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                <div class="row-sub mono" style={{ color: "var(--text-primary)" }}>
                  $ ssh {sshProfile.user}@{sshProfile.host}
                  {sshProfile.port !== 22 ? ` -p ${sshProfile.port}` : ""}
                </div>
                <input
                  class="input mono"
                  type="text"
                  placeholder="Tên hiển thị (ví dụ: Meilaa)"
                  value={displayName}
                  onInput={(e) => setDisplayName((e.currentTarget as HTMLInputElement).value)}
                />
                <input
                  ref={passwordInputRef}
                  class="input mono"
                  type="password"
                  placeholder="Mật khẩu"
                  value={password}
                  onInput={(e) => setPassword((e.currentTarget as HTMLInputElement).value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void handleConnect();
                  }}
                />
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "8px",
                    fontSize: "12px",
                    color: "#a1a1aa",
                    cursor: "pointer",
                    userSelect: "none",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={remember}
                    onChange={(e) => setRemember((e.currentTarget as HTMLInputElement).checked)}
                  />
                  Remember
                </label>
                <div style={{ display: "flex", gap: "8px" }}>
                  <button
                    class="btn btn-ghost"
                    disabled={loading}
                    onClick={() => {
                      setStep("target");
                      setError(null);
                    }}
                  >
                    Quay lại
                  </button>
                  <button
                    class="btn btn-primary"
                    style={{ flex: 1 }}
                    disabled={loading}
                    onClick={() => void handleConnect()}
                  >
                    {loading ? "Đang kết nối..." : "Kết nối"}
                  </button>
                </div>
              </div>
            )}

            {error && (
              <div class="banner blocked" role="alert">
                <span class="banner-sub" style={{ color: "var(--text-primary)" }}>
                  {error}
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {toasts.length > 0 && (
        <div class="toast-stack" role="status" aria-live="polite">
          {toasts.map((t) => (
            <div
              key={t.id}
              class={`toast toast-${t.kind} ${t.onClick ? "toast-clickable" : ""}`}
              onClick={() => {
                if (t.onClick) {
                  t.onClick();
                  dismissToast(t.id);
                }
              }}
            >
              <span style={{ wordBreak: "break-word" }}>{t.msg}</span>
              <button
                class="toast-close"
                aria-label="Đóng"
                onClick={(e) => {
                  e.stopPropagation();
                  dismissToast(t.id);
                }}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
