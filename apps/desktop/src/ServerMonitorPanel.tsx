import { useEffect, useRef, useState } from "preact/hooks";
import {
  bridge,
  type SshProcessEntry,
  type SshProfile,
  type SshServerMetrics,
} from "./api";
import { IconSync } from "./icons";

interface Props {
  profile: SshProfile;
  processes: SshProcessEntry[];
  onRefreshProcesses: () => Promise<void>;
  onStopProcess: (pid: number) => Promise<void>;
}

const MAX_SAMPLES = 40;

function stats(arr: number[]) {
  if (arr.length === 0) return { cur: 0, avg: 0, max: 0 };
  const cur = arr[arr.length - 1];
  const avg = arr.reduce((a, b) => a + b, 0) / arr.length;
  const max = Math.max(...arr);
  return { cur, avg, max };
}

function formatRate(kb: number): string {
  if (kb >= 1024) return `${(kb / 1024).toFixed(2)} MB/s`;
  return `${kb.toFixed(1)} KB/s`;
}

function SmoothChart({
  id,
  series,
  color,
  maxHint,
  secondSeries,
  secondColor,
}: {
  id: string;
  series: number[];
  color: string;
  maxHint?: number;
  secondSeries?: number[];
  secondColor?: string;
}) {
  const w = 320;
  const h = 76;
  const padY = 6;
  const all = secondSeries ? [...series, ...secondSeries] : series;
  const peak = Math.max(maxHint ?? 1, ...all, 0.5);

  const buildPts = (data: number[]) =>
    data.map((v, i) => {
      const x = data.length === 1 ? w : (i / (MAX_SAMPLES - 1)) * w;
      const y = h - padY - Math.min(v / peak, 1) * (h - padY * 2);
      return [x, y] as const;
    });

  const smoothPath = (pts: ReadonlyArray<readonly [number, number]>) => {
    if (pts.length === 0) return "";
    if (pts.length === 1) return `M0,${pts[0][1].toFixed(1)} L${w},${pts[0][1].toFixed(1)}`;
    let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) {
      const prev = pts[i - 1];
      const curr = pts[i];
      const cx = (prev[0] + curr[0]) / 2;
      d += ` C${cx.toFixed(1)},${prev[1].toFixed(1)} ${cx.toFixed(1)},${curr[1].toFixed(1)} ${curr[0].toFixed(1)},${curr[1].toFixed(1)}`;
    }
    return d;
  };

  const p1 = buildPts(series);
  const d1 = smoothPath(p1);
  const lastPt = p1[p1.length - 1];
  const area = d1 && lastPt ? `${d1} L${lastPt[0].toFixed(1)},${h} L0,${h} Z` : "";
  const p2 = secondSeries ? buildPts(secondSeries) : [];
  const d2 = smoothPath(p2);

  return (
    <svg width="100%" height={h} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" style={{ display: "block" }}>
      <defs>
        <linearGradient id={`grad-${id}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.28" />
          <stop offset="100%" stopColor={color} stopOpacity="0.01" />
        </linearGradient>
      </defs>
      {[0.25, 0.5, 0.75].map((g) => (
        <line
          key={g}
          x1="0"
          y1={(h * g).toFixed(1)}
          x2={w}
          y2={(h * g).toFixed(1)}
          stroke="#232329"
          strokeWidth="1"
          strokeDasharray="3 4"
        />
      ))}
      {area && <path d={area} fill={`url(#grad-${id})`} />}
      {d1 && <path d={d1} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" />}
      {d2 && secondColor && (
        <path d={d2} fill="none" stroke={secondColor} strokeWidth="1.8" strokeLinecap="round" />
      )}
    </svg>
  );
}

export function ServerMonitorPanel({
  profile,
  processes,
  onRefreshProcesses,
  onStopProcess,
}: Props) {
  const [metrics, setMetrics] = useState<SshServerMetrics | null>(null);
  const [cpuHist, setCpuHist] = useState<number[]>([]);
  const [memHist, setMemHist] = useState<number[]>([]);
  const [diskHist, setDiskHist] = useState<number[]>([]);
  const [rxHist, setRxHist] = useState<number[]>([]);
  const [txHist, setTxHist] = useState<number[]>([]);
  const [live, setLive] = useState(true);
  const prevNetRef = useRef<{ rx: number; tx: number; ts: number } | null>(null);

  useEffect(() => {
    if (!live) return;
    let alive = true;

    const poll = async () => {
      try {
        const m = await bridge.sshServerMetrics(profile);
        if (!alive) return;
        setMetrics(m);
        const memPct = m.mem_total_mb > 0 ? (m.mem_used_mb / m.mem_total_mb) * 100 : 0;
        const diskPct = m.disk_total_gb > 0 ? (m.disk_used_gb / m.disk_total_gb) * 100 : 0;

        setCpuHist((p) => [...p.slice(-(MAX_SAMPLES - 1)), m.cpu_pct]);
        setMemHist((p) => [...p.slice(-(MAX_SAMPLES - 1)), memPct]);
        setDiskHist((p) => [...p.slice(-(MAX_SAMPLES - 1)), diskPct]);

        const now = Date.now();
        if (prevNetRef.current) {
          const dt = Math.max((now - prevNetRef.current.ts) / 1000, 0.5);
          const rxKb = Math.max(0, (m.net_rx_bytes - prevNetRef.current.rx) / 1024 / dt);
          const txKb = Math.max(0, (m.net_tx_bytes - prevNetRef.current.tx) / 1024 / dt);
          setRxHist((p) => [...p.slice(-(MAX_SAMPLES - 1)), rxKb]);
          setTxHist((p) => [...p.slice(-(MAX_SAMPLES - 1)), txKb]);
        }
        prevNetRef.current = { rx: m.net_rx_bytes, tx: m.net_tx_bytes, ts: now };
      } catch {}
    };

    void poll();
    const timer = window.setInterval(() => void poll(), 2500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [live, profile]);

  const cpuS = stats(cpuHist);
  const memS = stats(memHist);
  const diskS = stats(diskHist);
  const rxS = stats(rxHist);
  const txS = stats(txHist);

  const cardStyle = {
    background: "linear-gradient(180deg, #19191d 0%, #141417 100%)",
    border: "1px solid #26262c",
    borderRadius: "8px",
    padding: "12px 14px",
    display: "flex",
    flexDirection: "column" as const,
    gap: "8px",
  };

  const pillStyle = {
    display: "inline-flex",
    alignItems: "center",
    gap: "6px",
    padding: "2px 8px",
    borderRadius: "999px",
    background: "#1c1c21",
    border: "1px solid #2a2a31",
    fontSize: "11px",
    color: "#d4d4d8",
  };

  const barTrack = {
    width: "100%",
    height: "3px",
    borderRadius: "999px",
    background: "#232329",
    overflow: "hidden" as const,
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "12px", marginTop: "28px" }}>
      {/* Hero Telemetry Strip */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "10px",
          flexWrap: "wrap",
          padding: "10px 14px",
          background: "#18181c",
          border: "1px solid #26262c",
          borderRadius: "8px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <strong style={{ fontSize: "12.5px", letterSpacing: "0.02em" }}>Server Monitor</strong>
          <span class="mono" style={pillStyle}>
            <span
              style={{
                width: "6px",
                height: "6px",
                borderRadius: "50%",
                background: live ? "#4ade80" : "#71717a",
                boxShadow: live ? "0 0 8px #4ade80" : "none",
              }}
            />
            {live ? "Live" : "Paused"}
          </span>
          {metrics && (
            <>
              <span class="mono" style={pillStyle}>up {metrics.uptime}</span>
              <span class="mono" style={pillStyle}>Node {metrics.node_version}</span>
            </>
          )}
        </div>
        <div style={{ display: "flex", gap: "6px" }}>
          <button
            class={`ide-icon-btn ${live ? "active" : ""}`}
            style={{ fontSize: "11px" }}
            onClick={() => setLive((v) => !v)}
          >
            {live ? "Tạm dừng" : "Chạy lại"}
          </button>
          <button class="ide-icon-btn" style={{ fontSize: "11px" }} onClick={() => void onRefreshProcesses()}>
            <IconSync size={11} /> Processes
          </button>
        </div>
      </div>

      {/* 4 Telemetry Chart Cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(230px, 1fr))", gap: "10px" }}>
        {/* CPU */}
        <div style={cardStyle}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
            <span style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#a1a1aa" }}>CPU</span>
            <span class="mono" style={{ fontSize: "20px", fontWeight: 600, color: "#60a5fa", fontVariantNumeric: "tabular-nums" }}>
              {cpuS.cur.toFixed(1)}%
            </span>
          </div>
          <SmoothChart id="cpu" series={cpuHist} color="#3b82f6" maxHint={100} />
          <div class="mono" style={{ fontSize: "10.5px", color: "#71717a", display: "flex", justifyContent: "space-between" }}>
            <span>AVG <strong style={{ color: "#d4d4d8" }}>{cpuS.avg.toFixed(1)}%</strong></span>
            <span>MAX <strong style={{ color: "#d4d4d8" }}>{cpuS.max.toFixed(1)}%</strong></span>
          </div>
        </div>

        {/* Memory */}
        <div style={cardStyle}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
            <span style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#a1a1aa" }}>Memory</span>
            <span class="mono" style={{ fontSize: "20px", fontWeight: 600, color: "#c084fc", fontVariantNumeric: "tabular-nums" }}>
              {memS.cur.toFixed(1)}%
            </span>
          </div>
          <SmoothChart id="mem" series={memHist} color="#a855f7" maxHint={100} />
          <div style={barTrack}>
            <div style={{ width: `${Math.min(memS.cur, 100)}%`, height: "100%", background: "#a855f7", transition: "width 300ms ease" }} />
          </div>
          <div class="mono" style={{ fontSize: "10.5px", color: "#71717a", display: "flex", justifyContent: "space-between" }}>
            <span>{metrics ? `${metrics.mem_used_mb}/${metrics.mem_total_mb} MB` : "—"}</span>
            <span>MAX <strong style={{ color: "#d4d4d8" }}>{memS.max.toFixed(1)}%</strong></span>
          </div>
        </div>

        {/* Disk */}
        <div style={cardStyle}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
            <span style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#a1a1aa" }}>Disk</span>
            <span class="mono" style={{ fontSize: "20px", fontWeight: 600, color: "#fbbf24", fontVariantNumeric: "tabular-nums" }}>
              {diskS.cur.toFixed(1)}%
            </span>
          </div>
          <SmoothChart id="disk" series={diskHist} color="#f59e0b" maxHint={100} />
          <div style={barTrack}>
            <div style={{ width: `${Math.min(diskS.cur, 100)}%`, height: "100%", background: "#f59e0b", transition: "width 300ms ease" }} />
          </div>
          <div class="mono" style={{ fontSize: "10.5px", color: "#71717a", display: "flex", justifyContent: "space-between" }}>
            <span>{metrics ? `${metrics.disk_used_gb.toFixed(1)}/${metrics.disk_total_gb.toFixed(1)} GB` : "—"}</span>
            <span>MAX <strong style={{ color: "#d4d4d8" }}>{diskS.max.toFixed(1)}%</strong></span>
          </div>
        </div>

        {/* Network I/O */}
        <div style={cardStyle}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
            <span style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#a1a1aa" }}>Network I/O</span>
            <span class="mono" style={{ fontSize: "12.5px", fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>
              <span style={{ color: "#4ade80" }}>↓{formatRate(rxS.cur)}</span>{" "}
              <span style={{ color: "#60a5fa" }}>↑{formatRate(txS.cur)}</span>
            </span>
          </div>
          <SmoothChart id="net" series={rxHist} color="#22c55e" secondSeries={txHist} secondColor="#3b82f6" />
          <div class="mono" style={{ fontSize: "10.5px", color: "#71717a", display: "flex", justifyContent: "space-between" }}>
            <span>AVG ↓{rxS.avg.toFixed(1)} ↑{txS.avg.toFixed(1)}</span>
            <span>MAX ↓{rxS.max.toFixed(1)} ↑{txS.max.toFixed(1)}</span>
          </div>
        </div>
      </div>

      {/* Running Processes Table */}
      <div style={cardStyle}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.05em", color: "#a1a1aa" }}>
            Running Processes ({processes.length})
          </span>
        </div>
        {processes.length === 0 ? (
          <div style={{ color: "#71717a", fontSize: "12px", padding: "4px 0" }}>
            Không có tiến trình nào đang chạy.
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table class="mono" style={{ width: "100%", borderCollapse: "collapse", fontSize: "11.5px" }}>
              <thead>
                <tr style={{ color: "#71717a", textAlign: "left", borderBottom: "1px solid #26262c" }}>
                  <th style={{ padding: "6px 8px 6px 0", fontWeight: 500 }}>PID</th>
                  <th style={{ padding: "6px 8px", fontWeight: 500 }}>CPU</th>
                  <th style={{ padding: "6px 8px", fontWeight: 500 }}>MEM</th>
                  <th style={{ padding: "6px 8px", fontWeight: 500 }}>UP</th>
                  <th style={{ padding: "6px 8px", fontWeight: 500 }}>Command</th>
                  <th style={{ padding: "6px 0 6px 8px", fontWeight: 500, textAlign: "right" }} />
                </tr>
              </thead>
              <tbody>
                {processes.map((proc) => (
                  <tr key={proc.pid} style={{ borderBottom: "1px solid #1f1f24" }}>
                    <td style={{ padding: "7px 8px 7px 0", color: "#4ade80", whiteSpace: "nowrap" }}>● {proc.pid}</td>
                    <td style={{ padding: "7px 8px", whiteSpace: "nowrap" }}>{proc.cpu}%</td>
                    <td style={{ padding: "7px 8px", whiteSpace: "nowrap" }}>{proc.mem}%</td>
                    <td style={{ padding: "7px 8px", color: "#a1a1aa", whiteSpace: "nowrap" }}>{proc.etime}</td>
                    <td style={{ padding: "7px 8px", maxWidth: "420px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={`${proc.cmd}\n${proc.cwd}`}>
                      {proc.cmd}
                    </td>
                    <td style={{ padding: "7px 0 7px 8px", textAlign: "right" }}>
                      <button
                        class="ide-icon-btn"
                        style={{ color: "#f87171", borderColor: "#3f2020", height: "22px", fontSize: "11px" }}
                        onClick={() => void onStopProcess(proc.pid)}
                      >
                        Stop
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
