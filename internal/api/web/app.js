    (function () {
      const React = window.React;
      const ReactDOM = window.ReactDOM;
      if (!React || !ReactDOM) {
        document.getElementById("root").innerHTML =
          "<div style='padding:24px;color:#fca5a5'>React bundle failed to load. Check /vendor/react.production.min.js</div>";
        return;
      }

      const h = React.createElement;
      const { useState, useEffect, useCallback, useRef } = React;

      function fmtTime(iso) {
        if (!iso) return "-";
        try {
          return new Date(iso).toLocaleTimeString();
        } catch (e) {
          return iso;
        }
      }

      function App() {
        const [overview, setOverview] = useState(null);
        const [alerts, setAlerts] = useState([]);
        const [events, setEvents] = useState([]);
        const [audits, setAudits] = useState([]);
        const [activeTab, setActiveTab] = useState("alerts");
        const [sevFilter, setSevFilter] = useState("all");
        const [livePoll, setLivePoll] = useState(true);
        const [banner, setBanner] = useState(null);
        const [pathInput, setPathInput] = useState("");
        const [execInput, setExecInput] = useState("");
        const [authNeeded, setAuthNeeded] = useState(false);
        // sessionStorage (cleared when the tab closes) instead of localStorage (persists on disk).
        const [apiToken, setApiToken] = useState(() => { try { return sessionStorage.getItem("ks_api_token") || ""; } catch (e) { return ""; } });
        const tokenRef = useRef(apiToken);

        function saveToken(val) {
          tokenRef.current = val;
          setApiToken(val);
          try { sessionStorage.setItem("ks_api_token", val); } catch (e) { /* storage blocked */ }
        }

        function postHeaders() {
          const hdrs = { "Content-Type": "application/json" };
          if (apiToken.trim()) {
            hdrs["Authorization"] = "Bearer " + apiToken.trim();
          }
          return hdrs;
        }

        const fetchAll = useCallback(async () => {
          try {
            if (!tokenRef.current.trim()) {
              // No token yet: do not hammer the API with requests that can only return 401.
              setAuthNeeded(true);
              return;
            }
            const ah = { Authorization: "Bearer " + tokenRef.current.trim() };
            const [ovRes, alRes, evRes, auRes] = await Promise.all([
              fetch("/api/v1/overview", { headers: ah }),
              fetch("/api/v1/alerts", { headers: ah }),
              fetch("/api/v1/events", { headers: ah }),
              fetch("/api/v1/audit", { headers: ah }),
            ]);
            setAuthNeeded([ovRes, alRes, evRes, auRes].some((r) => r.status === 401));
            if (ovRes.ok) setOverview(await ovRes.json());
            if (alRes.ok) {
              const d = await alRes.json();
              setAlerts(d.alerts || []);
            }
            if (evRes.ok) {
              const d = await evRes.json();
              setEvents(d.events || []);
            }
            if (auRes.ok) {
              const d = await auRes.json();
              setAudits(d.audit_logs || []);
            }
          } catch (err) {
            console.error("Poll error:", err);
          }
        }, []);

        useEffect(() => {
          fetchAll();
          if (!livePoll) return;
          const id = setInterval(fetchAll, 2500);
          return () => clearInterval(id);
        }, [fetchAll, livePoll]);

        async function changeMode(mode) {
          const res = await fetch("/api/v1/mode", {
            method: "POST",
            headers: postHeaders(),
            body: JSON.stringify({ mode }),
          });
          const data = await res.json();
          if (!res.ok) {
            setBanner({ err: true, text: data.error || "Mode update failed" });
          } else {
            setBanner({ err: false, text: data.message });
            fetchAll();
          }
        }

        async function ackAlert(id) {
          const res = await fetch(`/api/v1/alerts/${id}/ack`, {
            method: "POST",
            headers: postHeaders(),
          });
          const data = await res.json();
          if (res.ok) {
            setBanner({ err: false, text: `Alert #${id} acknowledged and recorded in audit trail.` });
            fetchAll();
          } else {
            setBanner({ err: true, text: data.error || "Acknowledge failed" });
          }
        }

        async function releasePID(pid) {
          const res = await fetch("/api/v1/quarantine/release", {
            method: "POST",
            headers: postHeaders(),
            body: JSON.stringify({ pid }),
          });
          const data = await res.json();
          if (res.ok) {
            setBanner({ err: false, text: `PID ${pid} released from kernel quarantine & resumed (SIGCONT).` });
            fetchAll();
          } else {
            setBanner({ err: true, text: data.error || "Release failed" });
          }
        }

        async function addProtectedPath(e) {
          e.preventDefault();
          if (!pathInput.trim()) return;
          const res = await fetch("/api/v1/policies/protect-path", {
            method: "POST",
            headers: postHeaders(),
            body: JSON.stringify({ path: pathInput.trim() }),
          });
          const data = await res.json();
          if (!res.ok) {
            setBanner({ err: true, text: `Policy Rejected: ${data.error}` });
          } else {
            setBanner({ err: false, text: `Protected inode registered in BPF LSM: ${data.path}` });
            setPathInput("");
            fetchAll();
          }
        }

        async function addBlockedExec(e) {
          e.preventDefault();
          if (!execInput.trim()) return;
          const res = await fetch("/api/v1/policies/block-exec", {
            method: "POST",
            headers: postHeaders(),
            body: JSON.stringify({ name: execInput.trim() }),
          });
          const data = await res.json();
          if (!res.ok) {
            setBanner({ err: true, text: `Policy Rejected: ${data.error}` });
          } else {
            setBanner({ err: false, text: `Blocked executable registered in BPF LSM: ${data.name}` });
            setExecInput("");
            fetchAll();
          }
        }

        const curMode = (overview && overview.mode) || "observe";
        const counts = (overview && overview.counts) || { events: 0, alerts: 0, audit_logs: 0, policies: 0 };
        const modules = (overview && overview.modules) || [];
        const contained = (overview && overview.contained_pids) || [];
        const openAlertsCount = alerts.filter((a) => a.status === "open").length;
        const critHighCount = alerts.filter((a) => a.severity === "critical" || a.severity === "high").length;

        const filteredAlerts = sevFilter === "all"
          ? alerts
          : alerts.filter((a) => a.severity === sevFilter);

        return h("div", { className: "container" },
          // Topbar
          h("div", { className: "topbar" },
            h("div", { className: "brand" },
              h("h1", null,
                "KernelShield SOC Console",
                h("span", { className: "pill" },
                  h("span", { className: overview && overview.db_connected ? "dot" : "dot warn" }),
                  overview && overview.db_connected ? "PostgreSQL Connected" : "Memory Fallback"
                ),
                h("span", { className: "pill" },
                  h("span", { className: apiToken.trim() ? "dot" : "dot warn" }),
                  apiToken.trim() ? "Bearer Token Set" : "API token required (run: sudo kernelshield-token)"
                )
              ),
              h("p", null,
                `Host: ${(overview && overview.host_id) || "unknown-host"} | Kernel: ${(overview && overview.kernel_version) || "-"} | eBPF Tracepoints + LSM + XDP + CrashGuard`
              )
            ),
            h("div", { className: "controls-col" },
              h("div", { className: "mode-group" },
                ["observe", "alert", "enforce"].map((m) =>
                  h("button", {
                    key: m,
                    className: `btn ${curMode === m ? `active-${m}` : ""}`,
                    onClick: () => changeMode(m),
                  }, m.toUpperCase())
                ),
                h("button", {
                  className: "btn",
                  onClick: () => setLivePoll(!livePoll),
                }, livePoll ? "Pause Live" : "Resume Live")
              ),
              h("div", { className: "mode-group" },
                h("input", {
                  type: "password",
                  className: "token-input",
                  placeholder: "Paste API Bearer Token for POST actions...",
                  value: apiToken,
                  onChange: (e) => saveToken(e.target.value),
                }),
                apiToken && h("button", {
                  className: "btn btn-sm",
                  onClick: () => saveToken(""),
                }, "Clear")
              )
            )
          ),

          // Feedback Banner
          authNeeded && h("div", { className: "banner err" },
            h("span", null, apiToken.trim()
              ? "Token rejected by the agent. Get the current one with: sudo kernelshield-token"
              : "Enter your API token in the top bar to see data. Get it with: sudo kernelshield-token")),
          banner && h("div", { className: `banner ${banner.err ? "err" : ""}` },
            h("span", null, banner.text),
            h("button", { className: "btn btn-sm", onClick: () => setBanner(null) }, "Dismiss")
          ),

          // KPI Cards
          h("div", { className: "grid-kpi" },
            h("div", { className: "card" },
              h("div", { className: "kpi-label" }, "Enforcement Mode"),
              h("div", { className: "kpi-val", style: { color: curMode === "enforce" ? "#f87171" : "#34d399" } }, curMode.toUpperCase())
            ),
            h("div", { className: "card" },
              h("div", { className: "kpi-label" }, "Persisted Events"),
              h("div", { className: "kpi-val" }, counts.events)
            ),
            h("div", { className: "card" },
              h("div", { className: "kpi-label" }, "Open Alerts"),
              h("div", { className: "kpi-val", style: { color: openAlertsCount > 0 ? "#fb923c" : "#f3f4f6" } }, openAlertsCount)
            ),
            h("div", { className: "card" },
              h("div", { className: "kpi-label" }, "Critical / High Alerts"),
              h("div", { className: "kpi-val", style: { color: critHighCount > 0 ? "#f87171" : "#f3f4f6" } }, critHighCount)
            ),
            h("div", { className: "card" },
              h("div", { className: "kpi-label" }, "Active Contained PIDs"),
              h("div", { className: "kpi-val" }, contained.length)
            ),
            h("div", { className: "card" },
              h("div", { className: "kpi-label" }, "Audit Log Entries"),
              h("div", { className: "kpi-val" }, counts.audit_logs)
            )
          ),

          // Module Health Cards
          h("div", { className: "card", style: { marginBottom: "20px" } },
            h("div", { className: "section-title" }, "Kernel & Userspace Module Health"),
            h("div", { className: "grid-modules", style: { marginBottom: 0 } },
              modules.map((m) =>
                h("div", { key: m.module_name, className: "mod-card" },
                  h("div", { className: "mod-head" },
                    h("span", { className: "mod-name" }, m.module_name),
                    h("span", { className: "pill" },
                      h("span", { className: m.available ? "dot" : "dot warn" }),
                      m.available ? m.mode : "offline"
                    )
                  ),
                  h("div", { className: "mod-meta" }, `Processed: ${m.processed}`),
                  h("div", { className: "mod-meta" }, `Kernel Drops: ${m.kernel_drops} | Queue Drops: ${m.queue_drops}`)
                )
              )
            )
          ),

          // Runtime Policy & Containment Control
          h("div", { className: "two-col" },
            h("div", { className: "card" },
              h("div", { className: "section-title" }, "BPF LSM Synchronous Policy Rules"),
              h("form", { onSubmit: addProtectedPath },
                h("div", { className: "kpi-label" }, "Add Protected Directory / File (Inode Map)"),
                h("div", { className: "input-row" },
                  h("input", {
                    type: "text",
                    placeholder: "e.g., /tmp/ks_vault (system dirs like /usr blocked)",
                    value: pathInput,
                    onChange: (e) => setPathInput(e.target.value),
                  }),
                  h("button", { type: "submit", className: "btn btn-primary" }, "Protect")
                )
              ),
              h("div", { className: "tag-list" },
                ((overview && overview.protected_paths) || []).map((p) =>
                  h("span", { key: p, className: "tag" }, `DIR: ${p}`)
                )
              ),
              h("form", { onSubmit: addBlockedExec, style: { marginTop: "14px" } },
                h("div", { className: "kpi-label" }, "Add Blocked Executable Name (bprm_check_security)"),
                h("div", { className: "input-row" },
                  h("input", {
                    type: "text",
                    placeholder: "e.g., evil_payload (critical bins like bash blocked)",
                    value: execInput,
                    onChange: (e) => setExecInput(e.target.value),
                  }),
                  h("button", { type: "submit", className: "btn btn-primary" }, "Block Exec")
                )
              ),
              h("div", { className: "tag-list" },
                ((overview && overview.blocked_execs) || []).map((b) =>
                  h("span", { key: b, className: "tag" }, `EXEC: ${b}`)
                )
              )
            ),

            h("div", { className: "card" },
              h("div", { className: "section-title" }, "Active Reversible Containment (Quarantined / Frozen PIDs)"),
              contained.length === 0
                ? h("p", { style: { color: "var(--muted)", fontSize: "0.84rem" } },
                    "No processes currently quarantined or frozen. Trigger a ransomware burst (CORR-003) or resource spike (SYS-002) in ENFORCE mode to see live containment here.")
                : h("div", { className: "table-wrap" },
                    h("table", null,
                      h("thead", null,
                        h("tr", null,
                          h("th", null, "PID"),
                          h("th", null, "Mechanism"),
                          h("th", null, "Reason"),
                          h("th", null, "Action")
                        )
                      ),
                      h("tbody", null,
                        contained.map((c) =>
                          h("tr", { key: `${c.source}-${c.pid}` },
                            h("td", { className: "mono" }, c.pid),
                            h("td", null, c.source),
                            h("td", null, c.reason),
                            h("td", null,
                              h("button", {
                                className: "btn btn-sm btn-primary",
                                onClick: () => releasePID(c.pid),
                              }, "Release (SIGCONT)")
                            )
                          )
                        )
                      )
                    )
                  )
            )
          ),

          // Main Telemetry & Alerts Tabs
          h("div", { className: "card" },
            h("div", { style: { display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" } },
              h("div", { className: "tabs" },
                h("button", { className: `tab ${activeTab === "alerts" ? "active" : ""}`, onClick: () => setActiveTab("alerts") }, `Security Alerts (${alerts.length})`),
                h("button", { className: `tab ${activeTab === "events" ? "active" : ""}`, onClick: () => setActiveTab("events") }, `Live Events (${events.length})`),
                h("button", { className: `tab ${activeTab === "audit" ? "active" : ""}`, onClick: () => setActiveTab("audit") }, `Audit Trail (${audits.length})`)
              ),
              activeTab === "alerts" && h("div", { className: "tabs" },
                ["all", "critical", "high", "medium"].map((sv) =>
                  h("button", {
                    key: sv,
                    className: `btn btn-sm ${sevFilter === sv ? "btn-primary" : ""}`,
                    onClick: () => setSevFilter(sv),
                  }, sv.toUpperCase())
                )
              )
            ),

            activeTab === "alerts" && h("div", { className: "table-wrap" },
              h("table", null,
                h("thead", null,
                  h("tr", null,
                    h("th", null, "ID"),
                    h("th", null, "Time"),
                    h("th", null, "Severity"),
                    h("th", null, "Score"),
                    h("th", null, "Rule"),
                    h("th", null, "Process (PID)"),
                    h("th", null, "Description"),
                    h("th", null, "Status")
                  )
                ),
                h("tbody", null,
                  filteredAlerts.map((a) =>
                    h("tr", { key: a.id },
                      h("td", { className: "mono" }, `#${a.id}`),
                      h("td", { className: "mono" }, fmtTime(a.created_at)),
                      h("td", null, h("span", { className: `sev sev-${a.severity}` }, a.severity)),
                      h("td", { className: "mono" }, a.risk_score),
                      h("td", { className: "mono" }, a.rule_id),
                      h("td", { className: "mono" }, `${a.process_name || "-"} (${a.pid})`),
                      h("td", null, a.description),
                      h("td", null,
                        a.status === "open"
                          ? h("button", { className: "btn btn-sm", onClick: () => ackAlert(a.id) }, "Acknowledge")
                          : h("span", { style: { color: "var(--ok)", fontWeight: 600 } }, "Acknowledged")
                      )
                    )
                  )
                )
              )
            ),

            activeTab === "events" && h("div", { className: "table-wrap" },
              h("table", null,
                h("thead", null,
                  h("tr", null,
                    h("th", null, "Time"),
                    h("th", null, "Module"),
                    h("th", null, "Event Type"),
                    h("th", null, "PID"),
                    h("th", null, "Process"),
                    h("th", null, "Attributes / Detail")
                  )
                ),
                h("tbody", null,
                  events.map((e, idx) =>
                    h("tr", { key: e.id || idx },
                      h("td", { className: "mono" }, fmtTime(e.occurred_at)),
                      h("td", { className: "mono" }, e.module),
                      h("td", { className: "mono" }, e.event_type),
                      h("td", { className: "mono" }, e.pid),
                      h("td", { className: "mono" }, e.process_name),
                      h("td", { className: "mono" }, e.executable || JSON.stringify(e.attributes || {}))
                    )
                  )
                )
              )
            ),

            activeTab === "audit" && h("div", { className: "table-wrap" },
              h("table", null,
                h("thead", null,
                  h("tr", null,
                    h("th", null, "ID"),
                    h("th", null, "Time"),
                    h("th", null, "Actor"),
                    h("th", null, "Action"),
                    h("th", null, "Target"),
                    h("th", null, "Outcome"),
                    h("th", null, "Details")
                  )
                ),
                h("tbody", null,
                  audits.map((au) =>
                    h("tr", { key: au.id },
                      h("td", { className: "mono" }, `#${au.id}`),
                      h("td", { className: "mono" }, fmtTime(au.created_at)),
                      h("td", { className: "mono" }, au.actor),
                      h("td", { className: "mono" }, au.action),
                      h("td", { className: "mono" }, `${au.target_type}:${au.target_id}`),
                      h("td", null, au.outcome),
                      h("td", { className: "mono" }, JSON.stringify(au.details || {}))
                    )
                  )
                )
              )
            )
          )
        );
      }

      ReactDOM.createRoot(document.getElementById("root")).render(h(App));
    })();
