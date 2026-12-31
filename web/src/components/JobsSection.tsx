import { useEffect, useMemo, useState } from "react";
import type {
  JobDateIndexEntry,
  JobItem,
  JobRegion,
  JobsDayData,
  JobsHealthData,
  JobTrack,
} from "../types";

const JOBS_DATA_BASE = `${import.meta.env.BASE_URL}data/jobs`;

type TrackFilter = "all" | JobTrack;
type RegionFilter = "all" | JobRegion;

const TRACK_TABS: { id: TrackFilter; label: string; desc: string }[] = [
  { id: "all", label: "All Jobs", desc: "Every cybersecurity opening on this view" },
  { id: "ai-security", label: "AI Security", desc: "LLM, GenAI, AI Red Team & Model Safety" },
  { id: "soc", label: "SOC", desc: "SecOps, SIEM, DFIR, Incident Response & MDR" },
  { id: "edr", label: "EDR", desc: "Endpoint Detection, XDR & Kernel Sensors" },
  { id: "others", label: "Others", desc: "CloudSec, AppSec, Pentest, IAM & GRC" },
];

const REGION_OPTIONS: { id: RegionFilter; label: string }[] = [
  { id: "all", label: "All Regions" },
  { id: "India", label: "India" },
  { id: "Dubai / UAE", label: "Dubai / UAE" },
  { id: "Europe", label: "Europe" },
  { id: "Outside / Global", label: "Outside / Global" },
];

const TRACK_LABEL: Record<JobTrack, string> = {
  "ai-security": "AI Security",
  soc: "SOC",
  edr: "EDR",
  others: "Others",
};

function formatPrettyDate(isoDate: string): string {
  if (isoDate === "recent") return "All Recent Openings (Last 45 Days)";
  const parts = isoDate.split("-").map(Number);
  if (parts.length !== 3) return isoDate;
  const dt = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2]));
  return dt.toLocaleDateString("en-US", {
    weekday: "long",
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

function findSimilarJobs(target: JobItem, allJobs: JobItem[]): JobItem[] {
  const targetSkills = new Set(target.skills);
  const scored: { job: JobItem; score: number }[] = [];
  for (const job of allJobs) {
    if (job.id === target.id) continue;
    let score = 0;
    if (job.track === target.track) score += 3;
    if (job.roleType === target.roleType) score += 2;
    for (const sk of job.skills) {
      if (targetSkills.has(sk)) score += 1;
    }
    if (score >= 3) scored.push({ job, score });
  }
  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, 4)
    .map((s) => s.job);
}

export default function JobsSection() {
  const [datesIndex, setDatesIndex] = useState<JobDateIndexEntry[]>([]);
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [dayData, setDayData] = useState<JobsDayData | null>(null);
  const [health, setHealth] = useState<JobsHealthData | null>(null);
  const [showHealth, setShowHealth] = useState(false);

  const [loadingIndex, setLoadingIndex] = useState(true);
  const [loadingDay, setLoadingDay] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Filters
  const [activeTrack, setActiveTrack] = useState<TrackFilter>("all");
  const [regionFilter, setRegionFilter] = useState<RegionFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [seniorityFilter, setSeniorityFilter] = useState("all");
  const [workModeFilter, setWorkModeFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [roleFilter, setRoleFilter] = useState<string | null>(null);
  const [skillFilter, setSkillFilter] = useState<string | null>(null);

  // Role & JD Breakdown Drawer
  const [activeJob, setActiveJob] = useState<JobItem | null>(null);

  // Load jobs dates.json & health.json
  useEffect(() => {
    let cancelled = false;
    async function loadManifests() {
      setLoadingIndex(true);
      try {
        const [datesRes, healthRes] = await Promise.all([
          fetch(`${JOBS_DATA_BASE}/dates.json`),
          fetch(`${JOBS_DATA_BASE}/health.json`).catch(() => null),
        ]);
        if (!datesRes.ok) {
          throw new Error(`Could not load ${JOBS_DATA_BASE}/dates.json (${datesRes.status})`);
        }
        const datesJson: JobDateIndexEntry[] = await datesRes.json();
        if (cancelled) return;

        setDatesIndex(datesJson);
        const params = new URLSearchParams(window.location.search);
        const requested = params.get("date");
        const availableSet = new Set(datesJson.map((d) => d.date));
        if (requested === "recent") {
          setSelectedDate("recent");
        } else if (requested && availableSet.has(requested)) {
          setSelectedDate(requested);
        } else if (datesJson.length > 0) {
          setSelectedDate(datesJson[0].date);
        }

        if (healthRes && healthRes.ok) {
          const healthJson: JobsHealthData = await healthRes.json();
          if (!cancelled) setHealth(healthJson);
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(err instanceof Error ? err.message : "Failed to load job dates index.");
        }
      } finally {
        if (!cancelled) setLoadingIndex(false);
      }
    }
    loadManifests();
    return () => {
      cancelled = true;
    };
  }, []);

  // Load selected date JSON (or recent.json) + sync URL ?view=jobs&date=...
  useEffect(() => {
    if (!selectedDate) return;
    let cancelled = false;

    const url = new URL(window.location.href);
    url.searchParams.set("view", "jobs");
    url.searchParams.set("date", selectedDate);
    window.history.replaceState({}, "", url.toString());

    async function loadDay() {
      setLoadingDay(true);
      setErrorMsg(null);
      setActiveJob(null);
      setRoleFilter(null);
      setSkillFilter(null);
      setSourceFilter("all");
      try {
        const targetUrl =
          selectedDate === "recent"
            ? `${JOBS_DATA_BASE}/recent.json`
            : `${JOBS_DATA_BASE}/${selectedDate}.json`;
        const res = await fetch(targetUrl);
        if (!res.ok) {
          throw new Error(`No archived job listings found for ${selectedDate}`);
        }
        const json: JobsDayData = await res.json();
        if (!cancelled) {
          setDayData(json);
        }
      } catch (err) {
        if (!cancelled) {
          setDayData(null);
          setErrorMsg(err instanceof Error ? err.message : "Failed to load job listings.");
        }
      } finally {
        if (!cancelled) setLoadingDay(false);
      }
    }
    loadDay();
    return () => {
      cancelled = true;
    };
  }, [selectedDate]);

  const currentIdx = useMemo(
    () => datesIndex.findIndex((d) => d.date === selectedDate),
    [datesIndex, selectedDate]
  );

  const canGoPrev =
    selectedDate === "recent"
      ? datesIndex.length > 0
      : currentIdx >= 0 && currentIdx < datesIndex.length - 1;
  const canGoNext = selectedDate !== "recent" && currentIdx > 0;

  const goPrevDay = () => {
    if (selectedDate === "recent" && datesIndex.length > 0) {
      setSelectedDate(datesIndex[0].date);
    } else if (currentIdx >= 0 && currentIdx < datesIndex.length - 1) {
      setSelectedDate(datesIndex[currentIdx + 1].date);
    }
  };

  const goNextDay = () => {
    if (canGoNext) setSelectedDate(datesIndex[currentIdx - 1].date);
  };

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setActiveJob(null);
        setShowHealth(false);
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "[") goPrevDay();
      if (e.key === "]") goNextDay();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  });

  const seniorityOptions = useMemo(() => {
    if (!dayData) return [];
    return Array.from(new Set(dayData.jobs.map((j) => j.seniority))).sort();
  }, [dayData]);

  const filteredJobs = useMemo(() => {
    if (!dayData) return [];
    const q = searchQuery.trim().toLowerCase();
    return dayData.jobs.filter((job) => {
      if (
        activeTrack !== "all" &&
        job.track !== activeTrack &&
        !job.secondaryTracks.includes(activeTrack)
      ) {
        return false;
      }
      if (
        regionFilter !== "all" &&
        !(job.regions || []).includes(regionFilter)
      ) {
        return false;
      }
      if (seniorityFilter !== "all" && job.seniority !== seniorityFilter) return false;
      if (workModeFilter !== "all" && job.workMode !== workModeFilter) return false;
      if (sourceFilter !== "all" && job.source !== sourceFilter) return false;
      if (roleFilter && job.roleType !== roleFilter) return false;
      if (skillFilter && !job.skills.includes(skillFilter)) return false;
      if (q) {
        const hay = `${job.title} ${job.company} ${job.roleType} ${job.location} ${(job.regions || []).join(" ")} ${job.skills.join(" ")} ${(job.certifications || []).join(" ")} ${job.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [
    dayData,
    activeTrack,
    regionFilter,
    searchQuery,
    seniorityFilter,
    workModeFilter,
    sourceFilter,
    roleFilter,
    skillFilter,
  ]);

  const similarJobs = useMemo(() => {
    if (!activeJob || !dayData) return [];
    return findSimilarJobs(activeJob, dayData.jobs);
  }, [activeJob, dayData]);

  const okSources = health?.sources.filter((s) => s.status === "ok").length ?? 0;
  const totalSources = health?.sources.length ?? 0;

  const hasActiveFilter =
    activeTrack !== "all" ||
    regionFilter !== "all" ||
    searchQuery.trim() !== "" ||
    seniorityFilter !== "all" ||
    workModeFilter !== "all" ||
    sourceFilter !== "all" ||
    roleFilter !== null ||
    skillFilter !== null;

  const clearAllFilters = () => {
    setActiveTrack("all");
    setRegionFilter("all");
    setSearchQuery("");
    setSeniorityFilter("all");
    setWorkModeFilter("all");
    setSourceFilter("all");
    setRoleFilter(null);
    setSkillFilter(null);
  };

  return (
    <section aria-label="Date-Based Cybersecurity Jobs Portal">
      {/* Date Navigator */}
      <nav className="date-nav" aria-label="Job date navigation">
        <button
          type="button"
          className="nav-btn"
          onClick={goPrevDay}
          disabled={!canGoPrev}
          title="Previous day ([)"
        >
          ← Prev
        </button>

        <input
          type="date"
          className="date-picker"
          aria-label="Jump to job date"
          value={selectedDate === "recent" ? "" : selectedDate}
          min={datesIndex.length > 0 ? datesIndex[datesIndex.length - 1].date : undefined}
          max={datesIndex.length > 0 ? datesIndex[0].date : undefined}
          onChange={(e) => {
            if (e.target.value) setSelectedDate(e.target.value);
          }}
        />

        <div className="date-pills">
          <button
            type="button"
            className={`date-pill ${selectedDate === "recent" ? "active" : ""}`}
            onClick={() => setSelectedDate("recent")}
            title="Combine recent openings across all dates"
          >
            <span>All Recent</span>
          </button>
          {datesIndex.slice(0, 7).map((d) => (
            <button
              key={d.date}
              type="button"
              className={`date-pill ${selectedDate === d.date ? "active" : ""}`}
              onClick={() => setSelectedDate(d.date)}
            >
              <span>{d.date.slice(5)}</span>
              <span className="pill-count">({d.count})</span>
            </button>
          ))}
        </div>

        <button
          type="button"
          className="nav-btn"
          onClick={goNextDay}
          disabled={!canGoNext}
          title="Next day (])"
        >
          Next →
        </button>

        {datesIndex.length > 0 && selectedDate !== datesIndex[0].date && (
          <button
            type="button"
            className="nav-btn"
            onClick={() => setSelectedDate(datesIndex[0].date)}
          >
            Latest Date
          </button>
        )}

        <div style={{ position: "relative" }}>
          <button
            type="button"
            className="health-btn"
            onClick={() => setShowHealth((v) => !v)}
            title="Inspect internet job portals queried"
          >
            <span>Job Portals:</span>
            <span style={{ color: "var(--ok)" }}>
              {totalSources > 0 ? `${okSources}/${totalSources} OK` : "Sample"}
            </span>
          </button>

          {showHealth && health && (
            <div className="health-popover" role="dialog" aria-label="Job Sources Health">
              <div className="health-header">
                <span>Job Portals Queried ({health.mode})</span>
                <button
                  type="button"
                  className="action-link"
                  onClick={() => setShowHealth(false)}
                >
                  Close
                </button>
              </div>
              <div className="day-meta" style={{ marginBottom: 8 }}>
                Updated: {new Date(health.updatedAt).toLocaleString()}
              </div>
              <div className="health-list">
                {health.sources.map((src) => (
                  <div key={src.name} className="health-row">
                    <span>
                      {src.name}{" "}
                      <span className="day-meta">({src.type})</span>
                    </span>
                    <span
                      style={{
                        fontFamily: "var(--font-mono)",
                        color: src.status === "ok" ? "var(--ok)" : "var(--crit)",
                      }}
                    >
                      {src.status === "ok" ? `${src.matchedCount} sec jobs` : "ERR"}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </nav>

      {/* Loading / Error states */}
      {loadingIndex && <div className="empty-state">Loading available job dates…</div>}

      {!loadingIndex && errorMsg && (
        <div className="empty-state">
          <p style={{ margin: "0 0 8px", fontWeight: 700, color: "var(--fg)" }}>{errorMsg}</p>
          <p style={{ margin: 0, fontSize: "0.85rem" }}>
            Run <code>python pipeline/ingest_jobs.py</code> to pull fresh job listings.
          </p>
        </div>
      )}

      {/* Main Jobs Day Content */}
      {!loadingIndex && dayData && (
        <>
          {/* Track Switcher Tabs: All Jobs, AI Security, SOC, EDR, Others */}
          <div className="track-tabs" role="tablist" aria-label="Cybersecurity job tracks">
            {TRACK_TABS.map((tab) => {
              const count =
                tab.id === "all"
                  ? dayData.briefing.totalJobs
                  : dayData.briefing.countsByTrack[tab.id] ?? 0;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTrack === tab.id}
                  className={`track-tab ${activeTrack === tab.id ? "active" : ""}`}
                  onClick={() => setActiveTrack(tab.id)}
                >
                  <div className="track-tab-top">
                    <span className="track-tab-name">{tab.label}</span>
                    <span className="track-tab-count">{count}</span>
                  </div>
                  <div className="track-tab-desc">{tab.desc}</div>
                </button>
              );
            })}
          </div>

          {/* Region Quick-Filter Bar: India, Dubai / UAE, Europe, Outside / Global */}
          <div className="region-bar" role="group" aria-label="Filter by region">
            <span className="section-label" style={{ margin: 0, marginRight: 4 }}>
              Regions:
            </span>
            {REGION_OPTIONS.map((reg) => {
              const cnt =
                reg.id === "all"
                  ? dayData.briefing.totalJobs
                  : dayData.briefing.countsByRegion?.[reg.id] ?? 0;
              return (
                <button
                  key={reg.id}
                  type="button"
                  className={`region-pill ${regionFilter === reg.id ? "active" : ""}`}
                  onClick={() => setRegionFilter(reg.id)}
                >
                  <span>{reg.label}</span>
                  <span className="pill-count">({cnt})</span>
                </button>
              );
            })}
          </div>

          {/* Daily Job Context & Role Archetypes */}
          <section className="briefing-panel" aria-label="Daily Jobs Context">
            <div className="briefing-top">
              <div>
                <h2 className="day-heading">
                  Cyber Jobs · {formatPrettyDate(dayData.date)}
                </h2>
                <div className="day-meta">
                  {dayData.date === "recent" ? "Combined recent feed" : `Date bucket: ${dayData.date}`} ·{" "}
                  {dayData.briefing.remoteCount} remote roles · {dayData.briefing.sources.length} active boards
                </div>
              </div>

              <div className="kpi-strip">
                <div className="kpi-box">
                  <div className="kpi-val">{dayData.briefing.totalJobs}</div>
                  <div className="kpi-lbl">Total Roles</div>
                </div>
                <div className="kpi-box">
                  <div className="kpi-val accent">
                    {dayData.briefing.countsByTrack["ai-security"]}
                  </div>
                  <div className="kpi-lbl">AI Security</div>
                </div>
                <div className="kpi-box">
                  <div className="kpi-val">{dayData.briefing.countsByTrack.soc}</div>
                  <div className="kpi-lbl">SOC / IR</div>
                </div>
                <div className="kpi-box">
                  <div className="kpi-val">{dayData.briefing.countsByTrack.edr}</div>
                  <div className="kpi-lbl">EDR / XDR</div>
                </div>
              </div>
            </div>

            <div className="briefing-grid">
              <div>
                <h3 className="section-label">Identified Roles ({dayData.date})</h3>
                <div className="chip-wrap">
                  {dayData.briefing.topRoles.map(([role, count]) => (
                    <button
                      key={role}
                      type="button"
                      className={`chip role-pill ${roleFilter === role ? "active" : ""}`}
                      onClick={() => setRoleFilter(roleFilter === role ? null : role)}
                    >
                      {role} ({count})
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="section-label">Top Skills Requested</h3>
                <div className="chip-wrap">
                  {dayData.briefing.topSkills.map(([sk, count]) => (
                    <button
                      key={sk}
                      type="button"
                      className={`chip ${skillFilter === sk ? "active" : ""}`}
                      onClick={() => setSkillFilter(skillFilter === sk ? null : sk)}
                    >
                      {sk} ({count})
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </section>

          {/* Search & Attribute Filters */}
          <section className="filter-bar" aria-label="Filter jobs">
            <input
              type="search"
              className="search-input"
              placeholder="Search title, company, role, India/Dubai/Europe, skills, certs…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />

            <select
              className="source-select"
              aria-label="Filter by seniority"
              value={seniorityFilter}
              onChange={(e) => setSeniorityFilter(e.target.value)}
            >
              <option value="all">All Seniority</option>
              {seniorityOptions.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>

            <select
              className="source-select"
              aria-label="Filter by work mode"
              value={workModeFilter}
              onChange={(e) => setWorkModeFilter(e.target.value)}
            >
              <option value="all">All Work Modes</option>
              <option value="Remote">Remote</option>
              <option value="Hybrid">Hybrid</option>
              <option value="On-site">On-site</option>
              <option value="Flexible">Flexible</option>
            </select>

            <select
              className="source-select"
              aria-label="Filter by job board"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
            >
              <option value="all">All Boards ({dayData.briefing.sources.length})</option>
              {dayData.briefing.sources.map((src) => (
                <option key={src} value={src}>
                  {src}
                </option>
              ))}
            </select>

            {hasActiveFilter && (
              <button type="button" className="nav-btn" onClick={clearAllFilters}>
                Clear
              </button>
            )}
          </section>

          <div className="feed-meta-bar">
            <span>
              {loadingDay
                ? "Loading day…"
                : `Showing ${filteredJobs.length} of ${dayData.jobs.length} cybersecurity openings`}
            </span>
            {regionFilter !== "all" && <span>Region: {regionFilter}</span>}
            {roleFilter && <span>Role: {roleFilter}</span>}
            {skillFilter && <span>Skill: {skillFilter}</span>}
          </div>

          {/* Jobs Grid */}
          {filteredJobs.length === 0 ? (
            <div className="empty-state">
              No matching cybersecurity jobs for this filter on {dayData.date}.{" "}
              {selectedDate !== "recent" && (
                <>
                  Try switching to{" "}
                  <button
                    type="button"
                    className="action-link"
                    onClick={() => setSelectedDate("recent")}
                  >
                    All Recent
                  </button>{" "}
                  or{" "}
                </>
              )}
              <button type="button" className="action-link" onClick={clearAllFilters}>
                Reset filters
              </button>
              .
            </div>
          ) : (
            <main className="articles-grid">
              {filteredJobs.map((job) => (
                <article
                  key={job.id}
                  className="story-card"
                  onClick={() => setActiveJob(job)}
                >
                  <div>
                    <div className="story-top">
                      <div className="story-source-group">
                        <span className={`track-badge track-${job.track}`}>
                          {TRACK_LABEL[job.track]}
                        </span>
                        <span className="chip-static">{job.roleType}</span>
                      </div>
                      <span className="story-time">
                        {job.workMode} · {job.seniority}
                      </span>
                    </div>

                    <h3 className="story-title" style={{ marginTop: 8 }}>
                      {job.title}
                    </h3>

                    <div className="job-company-line">
                      <strong>{job.company}</strong> · {job.location}
                      {job.salary ? ` · ${job.salary}` : ""}
                    </div>

                    <p className="story-summary" style={{ marginTop: 6 }}>
                      {job.summary}
                    </p>
                  </div>

                  <div className="story-footer" onClick={(e) => e.stopPropagation()}>
                    <div className="chip-wrap">
                      {(job.regions || []).slice(0, 2).map((reg) => (
                        <button
                          key={reg}
                          type="button"
                          className={`chip ${regionFilter === reg ? "active" : ""}`}
                          onClick={() => setRegionFilter(regionFilter === reg ? "all" : reg)}
                        >
                          {reg}
                        </button>
                      ))}
                      {(job.certifications || []).slice(0, 2).map((cert) => (
                        <span key={cert} className="cert-chip">
                          {cert}
                        </span>
                      ))}
                      {job.skills.slice(0, 3).map((sk) => (
                        <button
                          key={sk}
                          type="button"
                          className={`chip ${skillFilter === sk ? "active" : ""}`}
                          onClick={() => setSkillFilter(skillFilter === sk ? null : sk)}
                        >
                          {sk}
                        </button>
                      ))}
                    </div>

                    <div className="story-actions">
                      <button
                        type="button"
                        className="action-link"
                        onClick={() => setActiveJob(job)}
                      >
                        Role &amp; JD Breakdown
                      </button>
                      <a
                        className="action-link"
                        href={job.url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Apply ↗
                      </a>
                    </div>
                  </div>
                </article>
              ))}
            </main>
          )}
        </>
      )}

      {/* Role & Job Description Breakdown Drawer */}
      {activeJob && (
        <div
          className="drawer-backdrop"
          onClick={() => setActiveJob(null)}
          role="dialog"
          aria-modal="true"
          aria-label="Role and Job Description Breakdown"
        >
          <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                  <span className={`track-badge track-${activeJob.track}`}>
                    {TRACK_LABEL[activeJob.track]}
                  </span>
                  <span className="chip-static">{activeJob.roleType}</span>
                </div>
                <h2 className="drawer-title" style={{ marginTop: 8 }}>
                  {activeJob.title}
                </h2>
              </div>
              <button
                type="button"
                className="drawer-close"
                onClick={() => setActiveJob(null)}
              >
                Esc ✕
              </button>
            </div>

            {activeJob.roleGuide && (
              <div className="role-guide-box">
                <span className="section-label" style={{ marginBottom: 4, display: "block" }}>
                  Role Guide · {activeJob.roleType}
                </span>
                <div>{activeJob.roleGuide}</div>
              </div>
            )}

            <div className="drawer-meta-grid">
              <div>
                <span className="drawer-meta-label">Company</span>
                <strong>{activeJob.company}</strong>
              </div>
              <div>
                <span className="drawer-meta-label">Regions</span>
                <strong>{(activeJob.regions || []).join(", ")}</strong>
              </div>
              <div>
                <span className="drawer-meta-label">Location &amp; Mode</span>
                <strong>
                  {activeJob.location} ({activeJob.workMode})
                </strong>
              </div>
              <div>
                <span className="drawer-meta-label">Seniority</span>
                <strong>{activeJob.seniority}</strong>
              </div>
              <div>
                <span className="drawer-meta-label">Source Portal</span>
                <strong>{activeJob.source}</strong>
              </div>
              <div>
                <span className="drawer-meta-label">Posted Date (UTC)</span>
                <strong style={{ fontFamily: "var(--font-mono)" }}>
                  {activeJob.publishedAt.slice(0, 10)}
                </strong>
              </div>
              {activeJob.salary && (
                <div style={{ gridColumn: "1 / -1" }}>
                  <span className="drawer-meta-label">Compensation</span>
                  <strong>{activeJob.salary}</strong>
                </div>
              )}
            </div>

            {activeJob.responsibilities.length > 0 && (
              <div>
                <h3 className="section-label">What This Role Does (Key Responsibilities)</h3>
                <ul className="jd-bullets">
                  {activeJob.responsibilities.map((bullet, idx) => (
                    <li key={idx}>{bullet}</li>
                  ))}
                </ul>
              </div>
            )}

            {(activeJob.qualifications || []).length > 0 && (
              <div>
                <h3 className="section-label">Key Qualifications &amp; Requirements</h3>
                <ul className="jd-bullets">
                  {activeJob.qualifications.map((qual, idx) => (
                    <li key={idx}>{qual}</li>
                  ))}
                </ul>
              </div>
            )}

            {((activeJob.certifications || []).length > 0 || activeJob.skills.length > 0) && (
              <div>
                <h3 className="section-label">Certifications &amp; Skills Detected</h3>
                <div className="chip-wrap">
                  {(activeJob.certifications || []).map((cert) => (
                    <span key={cert} className="cert-chip">
                      {cert}
                    </span>
                  ))}
                  {activeJob.skills.map((sk) => (
                    <button
                      key={sk}
                      type="button"
                      className="chip"
                      onClick={() => {
                        setSkillFilter(sk);
                        setActiveJob(null);
                      }}
                    >
                      {sk}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div>
              <h3 className="section-label">Full Job Description</h3>
              <div className="jd-body">
                {activeJob.description.split(/\n\n+/).map((para, idx) => (
                  <p key={idx}>{para}</p>
                ))}
              </div>
            </div>

            {similarJobs.length > 0 && (
              <div>
                <h3 className="section-label">
                  Similar Roles ({similarJobs.length})
                </h3>
                <div className="related-list">
                  {similarJobs.map((rel) => (
                    <button
                      key={rel.id}
                      type="button"
                      className="related-card"
                      onClick={() => setActiveJob(rel)}
                    >
                      <div className="day-meta" style={{ marginBottom: 3 }}>
                        {TRACK_LABEL[rel.track]} · {rel.company} · {(rel.regions || []).join(", ")}
                      </div>
                      <div style={{ fontWeight: 600, fontSize: "0.88rem" }}>{rel.title}</div>
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div style={{ marginTop: "auto", paddingTop: 12 }}>
              <a
                className="primary-cta"
                href={activeJob.url}
                target="_blank"
                rel="noreferrer"
              >
                Apply Directly at {activeJob.company} ↗
              </a>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
