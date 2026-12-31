import { useEffect, useMemo, useState } from "react";
import type {
  JobDateIndexEntry,
  JobItem,
  JobScope,
  JobsDayData,
  JobsHealthData,
  JobTrack,
} from "../types";

const JOBS_DATA_BASE = `${import.meta.env.BASE_URL}data/jobs`;

type TrackFilter = "all" | JobTrack;
type ScopeFilter = "all" | JobScope;

const TRACK_OPTIONS: { id: TrackFilter; label: string }[] = [
  { id: "all", label: "All Tracks" },
  { id: "ai-security", label: "AI Security" },
  { id: "soc", label: "SOC" },
  { id: "edr", label: "EDR" },
  { id: "others", label: "Others" },
];

const TRACK_LABEL: Record<JobTrack, string> = {
  "ai-security": "AI Security",
  soc: "SOC",
  edr: "EDR",
  others: "Others",
};

const INDIA_FALLBACK_RE =
  /\b(?:india|bengaluru|bangalore|hyderabad|pune|mumbai|delhi|ncr|gurugram|gurgaon|noida|chennai|kolkata|ahmedabad|kochi)\b/i;

function getJobScopes(job: JobItem): JobScope[] {
  if (job.scopes && job.scopes.length > 0) return job.scopes;
  const isIndia =
    (job.regions || []).includes("India") || INDIA_FALLBACK_RE.test(`${job.location} ${job.title}`);
  const isOutside = (job.regions || []).some(
    (r) => r === "Dubai / UAE" || r === "Europe" || r === "Outside / Global"
  );
  if (isIndia && !isOutside) return ["India"];
  if (isIndia && isOutside) return ["India", "Outside India"];
  return ["Outside India"];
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
  const [showFilters, setShowFilters] = useState(false);

  const [loadingIndex, setLoadingIndex] = useState(true);
  const [loadingDay, setLoadingDay] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Core 2-category scope + track + search
  const [scopeFilter, setScopeFilter] = useState<ScopeFilter>("all");
  const [activeTrack, setActiveTrack] = useState<TrackFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");

  // Collapsible secondary filters
  const [seniorityFilter, setSeniorityFilter] = useState("all");
  const [workModeFilter, setWorkModeFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [roleFilter, setRoleFilter] = useState<string | null>(null);
  const [skillFilter, setSkillFilter] = useState<string | null>(null);

  // Drawer
  const [activeJob, setActiveJob] = useState<JobItem | null>(null);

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
        const requested = new URLSearchParams(window.location.search).get("date");
        const availableSet = new Set(datesJson.map((d) => d.date));
        if (requested && availableSet.has(requested)) {
          setSelectedDate(requested);
        } else {
          // Default to "recent" so India & Outside India pools are rich right away
          setSelectedDate("recent");
        }

        if (healthRes && healthRes.ok) {
          const healthJson: JobsHealthData = await healthRes.json();
          if (!cancelled) setHealth(healthJson);
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(err instanceof Error ? err.message : "Failed to load job index.");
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
          throw new Error(`No archived jobs found for ${selectedDate}`);
        }
        const json: JobsDayData = await res.json();
        if (!cancelled) setDayData(json);
      } catch (err) {
        if (!cancelled) {
          setDayData(null);
          setErrorMsg(err instanceof Error ? err.message : "Failed to load jobs.");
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
  const canGoNext = selectedDate !== "recent";

  const goPrevDay = () => {
    if (selectedDate === "recent" && datesIndex.length > 0) {
      setSelectedDate(datesIndex[0].date);
    } else if (currentIdx >= 0 && currentIdx < datesIndex.length - 1) {
      setSelectedDate(datesIndex[currentIdx + 1].date);
    }
  };

  const goNextDay = () => {
    if (selectedDate !== "recent") {
      if (currentIdx === 0) setSelectedDate("recent");
      else if (currentIdx > 0) setSelectedDate(datesIndex[currentIdx - 1].date);
    }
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

  // Live 2-category counts: India vs Outside India
  const scopeCounts = useMemo(() => {
    if (!dayData) return { all: 0, India: 0, "Outside India": 0 };
    if (dayData.briefing.countsByScope) {
      return {
        all: dayData.briefing.totalJobs,
        India: dayData.briefing.countsByScope.India,
        "Outside India": dayData.briefing.countsByScope["Outside India"],
      };
    }
    let india = 0;
    let outside = 0;
    for (const j of dayData.jobs) {
      const sc = getJobScopes(j);
      if (sc.includes("India")) india += 1;
      if (sc.includes("Outside India")) outside += 1;
    }
    return { all: dayData.jobs.length, India: india, "Outside India": outside };
  }, [dayData]);

  // Jobs scoped by India / Outside India (used for track pill counts)
  const scopedJobs = useMemo(() => {
    if (!dayData) return [];
    if (scopeFilter === "all") return dayData.jobs;
    return dayData.jobs.filter((j) => getJobScopes(j).includes(scopeFilter));
  }, [dayData, scopeFilter]);

  const trackCounts = useMemo(() => {
    const counts: Record<TrackFilter, number> = {
      all: scopedJobs.length,
      "ai-security": 0,
      soc: 0,
      edr: 0,
      others: 0,
    };
    for (const j of scopedJobs) {
      counts[j.track] += 1;
    }
    return counts;
  }, [scopedJobs]);

  const seniorityOptions = useMemo(() => {
    if (!dayData) return [];
    return Array.from(new Set(dayData.jobs.map((j) => j.seniority))).sort();
  }, [dayData]);

  const filteredJobs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scopedJobs.filter((job) => {
      if (
        activeTrack !== "all" &&
        job.track !== activeTrack &&
        !job.secondaryTracks.includes(activeTrack)
      ) {
        return false;
      }
      if (seniorityFilter !== "all" && job.seniority !== seniorityFilter) return false;
      if (workModeFilter !== "all" && job.workMode !== workModeFilter) return false;
      if (sourceFilter !== "all" && job.source !== sourceFilter) return false;
      if (roleFilter && job.roleType !== roleFilter) return false;
      if (skillFilter && !job.skills.includes(skillFilter)) return false;
      if (q) {
        const hay = `${job.title} ${job.company} ${job.roleType} ${job.location} ${job.skills.join(" ")} ${(job.certifications || []).join(" ")} ${job.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [
    scopedJobs,
    activeTrack,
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

  const secondaryFilterCount =
    (seniorityFilter !== "all" ? 1 : 0) +
    (workModeFilter !== "all" ? 1 : 0) +
    (sourceFilter !== "all" ? 1 : 0) +
    (roleFilter ? 1 : 0) +
    (skillFilter ? 1 : 0);

  const hasAnyFilter =
    scopeFilter !== "all" ||
    activeTrack !== "all" ||
    searchQuery.trim() !== "" ||
    secondaryFilterCount > 0;

  const clearAllFilters = () => {
    setScopeFilter("all");
    setActiveTrack("all");
    setSearchQuery("");
    setSeniorityFilter("all");
    setWorkModeFilter("all");
    setSourceFilter("all");
    setRoleFilter(null);
    setSkillFilter(null);
  };

  const okSources = health?.sources.filter((s) => s.status === "ok").length ?? 0;
  const totalSources = health?.sources.length ?? 0;

  return (
    <section aria-label="Cybersecurity Jobs">
      {/* Row 1: 2-Category Switch (India / Outside India) + Compact Date Selector */}
      <div className="toolbar">
        <div className="segmented" role="tablist" aria-label="Job location category">
          <button
            type="button"
            role="tab"
            aria-selected={scopeFilter === "all"}
            className={`seg-btn ${scopeFilter === "all" ? "active" : ""}`}
            onClick={() => setScopeFilter("all")}
          >
            All ({scopeCounts.all})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={scopeFilter === "India"}
            className={`seg-btn ${scopeFilter === "India" ? "active" : ""}`}
            onClick={() => setScopeFilter("India")}
          >
            India ({scopeCounts.India})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={scopeFilter === "Outside India"}
            className={`seg-btn ${scopeFilter === "Outside India" ? "active" : ""}`}
            onClick={() => setScopeFilter("Outside India")}
          >
            Outside India ({scopeCounts["Outside India"]})
          </button>
        </div>

        <div className="date-control">
          <button
            type="button"
            className="icon-btn"
            onClick={goPrevDay}
            disabled={!canGoPrev}
            title="Older date ([)"
          >
            ←
          </button>
          <select
            className="minimal-select"
            aria-label="Filter by date"
            value={selectedDate}
            onChange={(e) => setSelectedDate(e.target.value)}
          >
            <option value="recent">All Recent (45d)</option>
            {datesIndex.map((d) => (
              <option key={d.date} value={d.date}>
                {d.date} ({d.count})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="icon-btn"
            onClick={goNextDay}
            disabled={!canGoNext}
            title="Newer date (])"
          >
            →
          </button>

          <button
            type="button"
            className="ghost-btn"
            onClick={() => setShowHealth((v) => !v)}
            title="Job portal health"
            style={{ marginLeft: 4 }}
          >
            <span className="dot dot-ok" aria-hidden="true" />
            <span className="mono">{totalSources > 0 ? `${okSources}/${totalSources}` : "Portals"}</span>
          </button>

          {showHealth && health && (
            <div className="popover" role="dialog" aria-label="Job portals health">
              <div className="popover-head">
                <span>Job Portals ({okSources}/{totalSources})</span>
                <button
                  type="button"
                  className="text-link"
                  onClick={() => setShowHealth(false)}
                >
                  Close
                </button>
              </div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
                Updated {new Date(health.updatedAt).toLocaleString()}
              </div>
              <div className="popover-list">
                {health.sources.map((src) => (
                  <div key={src.name} className="popover-row">
                    <span>{src.name}</span>
                    <span className="mono" style={{ color: "var(--fg-muted)" }}>
                      {src.status === "ok" ? src.matchedCount : "ERR"}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Row 2: Track Pills + Search + Collapsible Filters Button */}
      <div className="toolbar">
        <div className="pill-group" role="tablist" aria-label="Job track">
          {TRACK_OPTIONS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={activeTrack === t.id}
              className={`pill-btn ${activeTrack === t.id ? "active" : ""}`}
              onClick={() => setActiveTrack(t.id)}
            >
              {t.id !== "all" && <span className={`dot dot-${t.id}`} aria-hidden="true" />}
              <span>{t.label}</span>
              <span className="pill-num">{trackCounts[t.id]}</span>
            </button>
          ))}
        </div>

        <input
          type="search"
          className="search-field"
          placeholder="Search role, company, city, skill…"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />

        <button
          type="button"
          className={`ghost-btn ${showFilters || secondaryFilterCount > 0 ? "active" : ""}`}
          onClick={() => setShowFilters((v) => !v)}
        >
          {secondaryFilterCount > 0 ? `Filters (${secondaryFilterCount})` : "Filters"}
        </button>

        {hasAnyFilter && (
          <button type="button" className="ghost-btn" onClick={clearAllFilters}>
            Reset
          </button>
        )}
      </div>

      {/* Collapsible Advanced Filters Panel (Hidden by Default) */}
      {showFilters && dayData && (
        <div className="collapse-panel" aria-label="Advanced job filters">
          <div className="filter-select-row">
            <div>
              <label className="field-label" htmlFor="sel-seniority">Seniority</label>
              <select
                id="sel-seniority"
                className="minimal-select"
                style={{ width: "100%", fontFamily: "var(--font-sans)" }}
                value={seniorityFilter}
                onChange={(e) => setSeniorityFilter(e.target.value)}
              >
                <option value="all">All Seniority</option>
                {seniorityOptions.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="sel-mode">Work Mode</label>
              <select
                id="sel-mode"
                className="minimal-select"
                style={{ width: "100%", fontFamily: "var(--font-sans)" }}
                value={workModeFilter}
                onChange={(e) => setWorkModeFilter(e.target.value)}
              >
                <option value="all">All Modes</option>
                <option value="Remote">Remote</option>
                <option value="Hybrid">Hybrid</option>
                <option value="On-site">On-site</option>
                <option value="Flexible">Flexible</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="sel-board">Portal / Company</label>
              <select
                id="sel-board"
                className="minimal-select"
                style={{ width: "100%", fontFamily: "var(--font-sans)" }}
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
              >
                <option value="all">All Portals ({dayData.briefing.sources.length})</option>
                {dayData.briefing.sources.map((src) => (
                  <option key={src} value={src}>{src}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="collapse-grid">
            <div>
              <span className="field-label">Role Type</span>
              <div className="tag-row">
                {dayData.briefing.topRoles.map(([role, count]) => (
                  <button
                    key={role}
                    type="button"
                    className={`chip ${roleFilter === role ? "active" : ""}`}
                    onClick={() => setRoleFilter(roleFilter === role ? null : role)}
                  >
                    {role} ({count})
                  </button>
                ))}
              </div>
            </div>
            <div>
              <span className="field-label">Skills</span>
              <div className="tag-row">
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
        </div>
      )}

      {/* Slim Result Count Line */}
      {!loadingIndex && dayData && (
        <div className="summary-bar">
          <div className="summary-stats">
            <strong>{loadingDay ? "Loading…" : `${filteredJobs.length} roles`}</strong>
            <span>·</span>
            <span>{scopeFilter === "all" ? "India + Outside India" : scopeFilter}</span>
            <span>·</span>
            <span>{selectedDate === "recent" ? "Last 45 days" : selectedDate}</span>
            {roleFilter && (
              <>
                <span>·</span>
                <span>{roleFilter}</span>
              </>
            )}
            {skillFilter && (
              <>
                <span>·</span>
                <span>{skillFilter}</span>
              </>
            )}
          </div>
          <span className="mono" style={{ fontSize: 11.5 }}>
            {dayData.briefing.remoteCount} remote
          </span>
        </div>
      )}

      {loadingIndex && <div className="empty-state">Loading cybersecurity jobs…</div>}
      {!loadingIndex && errorMsg && <div className="empty-state">{errorMsg}</div>}

      {/* Clean 2-Column Job Grid */}
      {!loadingIndex && dayData && (
        <>
          {filteredJobs.length === 0 ? (
            <div className="empty-state">
              No matching roles for this filter.{" "}
              <button type="button" className="text-link" onClick={clearAllFilters}>
                Reset filters
              </button>
            </div>
          ) : (
            <div className="card-grid">
              {filteredJobs.map((job) => {
                const scopes = getJobScopes(job);
                const scopeBadge =
                  scopes.length === 2 ? "India + Global" : scopes[0];
                return (
                  <article
                    key={job.id}
                    className="card"
                    onClick={() => setActiveJob(job)}
                  >
                    <div>
                      <div className="card-meta-row">
                        <div className="card-meta-left">
                          <span className={`dot dot-${job.track}`} aria-hidden="true" />
                          <span className="card-meta-label">{TRACK_LABEL[job.track]}</span>
                          <span className="chip-plain">{scopeBadge}</span>
                        </div>
                        <span className="card-meta-right">
                          {job.workMode} · {job.seniority}
                        </span>
                      </div>

                      <h3 className="card-title" style={{ marginTop: 10 }}>
                        {job.title}
                      </h3>

                      <p className="card-sub">
                        <strong>{job.company}</strong> · {job.location}
                      </p>

                      <p className="card-excerpt" style={{ marginTop: 8 }}>
                        {job.summary}
                      </p>
                    </div>

                    <div className="card-foot" onClick={(e) => e.stopPropagation()}>
                      <div className="tag-row">
                        {(job.certifications || []).slice(0, 1).map((cert) => (
                          <span key={cert} className="chip-plain mono">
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

                      <div className="card-links">
                        <button
                          type="button"
                          className="text-link"
                          onClick={() => setActiveJob(job)}
                        >
                          Details →
                        </button>
                        <a
                          className="text-link"
                          href={job.url}
                          target="_blank"
                          rel="noreferrer"
                        >
                          Apply ↗
                        </a>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </>
      )}

      {/* Clean Slide-Over Role & JD Drawer */}
      {activeJob && (
        <div
          className="drawer-backdrop"
          onClick={() => setActiveJob(null)}
          role="dialog"
          aria-modal="true"
          aria-label="Job role details"
        >
          <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div className="card-meta-left" style={{ fontSize: 12 }}>
                  <span className={`dot dot-${activeJob.track}`} aria-hidden="true" />
                  <span className="mono" style={{ color: "var(--fg-muted)" }}>
                    {TRACK_LABEL[activeJob.track]} · {activeJob.roleType}
                  </span>
                </div>
                <h2 className="drawer-title">{activeJob.title}</h2>
              </div>
              <button
                type="button"
                className="ghost-btn"
                onClick={() => setActiveJob(null)}
              >
                Esc
              </button>
            </div>

            {activeJob.roleGuide && (
              <div className="drawer-callout">
                <span className="field-label">Role Guide</span>
                {activeJob.roleGuide}
              </div>
            )}

            <div className="meta-grid">
              <div>
                <span className="meta-key">Company</span>
                <span>{activeJob.company}</span>
              </div>
              <div>
                <span className="meta-key">Category</span>
                <span>{getJobScopes(activeJob).join(" · ")}</span>
              </div>
              <div>
                <span className="meta-key">Location &amp; Mode</span>
                <span>{activeJob.location} ({activeJob.workMode})</span>
              </div>
              <div>
                <span className="meta-key">Seniority</span>
                <span>{activeJob.seniority}</span>
              </div>
              <div>
                <span className="meta-key">Source Portal</span>
                <span>{activeJob.source}</span>
              </div>
              <div>
                <span className="meta-key">Posted (UTC)</span>
                <span className="mono">{activeJob.publishedAt.slice(0, 10)}</span>
              </div>
              {activeJob.salary && (
                <div style={{ gridColumn: "1 / -1" }}>
                  <span className="meta-key">Compensation</span>
                  <span>{activeJob.salary}</span>
                </div>
              )}
            </div>

            {activeJob.responsibilities.length > 0 && (
              <div>
                <span className="field-label">Key Responsibilities</span>
                <ul className="jd-bullets">
                  {activeJob.responsibilities.map((bullet, idx) => (
                    <li key={idx}>{bullet}</li>
                  ))}
                </ul>
              </div>
            )}

            {(activeJob.qualifications || []).length > 0 && (
              <div>
                <span className="field-label">Qualifications</span>
                <ul className="jd-bullets">
                  {activeJob.qualifications.map((qual, idx) => (
                    <li key={idx}>{qual}</li>
                  ))}
                </ul>
              </div>
            )}

            {((activeJob.certifications || []).length > 0 || activeJob.skills.length > 0) && (
              <div>
                <span className="field-label">Certifications &amp; Skills</span>
                <div className="tag-row">
                  {(activeJob.certifications || []).map((cert) => (
                    <span key={cert} className="chip-plain mono">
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
              <span className="field-label">Full Description</span>
              <div className="jd-body">
                {activeJob.description.split(/\n\n+/).map((para, idx) => (
                  <p key={idx}>{para}</p>
                ))}
              </div>
            </div>

            {similarJobs.length > 0 && (
              <div>
                <span className="field-label">Similar Roles ({similarJobs.length})</span>
                <div className="related-list">
                  {similarJobs.map((rel) => (
                    <button
                      key={rel.id}
                      type="button"
                      className="related-btn"
                      onClick={() => setActiveJob(rel)}
                    >
                      <div style={{ fontSize: 11.5, color: "var(--fg-muted)", marginBottom: 2 }}>
                        {TRACK_LABEL[rel.track]} · {rel.company} · {getJobScopes(rel).join(", ")}
                      </div>
                      <div style={{ fontSize: 13, fontWeight: 500, color: "var(--fg)" }}>
                        {rel.title}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div style={{ marginTop: "auto", paddingTop: 12 }}>
              <a
                className="cta-btn"
                href={activeJob.url}
                target="_blank"
                rel="noreferrer"
              >
                Apply at {activeJob.company} ↗
              </a>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
