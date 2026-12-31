import { useEffect, useMemo, useState } from "react";
import JobsSection from "./components/JobsSection";
import type {
  Article,
  DateIndexEntry,
  DayData,
  HealthData,
  PortalView,
  Severity,
  ThemeId,
} from "./types";

const DATA_BASE = `${import.meta.env.BASE_URL}data`;

const THEME_OPTIONS: { id: ThemeId; label: string }[] = [
  { id: "soc", label: "SOC Dark" },
  { id: "editorial", label: "Editorial" },
  { id: "minimal", label: "Minimal" },
];

const CATEGORY_OPTIONS = [
  { id: "all", label: "All" },
  { id: "news", label: "News" },
  { id: "advisory", label: "CISA KEV" },
  { id: "research", label: "Research" },
  { id: "investigations", label: "Investigations" },
  { id: "cve-only", label: "CVE Only" },
];

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "into", "over",
  "after", "amid", "using", "about", "new", "via", "how", "why", "are",
  "was", "have", "has", "been", "more", "than", "now", "your", "all",
]);

function formatPrettyDate(isoDate: string): string {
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

function formatUtcTime(isoTimestamp: string): string {
  const dt = new Date(isoTimestamp);
  if (Number.isNaN(dt.getTime())) return isoTimestamp;
  return dt.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    timeZone: "UTC",
  }) + " UTC";
}

function severityClass(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "sev-critical";
    case "high":
      return "sev-high";
    case "medium":
      return "sev-medium";
    default:
      return "sev-info";
  }
}

function extractKeywords(text: string): Set<string> {
  const words = text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 4 && !STOP_WORDS.has(w));
  return new Set(words);
}

function findRelatedArticles(target: Article, allItems: Article[]): Article[] {
  const targetCves = new Set(target.cves);
  const targetWords = extractKeywords(target.title);
  const targetTags = new Set(target.tags);

  const scored: { item: Article; score: number }[] = [];
  for (const item of allItems) {
    if (item.id === target.id) continue;
    let score = 0;

    for (const cve of item.cves) {
      if (targetCves.has(cve)) score += 10;
    }

    let wordOverlap = 0;
    for (const w of extractKeywords(item.title)) {
      if (targetWords.has(w)) wordOverlap += 1;
    }
    if (wordOverlap >= 2) score += wordOverlap * 2;

    let tagOverlap = 0;
    for (const t of item.tags) {
      if (targetTags.has(t)) tagOverlap += 1;
    }
    if (tagOverlap >= 2) score += tagOverlap;

    if (score >= 4) {
      scored.push({ item, score });
    }
  }

  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, 5)
    .map((s) => s.item);
}

export default function App() {
  const [view, setView] = useState<PortalView>(() => {
    const p = new URLSearchParams(window.location.search).get("view");
    return p === "jobs" ? "jobs" : "news";
  });

  const [theme, setTheme] = useState<ThemeId>(() => {
    const saved = localStorage.getItem("cyberdaily-theme");
    return saved === "editorial" || saved === "minimal" || saved === "soc"
      ? saved
      : "soc";
  });

  const [datesIndex, setDatesIndex] = useState<DateIndexEntry[]>([]);
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [dayData, setDayData] = useState<DayData | null>(null);
  const [health, setHealth] = useState<HealthData | null>(null);
  const [showHealth, setShowHealth] = useState(false);

  const [loadingIndex, setLoadingIndex] = useState(true);
  const [loadingDay, setLoadingDay] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [cveFilter, setCveFilter] = useState<string | null>(null);
  const [tagFilter, setTagFilter] = useState<string | null>(null);

  // Context Drawer
  const [activeStory, setActiveStory] = useState<Article | null>(null);

  // Apply theme attribute to <html>
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("cyberdaily-theme", theme);
  }, [theme]);

  // Sync ?view=news|jobs
  useEffect(() => {
    const url = new URL(window.location.href);
    url.searchParams.set("view", view);
    if (view === "news" && selectedDate) {
      url.searchParams.set("date", selectedDate);
    }
    window.history.replaceState({}, "", url.toString());
  }, [view, selectedDate]);

  // Initial load: dates.json + health.json
  useEffect(() => {
    let cancelled = false;
    async function loadManifests() {
      setLoadingIndex(true);
      try {
        const [datesRes, healthRes] = await Promise.all([
          fetch(`${DATA_BASE}/dates.json`),
          fetch(`${DATA_BASE}/health.json`).catch(() => null),
        ]);
        if (!datesRes.ok) {
          throw new Error(`Could not load ${DATA_BASE}/dates.json (${datesRes.status})`);
        }
        const datesJson: DateIndexEntry[] = await datesRes.json();
        if (cancelled) return;

        setDatesIndex(datesJson);
        const params = new URLSearchParams(window.location.search);
        const requested = params.get("date");
        const availableSet = new Set(datesJson.map((d) => d.date));
        if (requested && availableSet.has(requested)) {
          setSelectedDate(requested);
        } else if (datesJson.length > 0) {
          setSelectedDate(datesJson[0].date);
        }

        if (healthRes && healthRes.ok) {
          const healthJson: HealthData = await healthRes.json();
          if (!cancelled) setHealth(healthJson);
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(err instanceof Error ? err.message : "Failed to load feed index.");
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

  // Load selected date JSON for Threat News
  useEffect(() => {
    if (!selectedDate) return;
    let cancelled = false;

    async function loadDay() {
      setLoadingDay(true);
      setErrorMsg(null);
      setActiveStory(null);
      setCveFilter(null);
      setTagFilter(null);
      setSourceFilter("all");
      try {
        const res = await fetch(`${DATA_BASE}/${selectedDate}.json`);
        if (!res.ok) {
          throw new Error(`No archived dataset found for ${selectedDate}`);
        }
        const json: DayData = await res.json();
        if (!cancelled) {
          setDayData(json);
        }
      } catch (err) {
        if (!cancelled) {
          setDayData(null);
          setErrorMsg(err instanceof Error ? err.message : "Failed to load day data.");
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

  const canGoPrev = currentIdx >= 0 && currentIdx < datesIndex.length - 1;
  const canGoNext = currentIdx > 0;

  const goPrevDay = () => {
    if (canGoPrev) setSelectedDate(datesIndex[currentIdx + 1].date);
  };

  const goNextDay = () => {
    if (canGoNext) setSelectedDate(datesIndex[currentIdx - 1].date);
  };

  // Keyboard shortcuts only when in News view (JobsSection binds its own)
  useEffect(() => {
    if (view !== "news") return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setActiveStory(null);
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

  const filteredItems = useMemo(() => {
    if (!dayData) return [];
    const q = searchQuery.trim().toLowerCase();
    return dayData.items.filter((item) => {
      if (categoryFilter === "cve-only" && item.cves.length === 0) return false;
      if (
        categoryFilter !== "all" &&
        categoryFilter !== "cve-only" &&
        item.category !== categoryFilter
      ) {
        return false;
      }
      if (sourceFilter !== "all" && item.source !== sourceFilter) return false;
      if (cveFilter && !item.cves.includes(cveFilter)) return false;
      if (tagFilter && !item.tags.includes(tagFilter)) return false;
      if (q) {
        const hay = `${item.title} ${item.summary} ${item.source} ${item.cves.join(" ")} ${item.tags.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [dayData, searchQuery, categoryFilter, sourceFilter, cveFilter, tagFilter]);

  const relatedStories = useMemo(() => {
    if (!activeStory || !dayData) return [];
    return findRelatedArticles(activeStory, dayData.items);
  }, [activeStory, dayData]);

  const okFeeds = health?.feeds.filter((f) => f.status === "ok").length ?? 0;
  const totalFeeds = health?.feeds.length ?? 0;
  const hasActiveFilter =
    searchQuery.trim() !== "" ||
    categoryFilter !== "all" ||
    sourceFilter !== "all" ||
    cveFilter !== null ||
    tagFilter !== null;

  const clearAllFilters = () => {
    setSearchQuery("");
    setCategoryFilter("all");
    setSourceFilter("all");
    setCveFilter(null);
    setTagFilter(null);
  };

  return (
    <div className="app-shell">
      {/* Top Bar */}
      <header className="topbar">
        <div className="brand">
          <h1 className="brand-title">
            <span className="brand-dot" aria-hidden="true" />
            {theme === "editorial" ? "The Cyber Daily Gazette" : "CyberDaily // Intel & Jobs"}
          </h1>
          <p className="brand-sub">
            Date-indexed cybersecurity news, CISA KEV advisories &amp; security job tracks
          </p>
        </div>

        <div className="topbar-controls">
          <div className="view-switcher" role="tablist" aria-label="Portal sections">
            <button
              type="button"
              role="tab"
              aria-selected={view === "news"}
              className={`view-btn ${view === "news" ? "active" : ""}`}
              onClick={() => setView("news")}
            >
              Threat News
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={view === "jobs"}
              className={`view-btn ${view === "jobs" ? "active" : ""}`}
              onClick={() => setView("jobs")}
            >
              Cyber Jobs
            </button>
          </div>

          <div className="theme-switcher" role="group" aria-label="Theme selector">
            {THEME_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                className={`theme-btn ${theme === opt.id ? "active" : ""}`}
                onClick={() => setTheme(opt.id)}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {view === "news" && (
            <>
              <button
                type="button"
                className="health-btn"
                onClick={() => setShowHealth((v) => !v)}
                title="Inspect feed collector health"
              >
                <span>Feeds:</span>
                <span style={{ color: "var(--ok)" }}>
                  {totalFeeds > 0 ? `${okFeeds}/${totalFeeds} OK` : "Sample"}
                </span>
              </button>

              {showHealth && health && (
                <div className="health-popover" role="dialog" aria-label="Feed Health Status">
                  <div className="health-header">
                    <span>Ingestion Health ({health.mode})</span>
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
                    {health.feeds.length === 0 ? (
                      <div className="day-meta">Running on offline sample dataset.</div>
                    ) : (
                      health.feeds.map((f) => (
                        <div key={f.name} className="health-row">
                          <span>{f.name}</span>
                          <span
                            style={{
                              fontFamily: "var(--font-mono)",
                              color: f.status === "ok" ? "var(--ok)" : "var(--crit)",
                            }}
                          >
                            {f.status === "ok" ? `${f.count} items` : "ERROR"}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </header>

      {view === "jobs" ? (
        <JobsSection />
      ) : (
        <>
          {/* Date Navigator */}
          <nav className="date-nav" aria-label="Date navigation">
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
              aria-label="Jump to date"
              value={selectedDate}
              min={datesIndex.length > 0 ? datesIndex[datesIndex.length - 1].date : undefined}
              max={datesIndex.length > 0 ? datesIndex[0].date : undefined}
              onChange={(e) => {
                if (e.target.value) setSelectedDate(e.target.value);
              }}
            />

            <div className="date-pills">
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
                Latest
              </button>
            )}
          </nav>

          {/* Loading / Error states */}
          {loadingIndex && <div className="empty-state">Loading available dates…</div>}

          {!loadingIndex && errorMsg && (
            <div className="empty-state">
              <p style={{ margin: "0 0 8px", fontWeight: 700, color: "var(--fg)" }}>{errorMsg}</p>
              <p style={{ margin: 0, fontSize: "0.85rem" }}>
                Run <code>python pipeline/ingest.py</code> to pull fresh feeds for this date.
              </p>
            </div>
          )}

          {/* Main Day Content */}
          {!loadingIndex && dayData && (
            <>
              <section className="briefing-panel" aria-label="Daily Briefing">
                <div className="briefing-top">
                  <div>
                    <h2 className="day-heading">{formatPrettyDate(dayData.date)}</h2>
                    <div className="day-meta">
                      Snapshot date: {dayData.date} · Keys: [ Prev / ] Next
                    </div>
                  </div>

                  <div className="kpi-strip">
                    <div className="kpi-box">
                      <div className="kpi-val">{dayData.briefing.totalItems}</div>
                      <div className="kpi-lbl">Stories</div>
                    </div>
                    <div className="kpi-box">
                      <div className="kpi-val crit">{dayData.briefing.criticalCount}</div>
                      <div className="kpi-lbl">Critical / KEV</div>
                    </div>
                    <div className="kpi-box">
                      <div className="kpi-val accent">{dayData.briefing.cveCount}</div>
                      <div className="kpi-lbl">Unique CVEs</div>
                    </div>
                    <div className="kpi-box">
                      <div className="kpi-val">{dayData.briefing.sources.length}</div>
                      <div className="kpi-lbl">Sources</div>
                    </div>
                  </div>
                </div>

                <div className="briefing-grid">
                  <div>
                    <h3 className="section-label">Top Signals for {dayData.date}</h3>
                    <ul className="highlights-list">
                      {dayData.briefing.highlights.map((h, i) => (
                        <li key={i} className="highlight-item">
                          <span className={`sev-badge ${severityClass(h.severity)}`}>
                            {h.severity}
                          </span>
                          <span>
                            <a href={h.url} target="_blank" rel="noreferrer">
                              {h.title}
                            </a>{" "}
                            <span className="highlight-source">({h.source})</span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <h3 className="section-label">Quick Context Filters (CVEs &amp; Topics)</h3>
                    <div className="chip-wrap">
                      {dayData.briefing.topCves.map((cve) => (
                        <button
                          key={cve}
                          type="button"
                          className={`chip cve ${cveFilter === cve ? "active" : ""}`}
                          onClick={() => setCveFilter(cveFilter === cve ? null : cve)}
                        >
                          {cve}
                        </button>
                      ))}
                      {dayData.briefing.topTags.map(([tag, count]) => (
                        <button
                          key={tag}
                          type="button"
                          className={`chip ${tagFilter === tag ? "active" : ""}`}
                          onClick={() => setTagFilter(tagFilter === tag ? null : tag)}
                        >
                          #{tag} ({count})
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </section>

              <section className="filter-bar" aria-label="Filter stories">
                <input
                  type="search"
                  className="search-input"
                  placeholder="Search headlines, CVEs, vendors, tags…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />

                <div className="cat-pills">
                  {CATEGORY_OPTIONS.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      className={`cat-btn ${categoryFilter === c.id ? "active" : ""}`}
                      onClick={() => setCategoryFilter(c.id)}
                    >
                      {c.label}
                    </button>
                  ))}
                </div>

                <select
                  className="source-select"
                  aria-label="Filter by source"
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value)}
                >
                  <option value="all">All sources ({dayData.briefing.sources.length})</option>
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
                    : `Showing ${filteredItems.length} of ${dayData.items.length} stories`}
                </span>
                {cveFilter && <span>Filtered by {cveFilter}</span>}
                {tagFilter && <span>Filtered by #{tagFilter}</span>}
              </div>

              {filteredItems.length === 0 ? (
                <div className="empty-state">
                  No stories match your current filters on {dayData.date}.{" "}
                  <button type="button" className="action-link" onClick={clearAllFilters}>
                    Reset filters
                  </button>
                </div>
              ) : (
                <main className="articles-grid">
                  {filteredItems.map((item) => (
                    <article
                      key={item.id}
                      className="story-card"
                      onClick={() => setActiveStory(item)}
                    >
                      <div>
                        <div className="story-top">
                          <div className="story-source-group">
                            <span className={`sev-badge ${severityClass(item.severity)}`}>
                              {item.severity}
                            </span>
                            <span className="story-source">{item.source}</span>
                          </div>
                          <span className="story-time">{formatUtcTime(item.publishedAt)}</span>
                        </div>

                        <h3 className="story-title" style={{ marginTop: 8 }}>
                          {item.title}
                        </h3>

                        <p className="story-summary" style={{ marginTop: 6 }}>
                          {item.summary}
                        </p>
                      </div>

                      <div className="story-footer" onClick={(e) => e.stopPropagation()}>
                        <div className="chip-wrap">
                          {item.cves.slice(0, 3).map((cve) => (
                            <button
                              key={cve}
                              type="button"
                              className={`chip cve ${cveFilter === cve ? "active" : ""}`}
                              onClick={() => setCveFilter(cveFilter === cve ? null : cve)}
                            >
                              {cve}
                            </button>
                          ))}
                          {item.tags.slice(0, 3).map((tag) => (
                            <button
                              key={tag}
                              type="button"
                              className={`chip ${tagFilter === tag ? "active" : ""}`}
                              onClick={() => setTagFilter(tagFilter === tag ? null : tag)}
                            >
                              #{tag}
                            </button>
                          ))}
                        </div>

                        <div className="story-actions">
                          <button
                            type="button"
                            className="action-link"
                            onClick={() => setActiveStory(item)}
                          >
                            View Context
                          </button>
                          <a
                            className="action-link"
                            href={item.url}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Read Original ↗
                          </a>
                        </div>
                      </div>
                    </article>
                  ))}
                </main>
              )}
            </>
          )}

          {/* Story Context Drawer */}
          {activeStory && (
            <div
              className="drawer-backdrop"
              onClick={() => setActiveStory(null)}
              role="dialog"
              aria-modal="true"
              aria-label="Story context drawer"
            >
              <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
                <div className="drawer-head">
                  <div>
                    <span className={`sev-badge ${severityClass(activeStory.severity)}`}>
                      {activeStory.severity} · {activeStory.category}
                    </span>
                    <h2 className="drawer-title" style={{ marginTop: 8 }}>
                      {activeStory.title}
                    </h2>
                  </div>
                  <button
                    type="button"
                    className="drawer-close"
                    onClick={() => setActiveStory(null)}
                  >
                    Esc ✕
                  </button>
                </div>

                <div className="drawer-meta-grid">
                  <div>
                    <span className="drawer-meta-label">Source</span>
                    <strong>{activeStory.source}</strong>
                  </div>
                  <div>
                    <span className="drawer-meta-label">Published (UTC)</span>
                    <strong style={{ fontFamily: "var(--font-mono)" }}>
                      {formatUtcTime(activeStory.publishedAt)}
                    </strong>
                  </div>
                  <div>
                    <span className="drawer-meta-label">Local Time</span>
                    <strong>{new Date(activeStory.publishedAt).toLocaleString()}</strong>
                  </div>
                  <div>
                    <span className="drawer-meta-label">Item Hash</span>
                    <strong style={{ fontFamily: "var(--font-mono)" }}>{activeStory.id}</strong>
                  </div>
                </div>

                <div>
                  <h3 className="section-label">Context Summary</h3>
                  <p style={{ margin: 0, lineHeight: 1.6 }}>{activeStory.summary}</p>
                </div>

                {activeStory.cves.length > 0 && (
                  <div>
                    <h3 className="section-label">Extracted CVEs (Open on NVD)</h3>
                    <div className="chip-wrap">
                      {activeStory.cves.map((cve) => (
                        <a
                          key={cve}
                          className="chip cve"
                          style={{ textDecoration: "none" }}
                          href={`https://nvd.nist.gov/vuln/detail/${cve}`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {cve} ↗
                        </a>
                      ))}
                    </div>
                  </div>
                )}

                {activeStory.tags.length > 0 && (
                  <div>
                    <h3 className="section-label">Tags</h3>
                    <div className="chip-wrap">
                      {activeStory.tags.map((t) => (
                        <button
                          key={t}
                          type="button"
                          className="chip"
                          onClick={() => {
                            setTagFilter(t);
                            setActiveStory(null);
                          }}
                        >
                          #{t}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <div>
                  <h3 className="section-label">
                    Related Coverage on {dayData?.date} ({relatedStories.length})
                  </h3>
                  {relatedStories.length === 0 ? (
                    <p className="day-meta" style={{ margin: 0 }}>
                      No overlapping CVE or topic stories detected on this same date.
                    </p>
                  ) : (
                    <div className="related-list">
                      {relatedStories.map((rel) => (
                        <button
                          key={rel.id}
                          type="button"
                          className="related-card"
                          onClick={() => setActiveStory(rel)}
                        >
                          <div className="day-meta" style={{ marginBottom: 3 }}>
                            {rel.source} · {rel.severity.toUpperCase()}
                          </div>
                          <div style={{ fontWeight: 600, fontSize: "0.88rem" }}>{rel.title}</div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                <div style={{ marginTop: "auto", paddingTop: 12 }}>
                  <a
                    className="primary-cta"
                    href={activeStory.url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Read Full Article at {activeStory.source} ↗
                  </a>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
