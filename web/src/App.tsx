import { useEffect, useMemo, useState } from "react";
import JobsSection from "./components/JobsSection";
import type {
  Article,
  DateIndexEntry,
  DayData,
  HealthData,
  PortalView,
  ThemeId,
} from "./types";

const DATA_BASE = `${import.meta.env.BASE_URL}data`;

const CATEGORY_OPTIONS = [
  { id: "all", label: "All" },
  { id: "news", label: "News" },
  { id: "advisory", label: "CISA KEV" },
  { id: "research", label: "Research" },
  { id: "cve-only", label: "CVE Only" },
];

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "into", "over",
  "after", "amid", "using", "about", "new", "via", "how", "why", "are",
  "was", "have", "has", "been", "more", "than", "now", "your", "all",
]);

function formatShortDate(isoDate: string): string {
  const parts = isoDate.split("-").map(Number);
  if (parts.length !== 3) return isoDate;
  const dt = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2]));
  return dt.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  });
}

function formatUtcTime(isoTimestamp: string): string {
  const dt = new Date(isoTimestamp);
  if (Number.isNaN(dt.getTime())) return isoTimestamp;
  return (
    dt.toLocaleTimeString("en-US", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
      timeZone: "UTC",
    }) + " UTC"
  );
}

function extractKeywords(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .replace(/[^a-z0-9\s-]/g, " ")
      .split(/\s+/)
      .filter((w) => w.length >= 4 && !STOP_WORDS.has(w))
  );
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
    if (score >= 4) scored.push({ item, score });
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
    return saved === "light" ? "light" : "dark";
  });

  const [datesIndex, setDatesIndex] = useState<DateIndexEntry[]>([]);
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [dayData, setDayData] = useState<DayData | null>(null);
  const [health, setHealth] = useState<HealthData | null>(null);
  const [showHealth, setShowHealth] = useState(false);
  const [showBriefing, setShowBriefing] = useState(false);

  const [loadingIndex, setLoadingIndex] = useState(true);
  const [loadingDay, setLoadingDay] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [cveFilter, setCveFilter] = useState<string | null>(null);
  const [tagFilter, setTagFilter] = useState<string | null>(null);

  // Drawer
  const [activeStory, setActiveStory] = useState<Article | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("cyberdaily-theme", theme);
  }, [theme]);

  useEffect(() => {
    const url = new URL(window.location.href);
    url.searchParams.set("view", view);
    if (view === "news" && selectedDate) {
      url.searchParams.set("date", selectedDate);
    }
    window.history.replaceState({}, "", url.toString());
  }, [view, selectedDate]);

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
        const requested = new URLSearchParams(window.location.search).get("date");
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

  useEffect(() => {
    if (!selectedDate) return;
    let cancelled = false;

    async function loadDay() {
      setLoadingDay(true);
      setErrorMsg(null);
      setActiveStory(null);
      setCveFilter(null);
      setTagFilter(null);
      try {
        const res = await fetch(`${DATA_BASE}/${selectedDate}.json`);
        if (!res.ok) {
          throw new Error(`No archived news found for ${selectedDate}`);
        }
        const json: DayData = await res.json();
        if (!cancelled) setDayData(json);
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
      if (cveFilter && !item.cves.includes(cveFilter)) return false;
      if (tagFilter && !item.tags.includes(tagFilter)) return false;
      if (q) {
        const hay = `${item.title} ${item.summary} ${item.source} ${item.cves.join(" ")} ${item.tags.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [dayData, searchQuery, categoryFilter, cveFilter, tagFilter]);

  const relatedStories = useMemo(() => {
    if (!activeStory || !dayData) return [];
    return findRelatedArticles(activeStory, dayData.items);
  }, [activeStory, dayData]);

  const okFeeds = health?.feeds.filter((f) => f.status === "ok").length ?? 0;
  const totalFeeds = health?.feeds.length ?? 0;
  const hasActiveFilter =
    searchQuery.trim() !== "" ||
    categoryFilter !== "all" ||
    cveFilter !== null ||
    tagFilter !== null;

  const clearFilters = () => {
    setSearchQuery("");
    setCategoryFilter("all");
    setCveFilter(null);
    setTagFilter(null);
  };

  return (
    <>
      {/* Sticky Minimal Topbar */}
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-mark">
            <span className="brand-square" aria-hidden="true" />
            <span>CyberDaily</span>
          </div>

          <div className="segmented" role="tablist" aria-label="Portal section">
            <button
              type="button"
              role="tab"
              aria-selected={view === "news"}
              className={`seg-btn ${view === "news" ? "active" : ""}`}
              onClick={() => setView("news")}
            >
              News
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={view === "jobs"}
              className={`seg-btn ${view === "jobs" ? "active" : ""}`}
              onClick={() => setView("jobs")}
            >
              Jobs
            </button>
          </div>

          <div className="topbar-right">
            {view === "news" && (
              <>
                <button
                  type="button"
                  className="ghost-btn"
                  onClick={() => setShowHealth((v) => !v)}
                  title="Feed status"
                >
                  <span className="dot dot-ok" aria-hidden="true" />
                  <span className="mono">
                    {totalFeeds > 0 ? `${okFeeds}/${totalFeeds}` : "Feeds"}
                  </span>
                </button>

                {showHealth && health && (
                  <div className="popover" role="dialog" aria-label="Feed health">
                    <div className="popover-head">
                      <span>News Feeds ({okFeeds}/{totalFeeds})</span>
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
                      {health.feeds.map((f) => (
                        <div key={f.name} className="popover-row">
                          <span>{f.name}</span>
                          <span className="mono" style={{ color: "var(--fg-muted)" }}>
                            {f.status === "ok" ? f.count : "ERR"}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            <button
              type="button"
              className="ghost-btn"
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              aria-label="Toggle light or dark theme"
            >
              {theme === "dark" ? "Light" : "Dark"}
            </button>
          </div>
        </div>
      </header>

      <main className="container">
        {view === "jobs" ? (
          <JobsSection />
        ) : (
          <>
            {/* Row 1: Category Pills + Date Selector + Search */}
            <div className="toolbar">
              <div className="pill-group">
                {CATEGORY_OPTIONS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    className={`pill-btn ${categoryFilter === c.id ? "active" : ""}`}
                    onClick={() => setCategoryFilter(c.id)}
                  >
                    {c.label}
                  </button>
                ))}
              </div>

              <div className="date-control">
                <button
                  type="button"
                  className="icon-btn"
                  onClick={goPrevDay}
                  disabled={!canGoPrev}
                  title="Previous date ([)"
                >
                  ←
                </button>
                <select
                  className="minimal-select"
                  aria-label="Select date"
                  value={selectedDate}
                  onChange={(e) => setSelectedDate(e.target.value)}
                >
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
                  title="Next date (])"
                >
                  →
                </button>
              </div>
            </div>

            <div className="toolbar">
              <input
                type="search"
                className="search-field"
                placeholder="Search headlines, CVEs, sources, tags…"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              {hasActiveFilter && (
                <button type="button" className="ghost-btn" onClick={clearFilters}>
                  Reset
                </button>
              )}
            </div>

            {/* Loading / Error */}
            {loadingIndex && <div className="empty-state">Loading dates…</div>}
            {!loadingIndex && errorMsg && (
              <div className="empty-state">{errorMsg}</div>
            )}

            {/* Main News Content */}
            {!loadingIndex && dayData && (
              <>
                {/* Slim 1-Line Summary Bar */}
                <div className="summary-bar">
                  <div className="summary-stats">
                    <strong>{formatShortDate(dayData.date)}</strong>
                    <span>·</span>
                    <span>
                      {loadingDay ? "Loading…" : `${filteredItems.length} stories`}
                    </span>
                    <span>·</span>
                    <span>{dayData.briefing.criticalCount} critical</span>
                    <span>·</span>
                    <span>{dayData.briefing.cveCount} CVEs</span>
                    {cveFilter && (
                      <>
                        <span>·</span>
                        <span className="mono">{cveFilter}</span>
                      </>
                    )}
                    {tagFilter && (
                      <>
                        <span>·</span>
                        <span>#{tagFilter}</span>
                      </>
                    )}
                  </div>

                  <button
                    type="button"
                    className={`ghost-btn ${showBriefing ? "active" : ""}`}
                    onClick={() => setShowBriefing((v) => !v)}
                  >
                    {showBriefing ? "Hide Briefing ▴" : "Daily Briefing ▾"}
                  </button>
                </div>

                {/* Collapsible Daily Briefing */}
                {showBriefing && (
                  <section className="collapse-panel" aria-label="Daily Briefing">
                    <div className="collapse-grid">
                      <div>
                        <span className="field-label">Top Signals</span>
                        <ul className="signal-list">
                          {dayData.briefing.highlights.map((h, idx) => (
                            <li key={idx} className="signal-item">
                              <span className={`dot dot-${h.severity}`} aria-hidden="true" />
                              <span>
                                <a href={h.url} target="_blank" rel="noreferrer">
                                  {h.title}
                                </a>{" "}
                                <span style={{ color: "var(--fg-muted)", fontSize: 12 }}>
                                  ({h.source})
                                </span>
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <span className="field-label">Filter by CVE or Topic</span>
                        <div className="tag-row">
                          {dayData.briefing.topCves.map((cve) => (
                            <button
                              key={cve}
                              type="button"
                              className={`chip mono ${cveFilter === cve ? "active" : ""}`}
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
                              {tag} ({count})
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>
                  </section>
                )}

                {/* 2-Column Clean News Grid */}
                {filteredItems.length === 0 ? (
                  <div className="empty-state">
                    No matching stories on {dayData.date}.{" "}
                    <button type="button" className="text-link" onClick={clearFilters}>
                      Reset filters
                    </button>
                  </div>
                ) : (
                  <div className="card-grid">
                    {filteredItems.map((item) => (
                      <article
                        key={item.id}
                        className="card"
                        onClick={() => setActiveStory(item)}
                      >
                        <div>
                          <div className="card-meta-row">
                            <div className="card-meta-left">
                              <span
                                className={`dot dot-${item.severity}`}
                                aria-hidden="true"
                              />
                              <span className="card-meta-label">{item.source}</span>
                            </div>
                            <span className="card-meta-right">
                              {formatUtcTime(item.publishedAt)}
                            </span>
                          </div>

                          <h3 className="card-title" style={{ marginTop: 10 }}>
                            {item.title}
                          </h3>

                          <p className="card-excerpt" style={{ marginTop: 6 }}>
                            {item.summary}
                          </p>
                        </div>

                        <div className="card-foot" onClick={(e) => e.stopPropagation()}>
                          <div className="tag-row">
                            {item.cves.slice(0, 1).map((cve) => (
                              <button
                                key={cve}
                                type="button"
                                className={`chip mono ${cveFilter === cve ? "active" : ""}`}
                                onClick={() => setCveFilter(cveFilter === cve ? null : cve)}
                              >
                                {cve}
                              </button>
                            ))}
                            {item.tags.slice(0, item.cves.length > 0 ? 1 : 2).map((tag) => (
                              <button
                                key={tag}
                                type="button"
                                className={`chip ${tagFilter === tag ? "active" : ""}`}
                                onClick={() => setTagFilter(tagFilter === tag ? null : tag)}
                              >
                                {tag}
                              </button>
                            ))}
                          </div>

                          <div className="card-links">
                            <button
                              type="button"
                              className="text-link"
                              onClick={() => setActiveStory(item)}
                            >
                              Context →
                            </button>
                            <a
                              className="text-link"
                              href={item.url}
                              target="_blank"
                              rel="noreferrer"
                            >
                              Read ↗
                            </a>
                          </div>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </>
            )}

            {/* Slide-Over Context Drawer */}
            {activeStory && (
              <div
                className="drawer-backdrop"
                onClick={() => setActiveStory(null)}
                role="dialog"
                aria-modal="true"
                aria-label="Story context"
              >
                <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
                  <div className="drawer-head">
                    <div>
                      <div className="card-meta-left" style={{ fontSize: 12 }}>
                        <span className={`dot dot-${activeStory.severity}`} aria-hidden="true" />
                        <span className="mono" style={{ textTransform: "uppercase", color: "var(--fg-muted)" }}>
                          {activeStory.severity} · {activeStory.category}
                        </span>
                      </div>
                      <h2 className="drawer-title">{activeStory.title}</h2>
                    </div>
                    <button
                      type="button"
                      className="ghost-btn"
                      onClick={() => setActiveStory(null)}
                    >
                      Esc
                    </button>
                  </div>

                  <div className="meta-grid">
                    <div>
                      <span className="meta-key">Source</span>
                      <span>{activeStory.source}</span>
                    </div>
                    <div>
                      <span className="meta-key">Published (UTC)</span>
                      <span className="mono">{formatUtcTime(activeStory.publishedAt)}</span>
                    </div>
                    <div>
                      <span className="meta-key">Local Time</span>
                      <span>{new Date(activeStory.publishedAt).toLocaleString()}</span>
                    </div>
                    <div>
                      <span className="meta-key">ID</span>
                      <span className="mono">{activeStory.id}</span>
                    </div>
                  </div>

                  <div>
                    <span className="field-label">Summary</span>
                    <p style={{ margin: 0, lineHeight: 1.6, color: "var(--fg-secondary)" }}>
                      {activeStory.summary}
                    </p>
                  </div>

                  {activeStory.cves.length > 0 && (
                    <div>
                      <span className="field-label">Extracted CVEs</span>
                      <div className="tag-row">
                        {activeStory.cves.map((cve) => (
                          <a
                            key={cve}
                            className="chip mono"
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
                      <span className="field-label">Topics</span>
                      <div className="tag-row">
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
                            {t}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  <div>
                    <span className="field-label">
                      Related on {dayData?.date} ({relatedStories.length})
                    </span>
                    {relatedStories.length === 0 ? (
                      <p style={{ margin: 0, fontSize: 12.5, color: "var(--fg-muted)" }}>
                        No overlapping coverage on this date.
                      </p>
                    ) : (
                      <div className="related-list">
                        {relatedStories.map((rel) => (
                          <button
                            key={rel.id}
                            type="button"
                            className="related-btn"
                            onClick={() => setActiveStory(rel)}
                          >
                            <div style={{ fontSize: 11.5, color: "var(--fg-muted)", marginBottom: 2 }}>
                              {rel.source}
                            </div>
                            <div style={{ fontSize: 13, fontWeight: 500, color: "var(--fg)" }}>
                              {rel.title}
                            </div>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <div style={{ marginTop: "auto", paddingTop: 12 }}>
                    <a
                      className="cta-btn"
                      href={activeStory.url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Read at {activeStory.source} ↗
                    </a>
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </main>
    </>
  );
}
