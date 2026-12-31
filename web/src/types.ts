export type ThemeId = "dark" | "light";

export type PortalView = "news" | "jobs";

export type Severity = "critical" | "high" | "medium" | "info";

export interface Article {
  id: string;
  title: string;
  source: string;
  category: string;
  publishedAt: string;
  url: string;
  summary: string;
  cves: string[];
  tags: string[];
  severity: Severity;
}

export interface BriefingHighlight {
  title: string;
  source: string;
  url: string;
  severity: Severity;
}

export interface DayBriefing {
  totalItems: number;
  criticalCount: number;
  cveCount: number;
  topCves: string[];
  topTags: [string, number][];
  sources: string[];
  highlights: BriefingHighlight[];
}

export interface DayData {
  date: string;
  updatedAt: string;
  briefing: DayBriefing;
  items: Article[];
}

export interface DateIndexEntry {
  date: string;
  count: number;
  criticalCount: number;
  cveCount: number;
}

export interface FeedHealthEntry {
  name: string;
  category: string;
  url: string;
  status: "ok" | "error";
  count: number;
  error: string | null;
}

export interface HealthData {
  updatedAt: string;
  mode: string;
  feeds: FeedHealthEntry[];
}

/* ---------------- Cyber Jobs Types ---------------- */

export type JobTrack = "ai-security" | "soc" | "edr" | "others";

export type JobRegion = "India" | "Dubai / UAE" | "Europe" | "Outside / Global";

export type JobScope = "India" | "Outside India";

export interface JobItem {
  id: string;
  title: string;
  company: string;
  location: string;
  regions: JobRegion[];
  scopes?: JobScope[];
  workMode: string;
  seniority: string;
  track: JobTrack;
  secondaryTracks: JobTrack[];
  roleType: string;
  roleGuide: string;
  skills: string[];
  certifications: string[];
  responsibilities: string[];
  qualifications: string[];
  summary: string;
  description: string;
  salary: string;
  source: string;
  publishedAt: string;
  url: string;
}

export interface JobsDayBriefing {
  totalJobs: number;
  remoteCount: number;
  countsByTrack: Record<JobTrack, number>;
  countsByRegion: Record<JobRegion, number>;
  countsByScope?: Record<JobScope, number>;
  topRoles: [string, number][];
  topSkills: [string, number][];
  topCompanies: [string, number][];
  sources: string[];
}

export interface JobsDayData {
  date: string;
  updatedAt: string;
  briefing: JobsDayBriefing;
  jobs: JobItem[];
}

export interface JobDateIndexEntry {
  date: string;
  count: number;
  counts: Record<JobTrack, number>;
}

export interface JobSourceHealth {
  name: string;
  type: string;
  status: "ok" | "error";
  fetchedCount: number;
  matchedCount: number;
  error: string | null;
}

export interface JobsHealthData {
  updatedAt: string;
  mode: string;
  sources: JobSourceHealth[];
}
