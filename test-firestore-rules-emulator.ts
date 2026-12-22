/**
 * WADUNGAJI — Isolated Firestore Security Rules Emulator Test Suite (MS-5B)
 *
 * Target rules: DRAFT_multiseason_firestore.rules ONLY (never firestore.rules)
 * Target project: demo-wadungaji-audit (strictly isolated demo project ID)
 *
 * USAGE (in an environment with Java 11+/17+ and @firebase/rules-unit-testing installed):
 *   firebase emulators:exec \
 *     --config firebase.emulator.json \
 *     --project demo-wadungaji-audit \
 *     --only firestore \
 *     "npx tsx scripts/test-firestore-rules-emulator.ts"
 *
 * SAFETY GUARANTEES:
 *   - NEVER reads firebase-applet-config.json or Production credentials.
 *   - NEVER falls back to Production Firestore.
 *   - Aborts immediately unless FIRESTORE_EMULATOR_HOST points to 127.0.0.1/localhost.
 *   - Explicitly checks for @firebase/rules-unit-testing and Java runtime availability.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  collection,
  deleteDoc,
  doc,
  documentId,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
  type Firestore,
} from 'firebase/firestore';

const DEMO_PROJECT_ID = 'demo-wadungaji-audit';
const RULES_RELATIVE_PATH = 'DRAFT_multiseason_firestore.rules';
const SUPER_EMAIL = 'mkavuson45@gmail.com';
const LEGACY_LEAGUE_ID = 'league-2026-27';
const ACTIVE_LEAGUE_ID = 'league-2027-28';
const DRAFT_LEAGUE_ID = 'league-2028-29-draft';
const NOW_ISO = '2026-12-22T00:00:00.000Z';

// Minimal local types so `tsc --noEmit` succeeds without installing @firebase/rules-unit-testing.
interface RulesTestContext {
  firestore(): Firestore;
}

interface RulesTestEnvironment {
  withSecurityRulesDisabled(callback: (context: RulesTestContext) => Promise<void>): Promise<void>;
  unauthenticatedContext(): RulesTestContext;
  authenticatedContext(
    userId: string,
    tokenOptions?: Record<string, unknown>,
  ): RulesTestContext;
  clearFirestore(): Promise<void>;
  cleanup(): Promise<void>;
}

interface RulesUnitTestingModule {
  initializeTestEnvironment(config: {
    projectId: string;
    firestore: {
      host: string;
      port: number;
      rules: string;
    };
  }): Promise<RulesTestEnvironment>;
  assertSucceeds<T>(pr: Promise<T>): Promise<T>;
  assertFails(pr: Promise<unknown>): Promise<unknown>;
}

function checkJavaAvailable(): string | null {
  try {
    const out = execFileSync('java', ['-version'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
    });
    return out.trim() || 'java available';
  } catch {
    return null;
  }
}

function parseLocalEmulatorHost(rawHost: string | undefined): { host: string; port: number } | null {
  if (!rawHost || !rawHost.trim()) return null;
  const trimmed = rawHost.trim();
  const match = trimmed.match(/^(127\.0\.0\.1|localhost):(\d{2,5})$/);
  if (!match) return null;
  const port = Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host: match[1], port };
}

async function tryLoadRulesUnitTesting(): Promise<
  | { ok: true; mod: RulesUnitTestingModule }
  | { ok: false; reason: string }
> {
  try {
    const specifier = '@firebase/rules-unit-testing';
    const mod = (await import(specifier)) as unknown as RulesUnitTestingModule;
    if (
      typeof mod.initializeTestEnvironment !== 'function' ||
      typeof mod.assertSucceeds !== 'function' ||
      typeof mod.assertFails !== 'function'
    ) {
      throw new Error('Unexpected module exports from @firebase/rules-unit-testing.');
    }
    return { ok: true, mod };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

async function enforceStrictSafetyPreflight(): Promise<{
  host: string;
  port: number;
  rulesContent: string;
  rut: RulesUnitTestingModule;
}> {
  if (!DEMO_PROJECT_ID.startsWith('demo-')) {
    console.error('[SAFETY ABORT] Refusing to run against non-demo project ID.');
    process.exit(1);
  }

  const missing: string[] = [];
  const javaVersion = checkJavaAvailable();
  if (!javaVersion) {
    missing.push('Java runtime (Java 11+/17+ required by Firebase Firestore Emulator JAR)');
  }

  const parsedHost = parseLocalEmulatorHost(process.env.FIRESTORE_EMULATOR_HOST);
  if (!parsedHost) {
    missing.push(
      'FIRESTORE_EMULATOR_HOST pointing to localhost/127.0.0.1:<port> (e.g. via `firebase emulators:exec --config firebase.emulator.json --project demo-wadungaji-audit --only firestore ...`)',
    );
  }

  const rulesAbsPath = path.resolve(process.cwd(), RULES_RELATIVE_PATH);
  if (!fs.existsSync(rulesAbsPath)) {
    missing.push(`Staged rules file: ${RULES_RELATIVE_PATH}`);
  }

  const rutResult = await tryLoadRulesUnitTesting();
  if (!rutResult.ok) {
    missing.push(
      `Dev dependency @firebase/rules-unit-testing (install with \`npm install --save-dev @firebase/rules-unit-testing\`; detail: ${rutResult.reason})`,
    );
  }

  if (missing.length > 0 || !parsedHost || !rutResult.ok) {
    console.error('[PREFLIGHT FAILED] Cannot run isolated Firestore Emulator tests:');
    for (const item of missing) {
      console.error(`  - Missing: ${item}`);
    }
    console.error('\nSAFETY: Aborting immediately. No fallback to Production Firestore will ever occur.');
    process.exit(1);
  }

  return {
    host: parsedHost.host,
    port: parsedHost.port,
    rulesContent: fs.readFileSync(rulesAbsPath, 'utf8'),
    rut: rutResult.mod,
  };
}

let passed = 0;
let failed = 0;

async function runCase(id: string, description: string, fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
    passed += 1;
    console.log(`PASS [${id}] ${description}`);
  } catch (err) {
    failed += 1;
    const message = err instanceof Error ? err.message : String(err);
    console.error(`FAIL [${id}] ${description} — ${message}`);
  }
}

function assertEqual(actual: unknown, expected: unknown, label: string): void {
  if (actual !== expected) {
    throw new Error(`${label}: expected=${String(expected)} actual=${String(actual)}`);
  }
}

async function seedBaselineData(testEnv: RulesTestEnvironment): Promise<void> {
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();

    await setDoc(doc(db, 'settings', 'global'), {
      leagueName: 'WADUNGAJI THE OFFICIAL LEAGUE',
      tagline: 'Official eFootball competitions',
      contactEmail: 'official@wadungajileague.com',
      contactHandle: '@WadungajiLeague',
      rulesSummary: 'Fair play league rules.',
      logoUrl: '/assets/aistudio/icon-192_3209454b.png',
      communityPrivacy: 'public',
      activeLeagueId: ACTIVE_LEAGUE_ID,
    });

    // Leagues: archived legacy, active current, and draft upcoming
    await setDoc(doc(db, 'leagues', LEGACY_LEAGUE_ID), {
      id: LEGACY_LEAGUE_ID,
      slug: '2026-2027',
      name: 'WADUNGAJI 2026/2027',
      seasonLabel: '2026/2027',
      description: 'Legacy archived season',
      logoUrl: null,
      status: 'archived',
      startDate: null,
      endDate: null,
      isDefaultLegacy: true,
      createdBy: 'WADUNGAJI Administration',
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
      archivedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'leagues', ACTIVE_LEAGUE_ID), {
      id: ACTIVE_LEAGUE_ID,
      slug: '2027-2028',
      name: 'WADUNGAJI 2027/2028',
      seasonLabel: '2027/2028',
      description: 'Active season',
      logoUrl: null,
      status: 'active',
      startDate: null,
      endDate: null,
      isDefaultLegacy: false,
      createdBy: 'WADUNGAJI Administration',
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
      archivedAt: null,
    });
    await setDoc(doc(db, 'leagues', DRAFT_LEAGUE_ID), {
      id: DRAFT_LEAGUE_ID,
      slug: '2028-2029',
      name: 'WADUNGAJI 2028/2029 Draft',
      seasonLabel: '2028/2029',
      description: 'Hidden draft season',
      logoUrl: null,
      status: 'draft',
      startDate: null,
      endDate: null,
      isDefaultLegacy: false,
      createdBy: 'WADUNGAJI Administration',
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
      archivedAt: null,
    });

    // Global shared clubs
    await setDoc(doc(db, 'teams', 'team-a'), {
      id: 'team-a',
      name: 'KANYENYE FC',
      shortCode: 'KNY',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'teams', 'team-b'), {
      id: 'team-b',
      name: 'DISMAS FC',
      shortCode: 'DIS',
      createdAt: NOW_ISO,
    });

    // Competitions: legacy (omits leagueId), active, draft
    await setDoc(doc(db, 'competitions', 'comp-26-legacy'), {
      id: 'comp-26-legacy',
      slug: 'legacy-pl',
      name: 'Legacy Premier League',
      season: '2026/27',
      format: 'league',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'competitions', 'comp-27-pl'), {
      id: 'comp-27-pl',
      leagueId: ACTIVE_LEAGUE_ID,
      slug: 'premier-league',
      name: 'Wadungaji Premier League',
      season: '2027/28',
      format: 'league',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'competitions', 'comp-draft'), {
      id: 'comp-draft',
      leagueId: DRAFT_LEAGUE_ID,
      slug: 'draft-cup',
      name: 'Draft Cup',
      season: '2028/29',
      format: 'knockout',
      createdAt: NOW_ISO,
    });

    // Participations
    await setDoc(doc(db, 'participations', 'part-26'), {
      id: 'part-26',
      leagueId: LEGACY_LEAGUE_ID,
      competitionId: 'comp-26-legacy',
      teamId: 'team-a',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'participations', 'part-27'), {
      id: 'part-27',
      leagueId: ACTIVE_LEAGUE_ID,
      competitionId: 'comp-27-pl',
      teamId: 'team-a',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'participations', 'part-draft'), {
      id: 'part-draft',
      leagueId: DRAFT_LEAGUE_ID,
      competitionId: 'comp-draft',
      teamId: 'team-a',
      createdAt: NOW_ISO,
    });

    // Players
    await setDoc(doc(db, 'players', 'pl-26'), {
      id: 'pl-26',
      leagueId: LEGACY_LEAGUE_ID,
      teamId: 'team-a',
      competitionId: 'comp-26-legacy',
      name: 'Legacy Striker',
      position: 'FWD',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'players', 'pl-27'), {
      id: 'pl-27',
      leagueId: ACTIVE_LEAGUE_ID,
      teamId: 'team-a',
      competitionId: 'comp-27-pl',
      name: 'Active Striker',
      position: 'FWD',
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'players', 'pl-draft'), {
      id: 'pl-draft',
      leagueId: DRAFT_LEAGUE_ID,
      teamId: 'team-a',
      competitionId: 'comp-draft',
      name: 'Draft Midfielder',
      position: 'MID',
      createdAt: NOW_ISO,
    });

    // Matches
    await setDoc(doc(db, 'matches', 'm-26'), {
      id: 'm-26',
      leagueId: LEGACY_LEAGUE_ID,
      competitionId: 'comp-26-legacy',
      homeTeamId: 'team-a',
      awayTeamId: 'team-b',
      stage: 'Final',
      status: 'completed',
      homeScore: 2,
      awayScore: 1,
      goals: [],
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'matches', 'm-27-sched'), {
      id: 'm-27-sched',
      leagueId: ACTIVE_LEAGUE_ID,
      competitionId: 'comp-27-pl',
      homeTeamId: 'team-a',
      awayTeamId: 'team-b',
      stage: 'Matchday 1',
      status: 'scheduled',
      homeScore: null,
      awayScore: null,
      goals: [],
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'matches', 'm-27-completed'), {
      id: 'm-27-completed',
      leagueId: ACTIVE_LEAGUE_ID,
      competitionId: 'comp-27-pl',
      homeTeamId: 'team-a',
      awayTeamId: 'team-b',
      stage: 'Matchday 0',
      status: 'completed',
      homeScore: 2,
      awayScore: 1,
      goals: [],
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'matches', 'm-draft'), {
      id: 'm-draft',
      leagueId: DRAFT_LEAGUE_ID,
      competitionId: 'comp-draft',
      homeTeamId: 'team-a',
      awayTeamId: 'team-b',
      stage: 'Round 1',
      status: 'scheduled',
      homeScore: null,
      awayScore: null,
      goals: [],
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });

    // Champions
    await setDoc(doc(db, 'champions', 'champ-27'), {
      id: 'champ-27',
      leagueId: ACTIVE_LEAGUE_ID,
      competitionId: 'comp-27-pl',
      competitionName: 'Wadungaji Premier League',
      season: '2027/28',
      teamName: 'KANYENYE FC',
      crownedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'champions', 'champ-draft'), {
      id: 'champ-draft',
      leagueId: DRAFT_LEAGUE_ID,
      competitionId: 'comp-draft',
      competitionName: 'Draft Cup',
      season: '2028/29',
      teamName: 'KANYENYE FC',
      crownedAt: NOW_ISO,
    });

    // News: archived, active, draft, canonical global (explicit nulls), legacy global (missing leagueId)
    await setDoc(doc(db, 'news', 'news-26'), {
      id: 'news-26',
      leagueId: LEGACY_LEAGUE_ID,
      title: 'Season 26/27 Archive',
      body: 'Closed archive notice.',
      category: 'Archive',
      publishedAt: '2026-06-01T00:00:00.000Z',
    });
    await setDoc(doc(db, 'news', 'news-27'), {
      id: 'news-27',
      leagueId: ACTIVE_LEAGUE_ID,
      title: 'Season 27/28 Kickoff',
      body: 'Opening matchday.',
      category: 'Announcement',
      publishedAt: '2026-12-01T00:00:00.000Z',
    });
    await setDoc(doc(db, 'news', 'news-draft'), {
      id: 'news-draft',
      leagueId: DRAFT_LEAGUE_ID,
      title: 'Draft Season Notes',
      body: 'Internal draft notes.',
      category: 'Draft',
      publishedAt: '2026-12-10T00:00:00.000Z',
    });
    await setDoc(doc(db, 'news', 'news-global-canonical'), {
      id: 'news-global-canonical',
      leagueId: null,
      competitionId: null,
      isGlobalAnnouncement: true,
      title: 'Canonical Global Notice',
      body: 'Maintenance window.',
      category: 'Announcement',
      publishedAt: '2026-12-15T00:00:00.000Z',
    });
    await setDoc(doc(db, 'news', 'news-global-legacy-omitted'), {
      id: 'news-global-legacy-omitted',
      isGlobalAnnouncement: true,
      title: 'Legacy Global Notice (Omitted Fields)',
      body: 'Pre-MS-5B notice omitting leagueId.',
      category: 'Announcement',
      publishedAt: '2026-05-01T00:00:00.000Z',
    });

    // RBAC & Access docs
    await setDoc(doc(db, 'adminAccess', 'leagues@wadungaji.test'), {
      email: 'leagues@wadungaji.test',
      role: 'admin_assistant',
      permissions: ['manage_leagues'],
      isActive: true,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'adminAccess', 'ops@wadungaji.test'), {
      email: 'ops@wadungaji.test',
      role: 'admin_assistant',
      permissions: [
        'manage_competitions',
        'manage_teams',
        'manage_matches',
        'enter_results',
        'publish_news',
      ],
      isActive: true,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'adminAccess', 'sched@wadungaji.test'), {
      email: 'sched@wadungaji.test',
      role: 'admin_assistant',
      permissions: ['manage_matches'],
      isActive: true,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'adminAccess', 'results@wadungaji.test'), {
      email: 'results@wadungaji.test',
      role: 'admin_assistant',
      permissions: ['enter_results'],
      isActive: true,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'adminAccess', 'inactive@wadungaji.test'), {
      email: 'inactive@wadungaji.test',
      role: 'admin_assistant',
      permissions: ['manage_leagues', 'manage_matches'],
      isActive: false,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'participantAccess', 'member@wadungaji.test'), {
      email: 'member@wadungaji.test',
      isActive: true,
      teamId: 'team-a',
      competitionIds: ['comp-27-pl'],
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'admins', 'admin-super'), {
      id: 'admin-super',
      email: SUPER_EMAIL,
      displayName: 'Super Admin',
      role: 'super_admin',
      permissions: [
        'manage_competitions',
        'manage_teams',
        'manage_matches',
        'enter_results',
        'publish_news',
        'manage_leagues',
      ],
      isActive: true,
      createdAt: NOW_ISO,
    });

    // Community fixtures
    await setDoc(doc(db, 'communityPosts', 'post-visible'), {
      id: 'post-visible',
      authorUid: 'uid-player',
      authorName: 'League Fan',
      category: 'general',
      body: 'Great kickoff this season!',
      isHidden: false,
      reportCount: 0,
      replyCount: 1,
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'communityPosts', 'post-hidden'), {
      id: 'post-hidden',
      authorUid: 'uid-player',
      authorName: 'League Fan',
      category: 'general',
      body: 'Moderated post content.',
      isHidden: true,
      reportCount: 1,
      replyCount: 0,
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
    await setDoc(doc(db, 'communityReplies', 'reply-visible'), {
      id: 'reply-visible',
      postId: 'post-visible',
      authorUid: 'uid-player',
      authorName: 'League Fan',
      body: 'Agreed!',
      isHidden: false,
      createdAt: NOW_ISO,
    });
    await setDoc(doc(db, 'complaints', 'complaint-player'), {
      id: 'complaint-player',
      authorUid: 'uid-player',
      authorName: 'League Fan',
      category: 'technical',
      subject: 'Score display question',
      description: 'Minor formatting observation.',
      status: 'open',
      adminResponse: '',
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
  });
}

async function main(): Promise<void> {
  const { host, port, rulesContent, rut } = await enforceStrictSafetyPreflight();
  const { initializeTestEnvironment, assertSucceeds, assertFails } = rut;

  console.log(`\nStarting isolated Firestore Emulator audit against ${DEMO_PROJECT_ID} (${host}:${port})`);
  console.log(`Rules file: ${RULES_RELATIVE_PATH}\n`);

  const testEnv = await initializeTestEnvironment({
    projectId: DEMO_PROJECT_ID,
    firestore: {
      host,
      port,
      rules: rulesContent,
    },
  });

  try {
    await testEnv.clearFirestore();
    await seedBaselineData(testEnv);

    const anonDb = testEnv.unauthenticatedContext().firestore();
    const superDb = testEnv
      .authenticatedContext('uid-super', { email: SUPER_EMAIL, email_verified: true })
      .firestore();
    const unverifiedSuperDb = testEnv
      .authenticatedContext('uid-super', { email: SUPER_EMAIL, email_verified: false })
      .firestore();
    const asstLeaguesDb = testEnv
      .authenticatedContext('uid-al', { email: 'leagues@wadungaji.test', email_verified: true })
      .firestore();
    const asstOpsDb = testEnv
      .authenticatedContext('uid-ops', { email: 'ops@wadungaji.test', email_verified: true })
      .firestore();
    const asstSchedDb = testEnv
      .authenticatedContext('uid-sched', { email: 'sched@wadungaji.test', email_verified: true })
      .firestore();
    const asstResultsDb = testEnv
      .authenticatedContext('uid-results', { email: 'results@wadungaji.test', email_verified: true })
      .firestore();
    const asstInactiveDb = testEnv
      .authenticatedContext('uid-off', { email: 'inactive@wadungaji.test', email_verified: true })
      .firestore();
    const playerDb = testEnv
      .authenticatedContext('uid-player', { email: 'player@wadungaji.test', email_verified: true })
      .firestore();
    const memberDb = testEnv
      .authenticatedContext('uid-member', { email: 'member@wadungaji.test', email_verified: true })
      .firestore();
    const outsiderDb = testEnv
      .authenticatedContext('uid-outsider', { email: 'outsider@wadungaji.test', email_verified: true })
      .firestore();

    // 1. Draft Isolation
    console.log('--- 1. Draft Isolation ---');
    await runCase('EMU-01', 'Unauthenticated cannot get/list draft leagues or query status==draft', async () => {
      await assertFails(getDoc(doc(anonDb, 'leagues', DRAFT_LEAGUE_ID)));
      await assertFails(getDocs(collection(anonDb, 'leagues')));
      await assertFails(getDocs(query(collection(anonDb, 'leagues'), where('status', '==', 'draft'))));
    });

    await runCase('EMU-02', 'Unauthenticated cannot get/list draft child documents across all 6 collections', async () => {
      await assertFails(getDoc(doc(anonDb, 'competitions', 'comp-draft')));
      await assertFails(getDocs(query(collection(anonDb, 'competitions'), where('leagueId', '==', DRAFT_LEAGUE_ID))));
      await assertFails(getDoc(doc(anonDb, 'participations', 'part-draft')));
      await assertFails(getDocs(query(collection(anonDb, 'participations'), where('leagueId', '==', DRAFT_LEAGUE_ID))));
      await assertFails(getDoc(doc(anonDb, 'players', 'pl-draft')));
      await assertFails(getDocs(query(collection(anonDb, 'players'), where('leagueId', '==', DRAFT_LEAGUE_ID))));
      await assertFails(getDoc(doc(anonDb, 'matches', 'm-draft')));
      await assertFails(getDocs(query(collection(anonDb, 'matches'), where('leagueId', '==', DRAFT_LEAGUE_ID))));
      await assertFails(getDoc(doc(anonDb, 'champions', 'champ-draft')));
      await assertFails(getDocs(query(collection(anonDb, 'champions'), where('leagueId', '==', DRAFT_LEAGUE_ID))));
      await assertFails(getDoc(doc(anonDb, 'news', 'news-draft')));
      await assertFails(getDocs(query(collection(anonDb, 'news'), where('leagueId', '==', DRAFT_LEAGUE_ID))));
    });

    await runCase('EMU-03', 'Super Admin & manage_leagues assistant read/list draft league; ops/inactive/unverified denied', async () => {
      await assertSucceeds(getDoc(doc(superDb, 'leagues', DRAFT_LEAGUE_ID)));
      await assertSucceeds(getDoc(doc(asstLeaguesDb, 'leagues', DRAFT_LEAGUE_ID)));
      await assertSucceeds(getDocs(query(collection(asstLeaguesDb, 'leagues'), where('status', '==', 'draft'))));
      await assertFails(getDoc(doc(asstOpsDb, 'leagues', DRAFT_LEAGUE_ID)));
      await assertFails(getDocs(collection(asstOpsDb, 'leagues')));
      await assertFails(getDocs(query(collection(asstOpsDb, 'leagues'), where('status', '==', 'draft'))));
      await assertSucceeds(
        getDocs(query(collection(asstOpsDb, 'leagues'), where('status', 'in', ['active', 'archived']), limit(100))),
      );
      await assertFails(getDoc(doc(asstInactiveDb, 'leagues', DRAFT_LEAGUE_ID)));
      await assertFails(getDoc(doc(unverifiedSuperDb, 'leagues', DRAFT_LEAGUE_ID)));
    });

    // 2. Public Active/Archived Query Parity
    console.log('\n--- 2. Public Active/Archived Query Parity ---');
    await runCase('EMU-04', 'Unauthenticated leagues query with status in [active, archived] succeeds', async () => {
      const snap = await assertSucceeds(
        getDocs(query(collection(anonDb, 'leagues'), where('status', 'in', ['active', 'archived']), limit(100))),
      );
      assertEqual(snap.docs.length, 2, 'active+archived league count');
    });

    await runCase('EMU-05', 'Unauthenticated unfiltered child list queries fail closed', async () => {
      for (const col of ['competitions', 'participations', 'players', 'matches', 'champions', 'news']) {
        await assertFails(getDocs(query(collection(anonDb, col), limit(50))));
      }
    });

    await runCase('EMU-06', 'Unauthenticated scoped active leagueId queries succeed on all 6 child collections', async () => {
      for (const col of ['competitions', 'participations', 'players', 'matches', 'champions', 'news']) {
        const snap = await assertSucceeds(
          getDocs(query(collection(anonDb, col), where('leagueId', '==', ACTIVE_LEAGUE_ID), limit(50))),
        );
        assertEqual(snap.docs.length >= 1, true, `${col} active docs`);
      }
    });

    await runCase('EMU-07', 'Canonical global announcement list query matches client constraints; legacy omitted doc excluded from list but readable via get', async () => {
      const snap = await assertSucceeds(
        getDocs(
          query(
            collection(anonDb, 'news'),
            where('isGlobalAnnouncement', '==', true),
            where('leagueId', '==', null),
            where('competitionId', '==', null),
            limit(20),
          ),
        ),
      );
      const ids = snap.docs.map((d) => d.id);
      assertEqual(ids.includes('news-global-canonical'), true, 'canonical global included');
      assertEqual(ids.includes('news-global-legacy-omitted'), false, 'omitted-field legacy global excluded from == null list');
      await assertSucceeds(getDoc(doc(anonDb, 'news', 'news-global-legacy-omitted')));
    });

    await runCase('EMU-08', 'Legacy single-doc get omitting leagueId succeeds; global teams & settings remain readable', async () => {
      await assertSucceeds(getDoc(doc(anonDb, 'competitions', 'comp-26-legacy')));
      await assertSucceeds(getDocs(query(collection(anonDb, 'teams'), limit(50))));
      await assertSucceeds(getDoc(doc(anonDb, 'settings', 'global')));
    });

    // 3. Write, RBAC & Lifecycle Enforcement
    console.log('\n--- 3. Write, RBAC & Lifecycle Enforcement ---');
    await runCase('EMU-09', 'manage_leagues assistant can create/edit draft only and cannot activate or set isDefaultLegacy', async () => {
      await assertSucceeds(
        setDoc(doc(asstLeaguesDb, 'leagues', 'league-2029-30-draft'), {
          id: 'league-2029-30-draft',
          slug: '2029-2030',
          name: 'WADUNGAJI 2029/2030',
          seasonLabel: '2029/2030',
          description: 'Draft',
          logoUrl: null,
          status: 'draft',
          startDate: null,
          endDate: null,
          isDefaultLegacy: false,
          createdBy: 'WADUNGAJI Administration',
          createdAt: NOW_ISO,
          updatedAt: NOW_ISO,
          archivedAt: null,
        }),
      );
      await assertFails(
        updateDoc(doc(asstLeaguesDb, 'leagues', DRAFT_LEAGUE_ID), { status: 'active' }),
      );
      await assertFails(
        setDoc(doc(asstLeaguesDb, 'leagues', 'league-bad-legacy'), {
          id: 'league-bad-legacy',
          slug: 'bad-legacy',
          name: 'Bad Legacy',
          seasonLabel: '2030/2031',
          status: 'draft',
          isDefaultLegacy: true,
          createdAt: NOW_ISO,
          updatedAt: NOW_ISO,
        }),
      );
    });

    await runCase('EMU-10', 'Super Admin cannot delete active/legacy leagues or mutate isDefaultLegacy; settings.activeLeagueId must be active', async () => {
      await assertFails(deleteDoc(doc(superDb, 'leagues', ACTIVE_LEAGUE_ID)));
      await assertFails(deleteDoc(doc(superDb, 'leagues', LEGACY_LEAGUE_ID)));
      await assertFails(updateDoc(doc(superDb, 'leagues', LEGACY_LEAGUE_ID), { isDefaultLegacy: false }));
      await assertFails(updateDoc(doc(superDb, 'settings', 'global'), { activeLeagueId: DRAFT_LEAGUE_ID }));
      await assertFails(updateDoc(doc(superDb, 'settings', 'global'), { activeLeagueId: 'does-not-exist' }));
      await assertSucceeds(updateDoc(doc(superDb, 'settings', 'global'), { activeLeagueId: ACTIVE_LEAGUE_ID }));
      await assertSucceeds(deleteDoc(doc(superDb, 'leagues', 'league-2029-30-draft')));
    });

    await runCase('EMU-11', 'Archived season is read-only for assistants across child collections', async () => {
      await assertFails(
        setDoc(doc(asstOpsDb, 'competitions', 'comp-arch-new'), {
          id: 'comp-arch-new',
          leagueId: LEGACY_LEAGUE_ID,
          slug: 'arch-cup',
          name: 'Archived Cup',
          season: '2026/27',
          format: 'knockout',
        }),
      );
      await assertFails(deleteDoc(doc(asstOpsDb, 'participations', 'part-26')));
      await assertFails(deleteDoc(doc(asstOpsDb, 'players', 'pl-26')));
      await assertFails(deleteDoc(doc(asstOpsDb, 'matches', 'm-26')));
      await assertFails(deleteDoc(doc(asstOpsDb, 'news', 'news-26')));
    });

    await runCase('EMU-12', 'Cross-league competitionId/leagueId mismatch is denied for assistants', async () => {
      await assertFails(
        setDoc(doc(asstOpsDb, 'participations', 'part-cross'), {
          id: 'part-cross',
          leagueId: ACTIVE_LEAGUE_ID,
          competitionId: 'comp-draft',
          teamId: 'team-a',
        }),
      );
      await assertFails(
        setDoc(doc(asstOpsDb, 'matches', 'm-cross'), {
          id: 'm-cross',
          leagueId: ACTIVE_LEAGUE_ID,
          competitionId: 'comp-draft',
          homeTeamId: 'team-a',
          awayTeamId: 'team-b',
          stage: 'R1',
          status: 'scheduled',
          homeScore: null,
          awayScore: null,
          goals: [],
        }),
      );
    });

    await runCase('EMU-13', 'Shared global clubs: assistant updates allowed, delete denied; Super Admin delete allowed', async () => {
      await assertSucceeds(updateDoc(doc(asstOpsDb, 'teams', 'team-a'), { managerName: 'Coach Test' }));
      await assertFails(deleteDoc(doc(asstOpsDb, 'teams', 'team-b')));
      await assertSucceeds(deleteDoc(doc(superDb, 'teams', 'team-b')));
    });

    await runCase('EMU-14', 'Global announcements are Super Admin only and forbid non-null leagueId or competitionId', async () => {
      await assertFails(
        setDoc(doc(asstOpsDb, 'news', 'news-asst-global'), {
          id: 'news-asst-global',
          leagueId: null,
          competitionId: null,
          isGlobalAnnouncement: true,
          title: 'Unauthorized Global',
          body: 'Blocked',
          category: 'Announcement',
          publishedAt: NOW_ISO,
        }),
      );
      await assertFails(deleteDoc(doc(asstOpsDb, 'news', 'news-global-canonical')));
      await assertFails(
        setDoc(doc(superDb, 'news', 'news-bad-comp'), {
          id: 'news-bad-comp',
          leagueId: null,
          competitionId: 'comp-27-pl',
          isGlobalAnnouncement: true,
          title: 'Invalid Scoped Global',
          body: 'Blocked',
          category: 'Announcement',
          publishedAt: NOW_ISO,
        }),
      );
      await assertFails(
        setDoc(doc(superDb, 'news', 'news-bad-league'), {
          id: 'news-bad-league',
          leagueId: ACTIVE_LEAGUE_ID,
          competitionId: null,
          isGlobalAnnouncement: true,
          title: 'Invalid League Global',
          body: 'Blocked',
          category: 'Announcement',
          publishedAt: NOW_ISO,
        }),
      );
      await assertSucceeds(
        setDoc(doc(superDb, 'news', 'news-super-global-ok'), {
          id: 'news-super-global-ok',
          leagueId: null,
          competitionId: null,
          isGlobalAnnouncement: true,
          title: 'Valid Global',
          body: 'Allowed',
          category: 'Announcement',
          publishedAt: NOW_ISO,
        }),
      );
    });

    await runCase('EMU-15', 'Schedule-only assistant can create scheduled match without scores, cannot inject completed score', async () => {
      await assertSucceeds(
        setDoc(doc(asstSchedDb, 'matches', 'm-sched-ok'), {
          id: 'm-sched-ok',
          leagueId: ACTIVE_LEAGUE_ID,
          competitionId: 'comp-27-pl',
          homeTeamId: 'team-a',
          awayTeamId: 'team-b',
          stage: 'Matchday 2',
          status: 'scheduled',
          homeScore: null,
          awayScore: null,
          penaltiesHome: null,
          penaltiesAway: null,
          goals: [],
        }),
      );
      await assertFails(
        setDoc(doc(asstSchedDb, 'matches', 'm-sched-score'), {
          id: 'm-sched-score',
          leagueId: ACTIVE_LEAGUE_ID,
          competitionId: 'comp-27-pl',
          homeTeamId: 'team-a',
          awayTeamId: 'team-b',
          stage: 'Matchday 3',
          status: 'completed',
          homeScore: 4,
          awayScore: 0,
          goals: [],
        }),
      );
    });

    await runCase('EMU-21', 'Match update permission-split enforces schedule vs results isolation and immutable linkage fields', async () => {
      // manage_matches-only may update schedule fields on non-completed match
      await assertSucceeds(
        updateDoc(doc(asstSchedDb, 'matches', 'm-27-sched'), {
          venue: 'Arena One',
          kickoffAt: '2026-12-25T18:00:00.000Z',
          status: 'postponed',
          updatedAt: '2026-12-22T01:00:00.000Z',
        }),
      );
      // manage_matches-only CANNOT alter scores or mark completed
      await assertFails(
        updateDoc(doc(asstSchedDb, 'matches', 'm-27-sched'), {
          homeScore: 3,
          awayScore: 1,
          status: 'completed',
        }),
      );
      // manage_matches-only CANNOT modify a completed match
      await assertFails(
        updateDoc(doc(asstSchedDb, 'matches', 'm-27-completed'), {
          venue: 'Tampered Venue',
        }),
      );
      await assertFails(
        updateDoc(doc(asstSchedDb, 'matches', 'm-27-completed'), {
          status: 'scheduled',
        }),
      );

      // enter_results-only CANNOT alter schedule fields (stage/venue/kickoffAt)
      await assertFails(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          stage: 'Hijacked Stage',
        }),
      );
      await assertFails(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          venue: 'Hijacked Venue',
        }),
      );
      // enter_results-only CANNOT mark completed with null score
      await assertFails(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          status: 'completed',
          homeScore: null,
          awayScore: null,
        }),
      );
      // enter_results-only CAN record valid completed result
      await assertSucceeds(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          status: 'completed',
          homeScore: 1,
          awayScore: 0,
          updatedAt: '2026-12-22T02:00:00.000Z',
        }),
      );

      // Both assistants CANNOT change immutable leagueId, competitionId, team IDs, or createdAt
      await assertFails(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          leagueId: DRAFT_LEAGUE_ID,
        }),
      );
      await assertFails(
        updateDoc(doc(asstSchedDb, 'matches', 'm-27-completed'), {
          competitionId: 'comp-draft',
        }),
      );
      await assertFails(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          homeTeamId: 'team-b',
          awayTeamId: 'team-a',
        }),
      );
      await assertFails(
        updateDoc(doc(asstResultsDb, 'matches', 'm-27-sched'), {
          createdAt: '2020-01-01T00:00:00.000Z',
        }),
      );
    });

    // 4. Identity, Access Control & Audit Integrity
    console.log('\n--- 4. Identity, Access Control & Audit Integrity ---');
    await runCase('EMU-16', 'adminAccess/admins block spoofing, non-super-admin writes, and Super Admin self-lockout', async () => {
      await assertFails(
        setDoc(doc(asstOpsDb, 'adminAccess', 'hacker@wadungaji.test'), {
          email: 'hacker@wadungaji.test',
          role: 'admin_assistant',
          permissions: ['manage_leagues'],
          isActive: true,
        }),
      );
      await assertFails(
        setDoc(doc(superDb, 'adminAccess', 'other@wadungaji.test'), {
          email: 'other@wadungaji.test',
          role: 'super_admin',
          permissions: [],
          isActive: true,
        }),
      );
      await assertFails(
        updateDoc(doc(superDb, 'adminAccess', SUPER_EMAIL), { isActive: false }),
      );
      await assertFails(deleteDoc(doc(superDb, 'admins', 'admin-super')));
    });

    await runCase('EMU-17', 'participantAccess validates canonical schema and rejects drifted/unauthorized writes', async () => {
      await assertSucceeds(
        setDoc(doc(superDb, 'participantAccess', 'player@wadungaji.test'), {
          email: 'player@wadungaji.test',
          isActive: true,
          teamId: 'team-a',
          competitionIds: ['comp-27-pl'],
          updatedAt: NOW_ISO,
        }),
      );
      await assertFails(
        setDoc(doc(superDb, 'participantAccess', 'drift@wadungaji.test'), {
          email: 'drift@wadungaji.test',
          isActive: true,
          displayName: 'Old Drift Field',
          role: 'player',
        }),
      );
      await assertFails(
        setDoc(doc(asstOpsDb, 'participantAccess', 'unauth@wadungaji.test'), {
          email: 'unauth@wadungaji.test',
          isActive: true,
        }),
      );
    });

    await runCase('EMU-18', 'auditLogs allow self-attributed assistant append, block spoofing, and forbid update/delete', async () => {
      await assertSucceeds(
        setDoc(doc(asstOpsDb, 'auditLogs', 'log-asst-ok'), {
          id: 'log-asst-ok',
          actorId: 'uid-ops',
          actorEmail: 'ops@wadungaji.test',
          actorRole: 'admin_assistant',
          action: 'TEST',
          targetType: 'league',
          targetId: ACTIVE_LEAGUE_ID,
          summary: 'Emulator audit check',
          createdAt: NOW_ISO,
        }),
      );
      await assertFails(
        setDoc(doc(asstOpsDb, 'auditLogs', 'log-spoof'), {
          id: 'log-spoof',
          actorId: 'uid-ops',
          actorEmail: SUPER_EMAIL,
          actorRole: 'super_admin',
          action: 'SPOOF',
          targetType: 'league',
          targetId: ACTIVE_LEAGUE_ID,
          summary: 'Should fail',
          createdAt: NOW_ISO,
        }),
      );
      await assertFails(updateDoc(doc(superDb, 'auditLogs', 'log-asst-ok'), { summary: 'Mutated' }));
      await assertFails(deleteDoc(doc(superDb, 'auditLogs', 'log-asst-ok')));
    });

    // 5. Community Rules & Paged Composite Queries
    console.log('\n--- 5. Community Rules & Paged Composite Queries ---');
    await runCase('EMU-19', 'Community queries enforce isHidden==false, parent post visibility, and author-only complaints', async () => {
      const postsSnap = await assertSucceeds(
        getDocs(query(collection(playerDb, 'communityPosts'), where('isHidden', '==', false), limit(20))),
      );
      assertEqual(postsSnap.docs.some((d) => d.id === 'post-hidden'), false, 'hidden post excluded');
      await assertFails(getDocs(query(collection(playerDb, 'communityPosts'), limit(20))));
      await assertSucceeds(
        getDocs(
          query(
            collection(playerDb, 'communityReplies'),
            where('postId', '==', 'post-visible'),
            where('isHidden', '==', false),
            limit(20),
          ),
        ),
      );
      await assertSucceeds(
        getDocs(query(collection(playerDb, 'complaints'), where('authorUid', '==', 'uid-player'), limit(20))),
      );
      await assertFails(getDocs(query(collection(playerDb, 'complaints'), limit(20))));
      await assertSucceeds(
        setDoc(doc(playerDb, 'complaints', 'complaint-new'), {
          id: 'complaint-new',
          authorUid: 'uid-player',
          authorName: 'League Fan',
          category: 'suggestion',
          subject: 'Emulator Test Complaint',
          description: 'Validating serverTimestamp constraint in rules.',
          status: 'open',
          adminResponse: '',
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        }),
      );
    });

    await runCase('EMU-20', 'Paged composite queries matching fetchCompleteCollectionClient & fetchNewsPage succeed', async () => {
      await assertSucceeds(
        getDocs(
          query(
            collection(anonDb, 'matches'),
            where('leagueId', '==', ACTIVE_LEAGUE_ID),
            orderBy(documentId(), 'asc'),
            limit(50),
          ),
        ),
      );
      await assertSucceeds(
        getDocs(
          query(
            collection(anonDb, 'news'),
            where('leagueId', '==', ACTIVE_LEAGUE_ID),
            orderBy('publishedAt', 'desc'),
            orderBy(documentId(), 'desc'),
            limit(20),
          ),
        ),
      );
    });

    await runCase('EMU-22', 'participants_only community privacy enforces membership, participantAccess isolation, and atomic reply/report batches', async () => {
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        await updateDoc(doc(ctx.firestore(), 'settings', 'global'), {
          communityPrivacy: 'participants_only',
        });
      });

      try {
        // Unauthenticated and non-participant outsider are denied reads and writes
        await assertFails(getDoc(doc(anonDb, 'communityPosts', 'post-visible')));
        await assertFails(
          getDocs(query(collection(anonDb, 'communityPosts'), where('isHidden', '==', false), limit(20))),
        );
        await assertFails(
          getDocs(
            query(
              collection(anonDb, 'communityReplies'),
              where('postId', '==', 'post-visible'),
              where('isHidden', '==', false),
              limit(20),
            ),
          ),
        );
        await assertFails(getDoc(doc(outsiderDb, 'communityPosts', 'post-visible')));
        await assertFails(
          getDocs(query(collection(outsiderDb, 'communityPosts'), where('isHidden', '==', false), limit(20))),
        );
        await assertFails(
          setDoc(doc(outsiderDb, 'communityPosts', 'post-outsider'), {
            id: 'post-outsider',
            authorUid: 'uid-outsider',
            authorName: 'Outsider',
            category: 'general',
            body: 'Should be blocked in private mode.',
            isHidden: false,
            reportCount: 0,
            replyCount: 0,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          }),
        );

        // Verified participant, active assistant, and Super Admin can read visible posts/replies
        await assertSucceeds(getDoc(doc(memberDb, 'communityPosts', 'post-visible')));
        await assertSucceeds(
          getDocs(query(collection(memberDb, 'communityPosts'), where('isHidden', '==', false), limit(20))),
        );
        await assertSucceeds(
          getDocs(
            query(
              collection(memberDb, 'communityReplies'),
              where('postId', '==', 'post-visible'),
              where('isHidden', '==', false),
              limit(20),
            ),
          ),
        );
        await assertSucceeds(getDoc(doc(asstOpsDb, 'communityPosts', 'post-visible')));
        await assertSucceeds(getDoc(doc(superDb, 'communityPosts', 'post-visible')));

        // participantAccess self-read allowed; reading another member's record denied
        await assertSucceeds(getDoc(doc(memberDb, 'participantAccess', 'member@wadungaji.test')));
        await assertFails(getDoc(doc(memberDb, 'participantAccess', 'player@wadungaji.test')));
        await assertFails(getDocs(collection(memberDb, 'participantAccess')));

        // Standalone replyCount bump without paired reply doc MUST fail
        await assertFails(
          updateDoc(doc(memberDb, 'communityPosts', 'post-visible'), {
            replyCount: 2,
            lastReplyId: 'reply-missing',
            updatedAt: serverTimestamp(),
          }),
        );

        // Atomic batch creating reply + incrementing replyCount + setting lastReplyId MUST succeed
        const replyBatch = writeBatch(memberDb);
        replyBatch.set(doc(memberDb, 'communityReplies', 'reply-atomic'), {
          id: 'reply-atomic',
          postId: 'post-visible',
          authorUid: 'uid-member',
          authorName: 'Club Member',
          body: 'Atomic reply test.',
          isHidden: false,
          createdAt: serverTimestamp(),
        });
        replyBatch.update(doc(memberDb, 'communityPosts', 'post-visible'), {
          replyCount: 2,
          lastReplyId: 'reply-atomic',
          updatedAt: serverTimestamp(),
        });
        await assertSucceeds(replyBatch.commit());

        // Atomic batch creating report + incrementing reportCount + setting lastReportId MUST succeed
        const reportBatch = writeBatch(memberDb);
        reportBatch.set(doc(memberDb, 'communityReports', 'report-atomic'), {
          id: 'report-atomic',
          targetType: 'post',
          targetId: 'post-visible',
          postId: 'post-visible',
          reason: 'Audit test report.',
          reporterUid: 'uid-member',
          reporterName: 'Club Member',
          status: 'pending',
          createdAt: serverTimestamp(),
        });
        reportBatch.update(doc(memberDb, 'communityPosts', 'post-visible'), {
          reportCount: 1,
          lastReportId: 'report-atomic',
          updatedAt: serverTimestamp(),
        });
        await assertSucceeds(reportBatch.commit());

        // communityReports and moderationLogs remain Super Admin only for reads
        await assertFails(getDoc(doc(memberDb, 'communityReports', 'report-atomic')));
        await assertFails(getDocs(collection(memberDb, 'communityReports')));
        await assertFails(getDocs(collection(memberDb, 'moderationLogs')));
        await assertSucceeds(getDoc(doc(superDb, 'communityReports', 'report-atomic')));
        await assertSucceeds(getDocs(query(collection(superDb, 'moderationLogs'), limit(10))));
      } finally {
        await testEnv.withSecurityRulesDisabled(async (ctx) => {
          await updateDoc(doc(ctx.firestore(), 'settings', 'global'), {
            communityPrivacy: 'public',
          });
        });
      }
    });
  } finally {
    await testEnv.cleanup();
  }

  console.log(`\n=== ISOLATED FIRESTORE EMULATOR RESULTS: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) {
    process.exit(1);
  }
}

void main().catch((err) => {
  console.error('[EMULATOR TEST FATAL]', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
