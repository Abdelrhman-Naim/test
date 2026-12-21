import { scanBundle } from '../../worker/checks/secrets/bundle';
import { addSecretResults } from './secret-results';
import { normalizeLegacyResult } from './findings-adapter';
import { runAutomaticApiHttp, identityCapability, type ApiHttpTransport } from './auto-api-http';
import { mergeApiServices } from './api-discovery';
import { setTimeout as pause } from 'node:timers/promises';
import { analyze, coverage } from './audit';
import { withDeadline } from './deadline';
import { SCORE_VERSION } from './scoring';
import { collect as collectSafeHttp, redact, safeFetchPage, validateTarget } from './network';
import {
  CRAWL_DURATION_CAP_MS,
  CRAWL_MAX_PAGES_CAP,
  DEFAULT_CRAWL_MAX_PAGES,
  normalizeCrawlUrl,
  parseRobots,
  parseSitemap,
} from './crawler';
import { probeSensitivePaths } from './exposure';
import { discoverSubdomainsCrtSh, type TextTransport } from './intel/crtsh';
import { checkHostsUrlhaus, type JsonTransport } from './intel/urlhaus';
import type { Store } from './db';
import type { HttpPage, Scan, ScanResult, ScanEvent } from './types';

export type FetchPage = (
  url: string,
  origin?: string,
  signal?: AbortSignal,
  progress?: (message: string) => void,
  allowed?: (url: string) => boolean
) => Promise<HttpPage>;

export type JobOptions = {
  budgetMs?: number;
  requestTimeoutMs?: number;
  maxPages?: number;
  fetchDiscovery?: FetchPage;
  apiHttpTransport?: ApiHttpTransport;
  exposureTransport?: typeof safeFetchPage;
  crtshTransport?: TextTransport;
  urlhausTransport?: JsonTransport;
  urlhausAuthKey?: string;
};

const defaultFetchPage: FetchPage = (url, origin, signal, _progress, allowed) =>
  collectSafeHttp(url, origin, 0, { signal, allowUrl: allowed });

const DEFAULT_SERVERLESS_MAX_PAGES = DEFAULT_CRAWL_MAX_PAGES;
const SERVERLESS_MAX_PAGES_CAP = CRAWL_MAX_PAGES_CAP;
const DEFAULT_SERVERLESS_BUDGET_MS = CRAWL_DURATION_CAP_MS;

export async function runJob(
  store: Store,
  job: Scan,
  fetchPage: FetchPage = defaultFetchPage,
  delay = 250,
  options: JobOptions = {}
): Promise<void> {
  const project = await store.ownedProject(job.owner_id, job.project_id);
  if (!project) return;

  const config = job.crawlOptions ?? {
    mode: 'quick' as const,
    maxPages: DEFAULT_SERVERLESS_MAX_PAGES,
    maxDurationMs: DEFAULT_SERVERLESS_BUDGET_MS,
  };
  const budgetMs =
    options.budgetMs ??
    Math.min(DEFAULT_SERVERLESS_BUDGET_MS, config.maxDurationMs || DEFAULT_SERVERLESS_BUDGET_MS);
  const max = Math.min(
    SERVERLESS_MAX_PAGES_CAP,
    Math.max(1, options.maxPages ?? config.maxPages ?? DEFAULT_SERVERLESS_MAX_PAGES)
  );

  const initialCoverage = structuredClone(coverage);
  const attackSurface = initialCoverage.find((c) => c.id === 'attack_surface');
  if (attackSurface) {
    attackSurface.detail =
      'اكتشاف مراجع API وفحص المسارات الحساسة (/.env و/.git/HEAD) ونطاقات crt.sh الفرعية وسمعة المضيفين.';
  }

  const result: ScanResult = {
    findings: [],
    services: [],
    coverage: initialCoverage,
    pages: [],
    errors: [],
    scope: redact(project.url),
    engine: 'aegis-link-audit@0.12.0',
    capabilities: [identityCapability],
    apiDiscovery: { files: 0, origins: 0, excluded: 0, limited: false },
    events: [],
    checks: [],
    scoreVersion: SCORE_VERSION,
    collection: { attempted: 0, discovered: 1, scriptAttempts: 0, scriptSuccesses: 0 },
    crawl: {
      mode: config.mode,
      maxPages: max,
      maxDurationMs: budgetMs,
      remaining: 1,
      skipped: 0,
      failed: 0,
      sitemaps: 0,
      discoveryLimited: false,
      skippedSamples: [],
      discoveryWarnings: [],
    },
  };

  function mergeDiscovery(out: ReturnType<typeof analyze>) {
    const capped = mergeApiServices(result.services, out.services);
    result.apiDiscovery!.files += out.apiDiscovery?.files ?? 0;
    result.apiDiscovery!.excluded += out.apiDiscovery?.excluded ?? 0;
    result.apiDiscovery!.limited =
      result.apiDiscovery!.limited || capped || Boolean(out.apiDiscovery?.limited);
    result.apiDiscovery!.origins = result.services.filter((s) => /API|Supabase/i.test(s.type)).length;
  }

  const crawl = result.crawl!;
  const origin = new URL(project.url).origin;
  const started = Date.now();
  const queue: string[] = [];
  const pending = new Set<string>();
  const discovered = new Set<string>();
  const visited = new Set<string>();
  const resources = new Set<string>();
  const inventoryLimit = Math.min(40000, Math.max(10000, max * 4));
  let cursor = 0;
  let eventId = 0;
  let lastPersist = 0;
  let robots = parseRobots('');
  let active = true;
  let dbChain: Promise<void> = Promise.resolve();

  const runDb = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = dbChain.then(fn, fn);
    dbChain = next.then(
      () => {},
      () => {}
    );
    return next;
  };

  const checkRunning = async () => {
    const ok = await runDb(() => store.isRunning(job.id));
    active = ok;
    return ok;
  };

  const syncCounts = () => {
    result.collection!.discovered = discovered.size;
    crawl.remaining = pending.size;
  };

  const publish = (stage: string, force = false): Promise<void> => {
    syncCounts();
    if (force || result.pages.length < 3 || Date.now() - lastPersist >= 1000) {
      lastPersist = Date.now();
      const snapshot = normalizeLegacyResult(result);
      const safeStage = redact(stage);
      return runDb(() => store.progress(job.id, safeStage, snapshot)).catch(() => {});
    }
    return dbChain;
  };

  const event = (
    phase: ScanEvent['phase'],
    status: ScanEvent['status'],
    message: string,
    url?: string
  ) => {
    result.events!.push({
      id: String(++eventId),
      at: Date.now(),
      phase,
      status,
      message: redact(message),
      ...(url ? { url: redact(url) } : {}),
    });
    if (result.events!.length > 300) {
      result.events!.splice(0, result.events!.length - 300);
    }
    void publish(message);
  };

  const error = (message: string) => {
    if (result.errors.length < 500) result.errors.push(redact(message));
  };

  const skip = (url: string, reason: string) => {
    crawl.skipped++;
    if (crawl.skippedSamples.length < 15) {
      crawl.skippedSamples.push({ url: redact(url.split('?')[0]).slice(0, 2048), reason });
    }
  };

  const enqueue = (input: string, base = project.url) => {
    const url = normalizeCrawlUrl(input, base, origin);
    if (!url) {
      skip(input, 'رابط خارج النطاق أو ليس صفحة قابلة للزحف أو يحمل معاملات حساسة');
      return;
    }
    if (discovered.has(url) || visited.has(url)) return;
    if (discovered.size >= inventoryLimit) {
      crawl.discoveryLimited = true;
      skip(url, 'تجاوز سقف قائمة الاكتشاف');
      return;
    }
    discovered.add(url);
    pending.add(url);
    queue.push(url);
    syncCounts();
  };

  enqueue(project.url);

  const fetchBounded = (url: string, discovery = false, extraLimit = Infinity, asset = false) => {
    const remaining = Math.min(budgetMs - (Date.now() - started), extraLimit);
    if (remaining <= 0) return Promise.reject(new Error('انتهت مهلة الفحص الكلية'));
    if (project.verified_until < Date.now()) return Promise.reject(new Error('انتهى تفويض النطاق'));
    const controller = new AbortController();
    const loader = discovery ? (options.fetchDiscovery ?? fetchPage) : fetchPage;
    const allowed = (target: string) =>
      Boolean(normalizeCrawlUrl(target, url, origin, discovery || asset ? 'resource' : 'page')) &&
      (new URL(target).pathname === '/robots.txt' || robots.allowed(target));

    let rejectAbort: (reason: unknown) => void = () => {};
    const interrupted = new Promise<never>((_, reject) => {
      rejectAbort = reject;
    });
    const abort = () => rejectAbort(controller.signal.reason);
    controller.signal.addEventListener('abort', abort, { once: true });

    let checking = false;
    const watch = setInterval(() => {
      if (checking) return;
      checking = true;
      void checkRunning()
        .then((ok) => {
          if (!ok || project.verified_until < Date.now()) {
            controller.abort(new Error('أُلغي الفحص أو انتهى تفويضه'));
          }
        })
        .catch((error) => {
          controller.abort(error instanceof Error ? error : new Error(String(error)));
        })
        .finally(() => {
          checking = false;
        });
    }, 200);

    const work = Promise.resolve().then(() =>
      loader(
        url,
        origin,
        controller.signal,
        (message) => {
          if (!controller.signal.aborted && active) event('fetch', 'running', message, url);
        },
        allowed
      )
    );
    return withDeadline(
      Promise.race([work, interrupted]),
      Math.min(options.requestTimeoutMs ?? (discovery ? 10000 : 25000), remaining),
      () => controller.abort(new Error('انتهت مهلة جمع المورد'))
    ).finally(() => {
      clearInterval(watch);
      controller.signal.removeEventListener('abort', abort);
    });
  };

  if (!(await checkRunning())) {
    await dbChain;
    return;
  }

  if (config.mode === 'full') {
    const discoveryEnd = Math.min(started + budgetMs, Date.now() + 30000);
    event('discovery', 'running', 'قراءة robots.txt وخرائط الموقع لاكتشاف الصفحات');
    try {
      const r = await fetchBounded(
        new URL('/robots.txt', origin).href,
        true,
        discoveryEnd - Date.now()
      );
      if (!(await checkRunning())) {
        await dbChain;
        return;
      }
      if (r.status === 200) robots = parseRobots(r.body);
      else if (![404, 410].includes(r.status)) {
        crawl.discoveryLimited = true;
        crawl.discoveryWarnings.push(`robots.txt: HTTP ${r.status}؛ قواعده لم تتوفر.`);
      }
    } catch (e) {
      crawl.discoveryLimited = true;
      crawl.discoveryWarnings.push(
        redact(`تعذر قراءة robots.txt: ${e instanceof Error ? e.message : 'اتصال'}`)
      );
    }
    if (!(await checkRunning())) {
      await dbChain;
      return;
    }

    const absoluteMap = (value: string, base: string) => {
      try {
        return new URL(value, base).href;
      } catch {
        return value;
      }
    };
    const declaredMaps = robots.sitemaps.map((value) => absoluteMap(value, origin));
    const maps = [
      ...declaredMaps,
      new URL('/sitemap.xml', origin).href,
      new URL('/sitemap_index.xml', origin).href,
      new URL('/wp-sitemap.xml', origin).href,
    ];
    const seenMaps = new Set<string>();
    const requiredMaps = new Set(declaredMaps);
    let mi = 0;

    while (
      mi < maps.length &&
      seenMaps.size < 50 &&
      Date.now() < discoveryEnd &&
      (await checkRunning())
    ) {
      const raw = maps[mi++];
      let url: string;
      try {
        const u = validateTarget(new URL(raw, origin).href);
        if (u.origin !== origin) throw new Error();
        url = u.href;
      } catch {
        skip(raw, 'خريطة خارج نطاق الموقع أو غير آمنة');
        continue;
      }
      if (seenMaps.has(url)) continue;
      seenMaps.add(url);
      if (!robots.allowed(url)) {
        skip(url, 'مستبعد حسب robots.txt');
        continue;
      }
      try {
        event('discovery', 'running', `قراءة خريطة الموقع ${seenMaps.size}: ${url}`, url);
        const map = await fetchBounded(url, true, discoveryEnd - Date.now());
        if (!(await checkRunning())) {
          await dbChain;
          return;
        }
        if ([404, 410].includes(map.status)) {
          if (requiredMaps.has(url)) {
            crawl.discoveryLimited = true;
            if (crawl.discoveryWarnings.length < 30) {
              crawl.discoveryWarnings.push(`خريطة معلنة غير متاحة: ${redact(url)} • HTTP ${map.status}`);
            }
          }
          continue;
        }
        if (map.status !== 200) {
          crawl.discoveryLimited = true;
          if (crawl.discoveryWarnings.length < 30) {
            crawl.discoveryWarnings.push(`خريطة ${redact(url)}: HTTP ${map.status}`);
          }
          continue;
        }
        const mapBase = validateTarget(map.url);
        if (mapBase.origin !== origin || !robots.allowed(mapBase.href)) {
          throw new Error('وجهة الخريطة النهائية خارج نطاق الزحف المسموح');
        }
        const parsed = parseSitemap(map.rawBody ?? map.body);
        if (parsed.kind === 'invalid') {
          if (requiredMaps.has(url)) {
            crawl.discoveryLimited = true;
            crawl.discoveryWarnings.push('خريطة معلنة غير مقروءة: ' + redact(url));
          }
          continue;
        }
        crawl.sitemaps++;
        if (parsed.kind === 'index') {
          for (const value of parsed.urls) {
            const child = absoluteMap(value, mapBase.href);
            requiredMaps.add(child);
            if (maps.length < 1000) maps.push(child);
            else crawl.discoveryLimited = true;
          }
        } else {
          for (const link of parsed.urls) enqueue(link, mapBase.href);
        }
        event(
          'discovery',
          'done',
          `قرئت خريطة: ${parsed.urls.length} رابطًا، ${discovered.size} رابط صفحة مقبول حتى الآن`,
          url
        );
      } catch (e) {
        crawl.discoveryLimited = true;
        if (crawl.discoveryWarnings.length < 30) {
          crawl.discoveryWarnings.push(
            redact(`تعذر قراءة ${url}: ${e instanceof Error ? e.message : 'اتصال'}`)
          );
        }
      }
    }
    if (mi < maps.length) {
      crawl.discoveryLimited = true;
      if (crawl.discoveryWarnings.length < 30) {
        crawl.discoveryWarnings.push(
          'لم تكتمل قراءة كل خرائط الموقع ضمن ميزانية الاكتشاف (30 ثانية / 50 خريطة).'
        );
      }
    }
    event(
      'discovery',
      'done',
      `اكتشاف أولي: ${discovered.size} روابط صفحات، ${crawl.sitemaps} خرائط مقروءة. يستمر الاكتشاف أثناء الزحف.`
    );
  }

  while (cursor < queue.length && result.collection!.attempted < max && Date.now() - started < budgetMs) {
    if (!(await checkRunning())) {
      await dbChain;
      return;
    }
    if (project.verified_until < Date.now()) {
      crawl.stopReason = 'scope_expired';
      error('انتهى تفويض النطاق');
      break;
    }
    const url = queue[cursor++];
    if (!pending.delete(url) || visited.has(url)) continue;
    if (!robots.allowed(url)) {
      visited.add(url);
      skip(url, 'مستبعد حسب robots.txt');
      syncCounts();
      continue;
    }
    visited.add(url);
    result.collection!.attempted++;
    syncCounts();
    try {
      event(
        'fetch',
        'running',
        `جمع الصفحة ${result.collection!.attempted} • مكتشف ${discovered.size} • متبقٍ ${pending.size}`,
        url
      );
      const page = await fetchBounded(url);
      if (!(await checkRunning())) {
        await dbChain;
        return;
      }
      if (!normalizeCrawlUrl(page.url, project.url, origin) || !robots.allowed(page.url)) {
        throw new Error('وجهة الصفحة النهائية خارج نطاق صفحات الزحف');
      }
      visited.add(page.url);
      pending.delete(page.url);
      if (result.pages.some((p) => p.url === redact(page.url))) continue;
      if (!/text\/html|application\/xhtml\+xml/i.test(page.headers['content-type'] ?? '')) {
        skip(url, 'الاستجابة ليست HTML');
        event('fetch', 'warning', 'استبعد مورد غير HTML', url);
        continue;
      }
      if (page.collectorWarning && !result.errors.includes(page.collectorWarning)) {
        error(page.collectorWarning);
      }
      if (page.status >= 400) {
        crawl.failed++;
        error(`HTTP ${page.status}: ${url}`);
      }
      event(
        'fetch',
        page.status >= 400 ? 'warning' : 'done',
        `وصلت استجابة HTTP ${page.status} • ${page.bytes} بايت`,
        page.url
      );
      event('analyze', 'running', 'تحليل سياسات الأمان والكوكيز والأسرار والمحتوى وقواعد الصفحة', page.url);
      try {
        addSecretResults(result, 'bundle', scanBundle([{ path: page.url, content: page.sourceBody ?? page.body }]));
      } catch {
        addSecretResults(result, 'bundle', [], 'incomplete');
      }
      const out = analyze(page);
      result.pages.push({
        url: redact(page.url),
        status: page.status,
        elapsedMs: page.elapsedMs,
        bytes: page.bytes,
      });
      result.findings.push(...out.findings);
      result.checks!.push(...out.checks);
      event(
        'analyze',
        'done',
        `اكتمل تحليل الأمان: ${out.checks.length} نتيجة قاعدة و${out.findings.length} ملاحظة`,
        page.url
      );
      mergeDiscovery(out);
      if (page.status >= 200 && page.status < 300) {
        for (const link of out.links) enqueue(link, page.url);
      }
      await publish(`فُحصت ${result.pages.length} صفحة • مكتشف ${discovered.size} • متبقٍ ${pending.size}`);

      for (const src of out.scripts) {
        if (Date.now() - started >= budgetMs || resources.size >= 3 || resources.has(src)) continue;
        if (!(await checkRunning())) {
          await dbChain;
          return;
        }
        resources.add(src);
        result.collection!.scriptAttempts++;
        if (delay) await pause(Math.min(delay, Math.max(0, budgetMs - (Date.now() - started))));
        try {
          event('asset', 'running', 'فحص مصدر JavaScript للأسرار والمراجع العامة', src);
          const asset = await fetchBounded(src, false, Infinity, true);
          if (!(await checkRunning())) {
            await dbChain;
            return;
          }
          if (
            asset.status < 200 ||
            asset.status >= 300 ||
            !/(?:javascript|ecmascript|text\/plain)/i.test(asset.headers['content-type'] ?? '')
          ) {
            throw new Error(`HTTP ${asset.status}: لم تجمع استجابة JavaScript نصية ناجحة`);
          }
          try {
            addSecretResults(result, 'bundle', scanBundle([{ path: asset.url, content: asset.body }]));
          } catch {
            addSecretResults(result, 'bundle', [], 'incomplete');
          }
          const a = analyze(asset);
          result.collection!.scriptSuccesses++;
          result.checks!.push(
            ...a.checks.filter((c) => c.rule === 'security.secret' || c.rule.startsWith('security.api-'))
          );
          result.findings.push(
            ...a.findings.filter(
              (f) => f.rule === 'security.secret' || f.rule === 'security.api-reference-https'
            )
          );
          mergeDiscovery(a);
          event('asset', 'done', `جُمع مصدر JavaScript • HTTP ${asset.status}`, src);
        } catch (e) {
          event('asset', 'warning', e instanceof Error ? e.message : 'تعذر جلب المصدر', src);
          result.checks!.push({
            id: 'security.secret|' + redact(src),
            rule: 'security.secret',
            category: 'secrets',
            status: 'unavailable',
            weight: 4,
            title: 'فحص أنماط المفاتيح في مصدر JavaScript',
            url: redact(src),
            evidence: 'لم يجمع المصدر بنجاح؛ لا يمكن اعتباره خاليًا من الأسرار.',
            recommendation: 'راجع المصدر وسبب فشل جمعه.',
          });
          error(`تعذر جلب ${src}: ${e instanceof Error ? e.message : 'اتصال'}`);
        }
      }
    } catch (e) {
      if (!(await checkRunning())) {
        await dbChain;
        return;
      }
      crawl.failed++;
      event('fetch', 'warning', e instanceof Error ? e.message : 'خطأ اتصال', url);
      error(`تعذر جمع ${url}: ${e instanceof Error ? e.message : 'خطأ اتصال'}`);
    }
    await publish(`جُمعت ${result.pages.length} صفحة • متبقٍ ${pending.size}`);
    if (delay) await pause(Math.min(delay, Math.max(0, budgetMs - (Date.now() - started))));
  }

  if (!(await checkRunning())) {
    await dbChain;
    return;
  }
  syncCounts();
  crawl.stopReason ??=
    Date.now() - started >= budgetMs
      ? 'time_limit'
      : pending.size
        ? 'page_limit'
        : crawl.discoveryLimited
          ? 'discovery_limit'
          : 'exhausted';
  if (crawl.stopReason !== 'exhausted') {
    error(
      `سبب توقف الزحف: ${crawl.stopReason}؛ متبقٍ ${pending.size} رابطًا معروفًا. قد توجد صفحات لم تُكتشف.`
    );
  }

  const withBudgetSignal = async <T>(fn: (signal: AbortSignal) => Promise<T>): Promise<T> => {
    const remaining = budgetMs - (Date.now() - started);
    if (remaining <= 0) {
      return fn(AbortSignal.abort(new Error('انتهت ميزانية الوقت')));
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('انتهت ميزانية الوقت')), remaining);
    timer.unref?.();
    let checking = false;
    const watch = setInterval(() => {
      if (checking) return;
      checking = true;
      void checkRunning()
        .then((ok) => {
          if (!ok || project.verified_until < Date.now()) {
            controller.abort(new Error('أُلغي الفحص أو انتهى تفويضه'));
          }
        })
        .catch((error) => {
          controller.abort(error instanceof Error ? error : new Error(String(error)));
        })
        .finally(() => {
          checking = false;
        });
    }, 50);
    watch.unref?.();
    try {
      return await fn(controller.signal);
    } finally {
      clearTimeout(timer);
      clearInterval(watch);
    }
  };

  // 1. Sensitive path exposure probes (/.env, /.git/HEAD) on verified target origin
  const exposureTransport =
    options.exposureTransport ??
    (fetchPage !== defaultFetchPage
      ? (url, opts) => fetchPage(url, opts?.origin, opts?.signal)
      : safeFetchPage);

  event('analyze', 'running', 'فحص المسارات الحساسة (/.env و/.git/HEAD) ضمن الأصل الموثق.');
  const exposure = await withBudgetSignal((signal) =>
    probeSensitivePaths(origin, { transport: exposureTransport, signal })
  );
  if (!(await checkRunning())) {
    await dbChain;
    return;
  }
  result.checks!.push(...exposure.checks);
  result.findings.push(...exposure.findings);

  // 2. Passive subdomain discovery via crt.sh (never probes discovered subdomains)
  event('analyze', 'running', 'استعلام سلبي في سجلات الشهادات (crt.sh) عن النطاقات الفرعية.');
  const crtsh = await withBudgetSignal((signal) =>
    discoverSubdomainsCrtSh(project.url, { transport: options.crtshTransport, signal })
  );
  if (!(await checkRunning())) {
    await dbChain;
    return;
  }
  result.subdomains = crtsh.subdomains;
  result.checks!.push(crtsh.check);
  result.threatIntel ??= {};
  result.threatIntel.crtsh = {
    status: crtsh.status,
    count: crtsh.subdomains.length,
    checkedAt: Date.now(),
    detail: crtsh.check.evidence,
  };

  // 3. External host reputation check via URLhaus (optional URLHAUS_AUTH_KEY)
  const siteHostname = new URL(origin).hostname.toLowerCase();
  const externalHosts = [
    ...new Set(
      result.services
        .map((s) => {
          try {
            return new URL(s.origin).hostname.toLowerCase();
          } catch {
            return '';
          }
        })
        .filter((host) => Boolean(host) && host !== siteHostname)
    ),
  ];
  event('analyze', 'running', 'فحص سمعة المضيفين الخارجيين عبر URLhaus.');
  const urlhaus = await withBudgetSignal((signal) =>
    checkHostsUrlhaus(externalHosts, {
      authKey: options.urlhausAuthKey,
      transport: options.urlhausTransport,
      signal,
    })
  );
  if (!(await checkRunning())) {
    await dbChain;
    return;
  }
  result.checks!.push(...urlhaus.checks);
  result.findings.push(...urlhaus.findings);
  result.threatIntel.urlhaus = {
    status: urlhaus.status,
    checkedHosts: urlhaus.status === 'not_configured' ? 0 : Math.min(15, externalHosts.length),
    matches: urlhaus.matches.length,
    checkedAt: Date.now(),
    ...(urlhaus.checks[0]?.evidence ? { detail: urlhaus.checks[0].evidence } : {}),
  };

  // 4. Verified same-origin automatic API HTTP metadata checks (unverified third parties remain observed_reference)
  event(
    'analyze',
    'running',
    'فحص HTTP تلقائي لأصول API ضمن الأصل الموثق: HEAD/OPTIONS بلا حسابات أو قراءة موارد بيانات.'
  );
  const automatic = await withBudgetSignal((signal) =>
    runAutomaticApiHttp(result.services, {
      running: () => active,
      signal,
      budgetMs: Math.max(1, budgetMs - (Date.now() - started)),
      transport: options.apiHttpTransport,
      allowedOrigins: new Set([origin]),
      onCheck: (c, summary) => {
        result.apiHttp = summary;
        const index = result.checks!.findIndex((old) => old.id === c.id);
        if (index >= 0) result.checks![index] = c;
        else result.checks!.push(c);
        event(
          'analyze',
          c.status === 'unavailable' ? 'warning' : 'done',
          c.title + ': ' + (c.execution?.observed ?? c.evidence),
          c.url
        );
      },
    })
  );
  result.apiHttp = automatic.summary;
  result.findings.push(...automatic.findings);
  if (automatic.summary.status === 'partial') {
    error('فحص HTTP للـAPI جزئي أو استبعد أصولًا غير موثقة؛ راجع حالات الاتصال/التوثيق.');
  }
  if (!(await checkRunning())) {
    await dbChain;
    return;
  }

  result.findings = [...new Map(result.findings.map((f) => [f.id, f])).values()];
  result.checks = [
    ...new Map(
      result.checks!.map((c) => [
        c.rule === 'security.api-discovery' ||
        c.rule === 'security.api-reference-https' ||
        c.execution?.engine === 'api-http/0.12'
          ? c.id
          : c.url + '|' + c.rule,
        c,
      ])
    ).values(),
  ];

  const status = !result.pages.length ? 'failed' : result.errors.length ? 'partial' : 'completed';
  event(
    'complete',
    status === 'completed' ? 'done' : 'warning',
    `انتهى الزحف: ${result.pages.length} صفحات، ${discovered.size} روابط مكتشفة، ${pending.size} متبقية. السبب: ${crawl.stopReason}`
  );
  await publish('انتهى جمع الروابط وتحليل الصفحات', true);
  if (!(await checkRunning())) {
    await dbChain;
    return;
  }
  await runDb(() =>
    store.finishScan(
      job.id,
      status,
      normalizeLegacyResult(result),
      !result.pages.length ? 'لم تُجمع صفحات HTML؛ لا يمكن استنتاج سلامة الموقع' : null
    )
  );
}
