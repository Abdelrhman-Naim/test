import { scanBundle, isBundlePath } from '../../../worker/checks/secrets/bundle';
import { checkNextPublicMisuse } from '../../../worker/checks/secrets/nextPublic';
import { addSecretResults } from '../secret-results';
import { normalizeLegacyResult } from '../findings-adapter';
import { runAutomaticApiHttp, identityCapability, type ApiHttpTransport } from '../auto-api-http';
import { mergeApiServices } from '../api-discovery';
import { runApiTests, type ApiTransport } from '../api-tests';
import { isSupportedManifest, parseManifest, type InstalledPackage } from './dependencies';
import { auditDependencies, type OsvTransport, type DependencyAudit } from './osv';
import type { EpssTransport } from '../intel/epss';
import { dependencyResults } from './engine-results';
import { runRuntimeSecurity, type RuntimeCollector } from './runtime-security';
import type { Store } from '../db';
import type { Scan, ScanResult } from '../types';
import { SCORE_VERSION } from '../scoring';
import { redact } from '../redaction';
import { GitHubReader, UnsupportedRepositoryFile, type Snapshot, type RepositoryFile } from './github';
import { eligibleSource, analyzeSource } from './analyzer';

type Reader = {
  snapshot: (branch: string, signal?: AbortSignal) => Promise<Snapshot>;
  blob: (file: RepositoryFile, signal?: AbortSignal) => Promise<string>;
};

export type RepoJobOptions = {
  reader?: Reader;
  maxFiles?: number;
  budgetMs?: number;
  requestMs?: number;
  pollMs?: number;
  osvTransport?: OsvTransport;
  epssTransport?: EpssTransport;
  runtimeCollect?: RuntimeCollector;
  apiTransport?: ApiTransport;
  apiHttpTransport?: ApiHttpTransport;
};

const DEFAULT_SERVERLESS_MAX_FILES = 400;
const SERVERLESS_MAX_FILES_CAP = 600;
const DEFAULT_SERVERLESS_BUDGET_MS = 120_000;

export async function runRepositoryJob(
  store: Store,
  job: Scan,
  options: RepoJobOptions = {}
): Promise<void> {
  const repo = job.repository;
  if (job.kind !== 'repository' || !repo) {
    throw new Error('المهمة ليست فحص مستودع');
  }

  const maxFiles = Math.min(
    SERVERLESS_MAX_FILES_CAP,
    Math.max(1, options.maxFiles ?? (Number(process.env.REPOSITORY_MAX_FILES) || DEFAULT_SERVERLESS_MAX_FILES))
  );
  const maxBytes = 20 * 1024 * 1024;
  const budget = options.budgetMs ?? DEFAULT_SERVERLESS_BUDGET_MS;
  const started = Date.now();
  const base = `https://github.com/${repo.owner}/${repo.name}`;
  const installed: InstalledPackage[] = [];
  const lockErrors: string[] = [];
  let lockCount = 0;
  let lockIncomplete = false;

  const result: ScanResult = {
    repository: {
      owner: repo.owner,
      name: repo.name,
      branch: repo.branch,
      commit: '',
      discovered: 0,
      eligible: 0,
      analyzed: 0,
      excluded: 0,
      failed: 0,
      pending: 0,
      bytes: 0,
      truncated: false,
      maxFiles,
      maxBytes,
      files: [],
    },
    findings: [],
    services: [],
    coverage: [
      {
        id: 'web_transport',
        label: 'Web & Transport Hardening',
        status: job.runtimeSecurity ? 'partial' : 'not_run',
        detail: 'تحليل استجابة التطبيق المنشور ومراجع API ضمن النطاق الموثق عند التفعيل.',
      },
      {
        id: 'attack_surface',
        label: 'Attack Surface & Exposure',
        status: 'partial',
        detail: 'اكتشاف مراجع API ونقاط الانكشاف في المصادر دون فحص أصول خارجية غير موثقة.',
      },
      {
        id: 'secrets',
        label: 'Secrets & Credential Leaks',
        status: 'partial',
        detail: 'فحص أنماط الأسرار ومتغيرات الواجهة العامة في الكود.',
      },
      {
        id: 'code_auth_db',
        label: 'Code, Auth & DB Security',
        status: 'partial',
        detail: 'قواعد تحليل ثابت للمصادر وSQL وAPI ضمن commit مثبت.',
      },
      {
        id: 'dependencies',
        label: 'Dependencies & Exploit Intel',
        status: job.dependencyAudit ? 'partial' : 'not_run',
        detail: 'فحص إصدارات الحزم (npm / PyPI / Go) عبر OSV وFIRST EPSS عند التفعيل.',
      },
    ],
    pages: [],
    errors: [],
    scope: base,
    engine: 'aegis-repository-security@0.12.0',
    capabilities: job.apiTests ? [] : [identityCapability],
    apiDiscovery: { files: 0, origins: 0, excluded: 0, limited: false },
    scoreVersion: SCORE_VERSION,
    checks: [],
    events: [],
  };

  let eventId = 0;
  let active = true;
  let dbChain: Promise<void> = Promise.resolve();
  const stats = result.repository!;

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

  const event = (
    phase: 'discovery' | 'fetch' | 'analyze' | 'complete',
    status: 'running' | 'done' | 'warning',
    message: string,
    url?: string
  ): Promise<void> => {
    if (!active) return dbChain;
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
    const snapshot = normalizeLegacyResult(result);
    const safeMsg = redact(message);
    return runDb(async () => {
      if (await store.isRunning(job.id)) {
        await store.progress(job.id, safeMsg, snapshot);
      }
    }).catch(() => {});
  };

  async function read<T>(fn: (signal: AbortSignal) => Promise<T>): Promise<T> {
    if (!(await checkRunning())) throw new Error('أُلغي الفحص');
    const controller = new AbortController();
    const remaining = budget - (Date.now() - started);
    if (remaining <= 0) throw new Error('انتهت ميزانية الوقت');
    let timer: ReturnType<typeof setTimeout>;
    let monitor: ReturnType<typeof setInterval>;
    let checking = false;
    const interrupted = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error('انتهت مهلة قراءة GitHub'));
      }, Math.max(1, Math.min(remaining, options.requestMs ?? 45000)));
      monitor = setInterval(() => {
        if (checking) return;
        checking = true;
        void checkRunning()
          .then((ok) => {
            if (!ok) {
              controller.abort();
              reject(new Error('أُلغي الفحص'));
            }
          })
          .catch((error) => {
            controller.abort();
            reject(error instanceof Error ? error : new Error(String(error)));
          })
          .finally(() => {
            checking = false;
          });
      }, options.pollMs ?? 200);
    });
    try {
      return await Promise.race([fn(controller.signal), interrupted]);
    } finally {
      clearTimeout(timer!);
      clearInterval(monitor!);
      controller.abort();
    }
  }

  const planned = job.apiTests ? await runApiTests(store, { ...job, apiTests: false }) : { checks: [] };
  for (const c of planned.checks) {
    c.execution!.state = 'planned';
    c.execution!.observed = 'بانتظار مرحلة اختبار API';
    if (job.apiTests) {
      c.unavailableReason = 'collection_error';
      c.evidence = 'حالة مخططة لم تصل مرحلة التنفيذ بعد؛ لا نجاح محتسب.';
    }
  }
  result.checks!.push(...planned.checks);

  try {
    const project = await store.ownedProject(job.owner_id, job.project_id);
    const token = await store.repositoryCredential(job.owner_id, job.project_id, repo.id);
    const reader = options.reader ?? new GitHubReader(repo, token);
    await event('discovery', 'running', 'قراءة الفرع وتثبيت commit وقائمة ملفات GitHub', base);
    const snapshot = await read((signal) => reader.snapshot(repo.branch, signal));
    if (!(await checkRunning())) {
      await dbChain;
      return;
    }

    stats.commit = snapshot.commit;
    stats.truncated = snapshot.truncated;
    stats.discovered = snapshot.files.length + snapshot.excluded;
    stats.excluded = snapshot.excluded;

    const isCandidate = (path: string) =>
      eligibleSource(path) || isBundlePath(path) || isSupportedManifest(path);

    const candidates = snapshot.files
      .filter((f) => isCandidate(f.path))
      .sort((a, b) => Number(isSupportedManifest(b.path)) - Number(isSupportedManifest(a.path)));
    stats.eligible = candidates.length;
    stats.pending = candidates.length;

    for (const f of snapshot.files) {
      if (!isCandidate(f.path)) {
        stats.excluded++;
        if (stats.files.length < 2000) {
          stats.files.push({
            file: redact(f.path),
            url: base,
            status: 'excluded',
            reason: 'نوع ملف غير نصي أو مجلد اعتماديات/بناء مستبعد',
          });
        }
      }
    }

    result.scope = base + '/tree/' + snapshot.commit;
    if (snapshot.truncated) {
      result.errors.push('GitHub أعاد شجرة ملفات مختصرة؛ لم يكتشف الفحص كل الملفات. النتيجة جزئية.');
    }
    await event(
      'discovery',
      'done',
      `ثُبت commit ${snapshot.commit.slice(0, 12)}؛ ${stats.eligible} ملفات نصية مرشحة و${stats.excluded} مستبعدة.`,
      result.scope
    );

    let partial = snapshot.truncated;
    let processed = 0;

    for (const file of candidates) {
      if (!(await checkRunning())) {
        await dbChain;
        return;
      }
      if (processed >= maxFiles || Date.now() - started >= budget) {
        partial = true;
        result.errors.push('وصل الفحص حد الملفات/الوقت/الحجم؛ الملفات المتبقية لم تفحص.');
        break;
      }
      processed++;
      stats.pending--;
      const url = base + '/blob/' + snapshot.commit + '/' + file.path.split('/').map(encodeURIComponent).join('/');
      const maxSingleBytes = isSupportedManifest(file.path)
        ? 4 * 1024 * 1024
        : isBundlePath(file.path)
          ? 2 * 1024 * 1024
          : 256 * 1024;
      if (file.size > maxSingleBytes) {
        stats.excluded++;
        partial = true;
        if (stats.files.length < 2000) {
          stats.files.push({
            file: redact(file.path),
            url: redact(url),
            status: 'excluded',
            reason: isSupportedManifest(file.path) ? 'يتجاوز حد ملف الاعتماديات البالغ 4MiB' : 'يتجاوز 256KiB',
          });
        }
        await event('fetch', 'warning', 'استبعاد ملف يتجاوز حد الحجم: ' + file.path, url);
        continue;
      }
      if (stats.bytes + file.size > maxBytes) {
        stats.pending++;
        partial = true;
        result.errors.push('بلغ الفحص حد حجم النصوص؛ الملفات المتبقية لم تجمع.');
        break;
      }

      await event('fetch', 'running', 'قراءة ملف: ' + file.path, url);
      try {
        const content = await read((signal) => reader.blob(file, signal));
        if (!(await checkRunning())) {
          await dbChain;
          return;
        }
        if (isBundlePath(file.path)) {
          try {
            addSecretResults(result, 'bundle', scanBundle([{ path: file.path, content }]));
          } catch {
            addSecretResults(result, 'bundle', [], 'incomplete');
          }
        }
        if (content.includes('NEXT_PUBLIC_')) {
          try {
            addSecretResults(result, 'next-public', checkNextPublicMisuse({}, [{ path: file.path, content }]));
          } catch {
            addSecretResults(result, 'next-public', [], 'incomplete');
          }
        }
        if (job.dependencyAudit && isSupportedManifest(file.path)) {
          lockCount++;
          try {
            const lock = parseManifest(file.path, content);
            installed.push(...lock.packages);
            lockIncomplete ||= lock.incomplete;
          } catch {
            lockErrors.push('تعذرت قراءة إصدارات مثبتة من ' + file.path);
          }
        }

        if (!eligibleSource(file.path)) {
          stats.bytes += Buffer.byteLength(content);
          stats.analyzed++;
          if (stats.files.length < 2000) {
            stats.files.push({
              file: redact(file.path),
              url: redact(url),
              status: 'analyzed',
              bytes: Buffer.byteLength(content),
            });
          }
          await event(
            'analyze',
            'done',
            isSupportedManifest(file.path)
              ? 'تحليل ملف الاعتماديات دون تشغيله'
              : 'فحص أسرار حزمة مجمعة دون تشغيلها',
            url
          );
          continue;
        }

        stats.bytes += Buffer.byteLength(content);
        const out = analyzeSource(file.path, content, url, project?.url);
        result.apiDiscovery!.files++;
        result.apiDiscovery!.excluded += out.discovery.excluded;
        const mergeLimited = mergeApiServices(result.services, out.discovery.services);
        result.apiDiscovery!.limited =
          result.apiDiscovery!.limited || out.discovery.limited || mergeLimited;
        result.apiDiscovery!.origins = result.services.length;
        stats.analyzed++;
        result.checks!.push(...out.checks);
        result.findings.push(...out.findings);
        if (stats.files.length < 2000) {
          stats.files.push({
            file: redact(file.path),
            url: redact(url),
            status: 'analyzed',
            bytes: Buffer.byteLength(content),
          });
        }
        await event(
          'analyze',
          'done',
          `حلل ${file.path}: ${out.checks.length} قواعد و${out.findings.length} ملاحظات.`,
          url
        );
      } catch (err) {
        if (!(await checkRunning())) {
          await dbChain;
          return;
        }
        if (err instanceof UnsupportedRepositoryFile) {
          stats.excluded++;
          partial = true;
          if (stats.files.length < 2000) {
            stats.files.push({
              file: redact(file.path),
              url: redact(url),
              status: 'excluded',
              reason: 'ملف ثنائي أو ترميز غير UTF-8',
            });
          }
          await event('fetch', 'warning', 'استبعاد ملف ثنائي أو ترميز غير مدعوم: ' + file.path, url);
          continue;
        }
        stats.failed++;
        partial = true;
        stats.files.push({
          file: redact(file.path),
          url: redact(url),
          status: 'unavailable',
          reason: 'تعذر جلب نص صالح أو انتهت مهلة/حد GitHub',
        });
        result.errors.push(
          'تعذرت قراءة ملف من GitHub؛ توقف الجمع لحماية ميزانية API. أعد الفحص بعد مراجعة التوكن والحدود.'
        );
        await event('fetch', 'warning', 'تعذر جمع الملف؛ لم يعتبر فحصًا ناجحًا.', url);
        break;
      }
    }

    if (!stats.eligible) {
      partial = true;
      result.errors.push('لا ملفات نصية مؤهلة ضمن الأنواع المدعومة. لم يفحص الكود.');
    }
    if (!(await checkRunning())) {
      await dbChain;
      return;
    }

    const expectedLocks = candidates.filter((f) => isSupportedManifest(f.path)).length;
    const missingLocks = lockCount < expectedLocks || snapshot.truncated;
    const emptyAudit = (
      status: DependencyAudit['status'],
      err: string,
      reason?: DependencyAudit['unavailableReason']
    ): DependencyAudit => ({
      status,
      unavailableReason: reason ?? (status === 'not_enabled' ? 'configuration_required' : 'collection_error'),
      total: installed.length,
      queried: 0,
      checkedAt: Date.now(),
      advisories: [],
      packages: [],
      errors: [err],
    });

    if (job.dependencyAudit) {
      await event(
        'analyze',
        'running',
        'فحص إصدارات الاعتماديات المثبتة عبر OSV وEPSS؛ لا يرسل المصدر أو توكن GitHub.'
      );
      if (!lockCount || !installed.length) {
        result.dependencyAudit = emptyAudit(
          'unavailable',
          !lockCount
            ? 'لم يجمع ملف اعتماديات مدعوم؛ أضف package-lock.json أو npm-shrinkwrap.json أو requirements.txt أو poetry.lock أو go.mod إلى الفرع.'
            : 'لم تستخرج إصدارات مؤهلة للاستعلام؛ راجع ملف الاعتماديات ومصادر الحزم.',
          expectedLocks === 0 ? 'configuration_required' : 'collection_error'
        );
      } else {
        try {
          result.dependencyAudit = await read((signal) =>
            auditDependencies(installed, {
              fetchJson: options.osvTransport,
              signal,
              epssTransport: options.epssTransport,
            })
          );
        } catch {
          result.dependencyAudit = emptyAudit('unavailable', 'تعذر إكمال اتصال OSV ضمن ميزانية الفحص.');
        }
      }
      if (lockIncomplete || lockErrors.length || missingLocks) {
        result.dependencyAudit.status = result.dependencyAudit.queried ? 'partial' : 'unavailable';
        result.dependencyAudit.errors.push(
          ...lockErrors,
          ...(missingLocks
            ? [
                `لم تجمع كل ملفات الاعتماديات المعروفة أو كانت الشجرة مختصرة (${lockCount}/${expectedLocks})؛ جرد الاعتماديات جزئي.`,
              ]
            : []),
          ...(lockIncomplete
            ? ['بعض إدخالات ملف الاعتماديات غير مؤهلة أو غير مثبتة؛ التغطية جزئية.']
            : [])
        );
      }
      if (result.dependencyAudit.status !== 'completed') partial = true;
    } else {
      result.dependencyAudit = emptyAudit(
        'not_enabled',
        'لم يُفعّل فحص OSV وإرسال أسماء/إصدارات الحزم لهذا التشغيل.'
      );
    }

    if (!(await checkRunning())) {
      await dbChain;
      return;
    }
    const dependency = dependencyResults(
      result.dependencyAudit,
      base,
      (file) => base + '/blob/' + snapshot.commit + '/' + file.split('/').map(encodeURIComponent).join('/')
    );
    result.checks!.push(...dependency.checks);
    result.findings.push(...dependency.findings);
    await event(
      'analyze',
      result.dependencyAudit.status === 'completed' ? 'done' : 'warning',
      `OSV: ${result.dependencyAudit.queried} إصدار استُعلم عنه، ${result.dependencyAudit.advisories.length} نشرات مطابقة؛ الحالة ${result.dependencyAudit.status}.`
    );
    await event(
      'analyze',
      'done',
      `اكتشاف API تلقائي: ${result.services.length} أصول من ${result.apiDiscovery!.files} ملفات؛ دون إدخال روابط يدويًا أو إرسال طلبات للخدمات.`
    );
    await event(
      'analyze',
      'running',
      job.runtimeSecurity
        ? 'فحص استجابة التطبيق المنشور ضمن النطاق الموثق.'
        : 'تسجيل نطاق الفحص: فحص التطبيق المنشور لم يفعّل.'
    );

    await dbChain;
    try {
      const runtime = await read((signal) =>
        runRuntimeSecurity(store, job, signal, options.runtimeCollect)
      );
      result.runtimeSecurity = runtime.runtime;
      if ('secretFindings' in runtime && runtime.secretFindings) {
        addSecretResults(result, 'bundle', runtime.secretFindings);
      }
      result.checks!.push(...runtime.checks);
      result.findings.push(...runtime.findings);
      if (job.runtimeSecurity && runtime.runtime.status !== 'completed') partial = true;
    } catch {
      if (!(await checkRunning())) {
        await dbChain;
        return;
      }
      partial = true;
      result.runtimeSecurity = {
        status: 'unavailable',
        detail: 'تعذر جمع استجابة التطبيق الموثق ضمن الميزانية؛ لم يحتسب نجاحًا.',
      };
      result.checks!.push({
        id: 'repo.runtime|' + base,
        rule: 'repo.runtime',
        category: 'web_transport',
        status: 'unavailable',
        unavailableReason: 'collection_error',
        weight: 2,
        title: 'فحص التطبيق المنشور — HTTP',
        url: base,
        evidence: result.runtimeSecurity.detail,
        recommendation: 'راجع توثيق النطاق واتصال HTTP ثم أعد الفحص.',
      });
    }

    if (!(await checkRunning())) {
      await dbChain;
      return;
    }

    const liveProject = await store.ownedProject(job.owner_id, job.project_id);
    const liveApiCfg = await store.apiConfig(job.owner_id, job.project_id);
    const allowedOrigins = new Set<string>();
    if (liveProject && liveProject.verified_until > Date.now()) {
      try {
        allowedOrigins.add(new URL(liveProject.url).origin);
      } catch {}
    }
    if (liveApiCfg && liveApiCfg.verifiedUntil > Date.now()) {
      try {
        allowedOrigins.add(new URL(liveApiCfg.origin).origin);
      } catch {}
    }

    await event(
      'analyze',
      'running',
      'فحص HTTP تلقائي للـAPI ضمن الأصول الموثقة فقط: HEAD وOPTIONS بلا حسابات أو مفاتيح أو موارد بيانات.'
    );

    const apiSignal = AbortSignal.timeout(Math.max(1, budget - (Date.now() - started)));
    let apiChecking = false;
    const apiWatch = setInterval(() => {
      if (apiChecking) return;
      apiChecking = true;
      void checkRunning()
        .catch(() => {
          active = false;
        })
        .finally(() => {
        apiChecking = false;
      });
    }, 50);
    apiWatch.unref?.();

    let automatic: Awaited<ReturnType<typeof runAutomaticApiHttp>>;
    try {
      automatic = await runAutomaticApiHttp(result.services, {
        running: () => active,
        signal: apiSignal,
        budgetMs: Math.max(1, budget - (Date.now() - started)),
        transport: options.apiHttpTransport,
        allowedOrigins,
        onCheck: (c, summary) => {
          result.apiHttp = summary;
          const index = result.checks!.findIndex((old) => old.id === c.id);
          if (index >= 0) result.checks![index] = c;
          else result.checks!.push(c);
          void event(
            'analyze',
            c.status === 'unavailable' ? 'warning' : 'done',
            c.title + ': ' + (c.execution?.observed ?? c.evidence),
            c.url
          );
        },
      });
    } finally {
      clearInterval(apiWatch);
    }

    result.apiHttp = automatic.summary;
    result.findings.push(...automatic.findings);
    if (automatic.summary.status === 'partial') partial = true;
    await dbChain;

    if (job.apiTests) {
      await event(
        'analyze',
        'running',
        'تنفيذ مصفوفة القراءة الاختيارية التي طلبتها: المالكان والحساب الآخر والزائر.'
      );
      await dbChain;
      const api = await runApiTests(
        store,
        job,
        AbortSignal.timeout(Math.max(1, budget - (Date.now() - started))),
        options.apiTransport,
        (c) => {
          const index = result.checks!.findIndex((old) => old.id === c.id);
          if (index >= 0) result.checks![index] = c;
          else result.checks!.push(c);
          result.events!.push({
            id: String(++eventId),
            at: Date.now(),
            phase: 'analyze',
            status: c.status === 'unavailable' ? 'warning' : 'done',
            message: redact(c.title + ': ' + c.evidence),
            url: redact(c.url),
          });
          if (result.events!.length > 300) {
            result.events!.splice(0, result.events!.length - 300);
          }
        }
      );
      result.findings.push(...api.findings);
      if (api.checks.some((c) => c.status === 'unavailable')) partial = true;
      await event('analyze', 'done', 'اكتملت مصفوفة قراءة API.');
    }

    if (!(await checkRunning())) {
      await dbChain;
      return;
    }
    await event(
      'complete',
      'done',
      `انتهى تحليل المستودع: ${stats.analyzed} ملفات مفحوصة، ${stats.pending} لم تجمع.`,
      result.scope
    );
    await dbChain;
    if (await checkRunning()) {
      await runDb(() =>
        store.finishScan(job.id, partial ? 'partial' : 'completed', normalizeLegacyResult(result))
      );
    }
  } catch {
    if (!(await checkRunning())) {
      await dbChain;
      return;
    }
    for (const c of result.checks ?? []) {
      if (c.execution?.state === 'planned') {
        c.execution.state = 'completed';
        c.execution.observed = 'لم يرسل طلب';
        c.unavailableReason = 'collection_error';
        c.evidence = 'تعذر GitHub قبل الوصول إلى مرحلة API؛ هذه الحالة لم تنفذ.';
      }
    }
    result.errors.push(
      'تعذر الوصول إلى المستودع/الفرع أو فُقد ربطه أو انتهت مهلة GitHub. راجع التوكن وصلاحية Contents: read ثم أعد الفحص.'
    );
    await event('complete', 'warning', result.errors.at(-1)!);
    await dbChain;
    if (await checkRunning()) {
      await runDb(() =>
        store.finishScan(
          job.id,
          stats.analyzed ? 'partial' : 'failed',
          normalizeLegacyResult(result),
          'تعذر إكمال قراءة مستودع GitHub'
        )
      );
    }
  }
}
