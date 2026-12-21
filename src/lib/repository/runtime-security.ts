import { scanBundle } from '../../../worker/checks/secrets/bundle';
import { collect as collectSafeHttp } from '../network';
import { analyze } from '../audit';
import type { Store } from '../db';
import type { Scan, HttpPage, AuditCheck, ScanResult } from '../types';

export type RuntimeCollector = (
  url: string,
  origin: string,
  signal?: AbortSignal,
  allowed?: (url: string) => boolean
) => Promise<HttpPage>;

export async function runRuntimeSecurity(
  store: Store,
  job: Scan,
  signal?: AbortSignal,
  loader: RuntimeCollector = (url, origin, sig, allowUrl) =>
    collectSafeHttp(url, origin, 0, { signal: sig, allowUrl })
) {
  const project = await store.ownedProject(job.owner_id, job.project_id);
  const check = (detail: string): AuditCheck => ({
    id: 'repo.runtime|' + job.project_id,
    rule: 'repo.runtime',
    category: 'web_transport',
    status: 'unavailable',
    unavailableReason: 'configuration_required',
    weight: 2,
    title: 'فحص التطبيق المنشور — HTTP',
    url: project?.url ?? '',
    evidence: detail,
    recommendation: 'وثّق نطاق الموقع ثم فعّل فحص التطبيق المنشور عند بدء التحليل العميق.',
  });

  if (!job.runtimeSecurity) {
    return {
      runtime: {
        status: 'not_enabled',
        detail: 'لم يفعّل فحص التطبيق المنشور لهذه المهمة.',
      } as NonNullable<ScanResult['runtimeSecurity']>,
      checks: [check('تحليل GitHub لم يطلب فحص رابط التطبيق. فعّل الخيار بعد إثبات النطاق.')],
      findings: [],
    };
  }

  if (!project || project.verified_until <= Date.now()) {
    return {
      runtime: {
        status: 'unavailable',
        detail: 'انتهى توثيق النطاق؛ لم يُرسل طلب إلى التطبيق.',
      } as NonNullable<ScanResult['runtimeSecurity']>,
      checks: [check('انتهى توثيق نطاق الموقع؛ أعد إثباته قبل إرسال طلبات.')],
      findings: [],
    };
  }

  const origin = new URL(project.url).origin;
  let active = true;
  const checkAllowed = async (url: string) => {
    const live = await store.ownedProject(job.owner_id, job.project_id);
    const ok = Boolean(
      live &&
        live.verified_until > Date.now() &&
        (await store.isRunning(job.id)) &&
        new URL(url).origin === origin
    );
    active = ok;
    return ok;
  };

  if (!(await checkAllowed(project.url))) {
    throw new Error('انتهى حجز العامل أو تغير نطاقه');
  }

  const controller = new AbortController();
  let checking = false;
  const watch = setInterval(() => {
    if (checking) return;
    checking = true;
    void checkAllowed(project.url)
      .then((ok) => {
        if (!ok) controller.abort(new Error('انتهى حجز العامل أو تغير نطاقه'));
      })
      .catch(() => {
        controller.abort(new Error('check failed'));
      })
      .finally(() => {
        checking = false;
      });
  }, 100);
  watch.unref?.();

  let page: HttpPage;
  try {
    const combinedSignal = signal
      ? AbortSignal.any([signal, controller.signal])
      : controller.signal;
    page = await loader(
      project.url,
      origin,
      combinedSignal,
      (url: string) => active && new URL(url).origin === origin
    );
  } finally {
    clearInterval(watch);
    controller.abort();
  }

  signal?.throwIfAborted();
  if (!(await checkAllowed(page.url))) {
    throw new Error('تغير نطاق الفحص أو انتهى توثيقه');
  }

  const analyzed = analyze(page);
  const checks = [...analyzed.checks];
  for (const c of checks) {
    if (c.status === 'unavailable') c.unavailableReason = 'unsupported';
  }
  checks.push({
    id: 'repo.runtime|' + project.url,
    rule: 'repo.runtime',
    category: 'web_transport',
    status: 'pass',
    weight: 1,
    title: 'جمع استجابة التطبيق المنشور وتحليلها',
    url: project.url,
    evidence: `جُمعت استجابة HTTP ${page.status}؛ نُفذت قواعد الاستجابة وHTML. لا اختبار تفويض/API أو RLS نشط.`,
    recommendation: 'راجع نتائج الأمان الفعلية منفصلة عن نجاح جمع الاستجابة.',
  });
  const secretFindings = scanBundle([{ path: page.url, content: page.sourceBody ?? page.body }]);
  return {
    secretFindings,
    runtime: {
      status: 'completed',
      url: page.url,
      checkedAt: Date.now(),
      detail: `نُفذ جمع HTTP وقواعد الأمان على الموقع الموثق (HTTP ${page.status})؛ لا تشغيل للمستودع أو اختبار استغلال/صلاحيات نشط.`,
    } as NonNullable<ScanResult['runtimeSecurity']>,
    checks,
    findings: analyzed.findings,
  };
}
