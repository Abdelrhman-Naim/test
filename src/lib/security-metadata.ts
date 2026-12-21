export interface RuleSecurityMeta {
  cweId: string;
  owaspCategory: string;
  attackVector: {
    en: string;
    ar: string;
  };
}

const DEFAULT_META: RuleSecurityMeta = {
  cweId: 'CWE-693',
  owaspCategory: 'A05:2021',
  attackVector: {
    en: 'Weak security configuration or missing defense-in-depth control reduces resilience against common web and application attacks.',
    ar: 'ضعف إعدادات الأمان أو غياب طبقات الحماية يقلل مقاومة التطبيق للهجمات الشائعة.',
  },
};

const OSV_META: RuleSecurityMeta = {
  cweId: 'CWE-1104',
  owaspCategory: 'A06:2021',
  attackVector: {
    en: 'Attackers exploit known public CVEs in outdated or vulnerable third-party packages shipped in the application dependency tree.',
    ar: 'يستغل المهاجمون ثغرات CVE المعروفة في الحزم الخارجية القديمة أو المصابة ضمن شجرة اعتماديات التطبيق.',
  },
};

const EXPOSURE_META: RuleSecurityMeta = {
  cweId: 'CWE-200',
  owaspCategory: 'A05:2021',
  attackVector: {
    en: 'Unauthenticated attackers fetch publicly exposed configuration, environment, or version-control artifacts to harvest secrets and internal topology.',
    ar: 'يجلب المهاجمون ملفات البيئة أو التحكم بالإصدار المكشوفة علنًا لجمع الأسرار ومعلومات البنية الداخلية.',
  },
};

export const RULE_METADATA: Record<string, RuleSecurityMeta> = {
  'security.https': {
    cweId: 'CWE-319',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'On-path attackers intercept or tamper with unencrypted HTTP traffic, capturing session tokens, credentials, and responses.',
      ar: 'يعترض المهاجمون على الشبكة حركة HTTP غير المشفرة أو يعدلونها لسرقة رموز الجلسة وبيانات الاعتماد.',
    },
  },
  'security.csp': {
    cweId: 'CWE-693',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Without a strict Content-Security-Policy, any XSS injection can execute arbitrary inline or third-party scripts in user browsers.',
      ar: 'في غياب سياسة CSP صارمة، أي ثغرة XSS يمكنها تنفيذ سكريبتات مضمنة أو خارجية في متصفح المستخدم.',
    },
  },
  'security.nosniff': {
    cweId: 'CWE-430',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Browsers MIME-sniffing responses without nosniff may interpret uploaded or user-controlled files as executable JavaScript or HTML.',
      ar: 'تخمين المتصفح لنوع MIME قد يفسر ملفات المستخدمين على أنها سكريبتات قابلة للتنفيذ.',
    },
  },
  'security.hsts': {
    cweId: 'CWE-523',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'Without Strict-Transport-Security, initial plain-HTTP requests can be downgraded via SSL-stripping attacks before redirect.',
      ar: 'غياب HSTS يسمح بهجمات خفض التشفير (SSL stripping) على طلبات HTTP الأولى قبل إعادة التوجيه.',
    },
  },
  'security.frame': {
    cweId: 'CWE-1021',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Attackers embed the application inside an invisible cross-origin iframe to trick authenticated users into unintended clicks (clickjacking).',
      ar: 'يضمّن المهاجم التطبيق داخل إطار iframe خفي لخداع المستخدم المسجل وتنفيذ نقرات غير مقصودة (Clickjacking).',
    },
  },
  'security.referrer': {
    cweId: 'CWE-200',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Permissive Referrer-Policy leaks sensitive URL paths, reset tokens, or query parameters to third-party origins in the Referer header.',
      ar: 'سياسة Referrer متساهلة تسرّب مسارات حساسة أو رموز استعادة في الترويسة إلى مواقع خارجية.',
    },
  },
  'security.permissions-policy': {
    cweId: 'CWE-693',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Missing Permissions-Policy leaves powerful browser features like camera, microphone, or geolocation enabled for embedded third-party frames.',
      ar: 'غياب Permissions-Policy يترك صلاحيات المتصفح الحساسة كالكاميرا والميكروفون والموقع متاحة للإطارات المضمنة.',
    },
  },
  'security.cookies': {
    cweId: 'CWE-614',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Session cookies missing HttpOnly or Secure can be exfiltrated via XSS scripts or transmitted over plaintext HTTP connections.',
      ar: 'كوكيز الجلسة التي تفتقد HttpOnly أو Secure قد تُسرق عبر XSS أو تُرسل عبر اتصال غير مشفر.',
    },
  },
  'security.cors': {
    cweId: 'CWE-942',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Overly permissive CORS headers allow untrusted cross-origin websites to read authenticated responses or trigger inconsistent browser enforcement.',
      ar: 'إعدادات CORS المتساهلة قد تتيح لمواقع غير موثوقة قراءة استجابات حساسة أو تسبب تعارضًا في حماية المتصفح.',
    },
  },
  'security.password-form': {
    cweId: 'CWE-523',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'Password forms submitting via GET or over HTTP expose raw user credentials in browser history, server logs, and network traffic.',
      ar: 'إرسال نماذج كلمات المرور عبر GET أو HTTP يكشف كلمة المرور في سجل المتصفح وسجلات الخادم وحركة الشبكة.',
    },
  },
  'security.active-mixed': {
    cweId: 'CWE-319',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'Active scripts, iframes, or stylesheets loaded over HTTP inside HTTPS pages can be modified in transit by an attacker to compromise page execution.',
      ar: 'تحميل السكريبتات أو الإطارات أو التنسيقات عبر HTTP داخل صفحة HTTPS يتيح تعديلها أثناء النقل لاختراق الصفحة.',
    },
  },
  'security.sri': {
    cweId: 'CWE-353',
    owaspCategory: 'A08:2021',
    attackVector: {
      en: 'External scripts loaded without Subresource Integrity can execute malicious code if the third-party CDN or origin is compromised.',
      ar: 'تحميل سكريبتات خارجية دون SRI يسمح بتنفيذ شيفرة خبيثة إذا تعرض المزود الخارجي أو CDN للاختراق.',
    },
  },
  'security.secret': {
    cweId: 'CWE-798',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Any visitor or automated scraper inspects public HTML/JS bundles to extract hardcoded API keys, service-role JWTs, or database credentials.',
      ar: 'يستطيع أي زائر أو أداة فحص استخراج مفاتيح API أو رموز service_role أو كلمات مرور قواعد البيانات من الحزم العامة.',
    },
  },
  'security.api-discovery': {
    cweId: 'CWE-200',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Client-side code and configuration reveal backend API origins and endpoints that attackers enumerate for authorization gaps.',
      ar: 'تكشف الشيفرة الأمامية وملفات الإعداد عناوين ونقاط نهاية API يستخدمها المهاجمون لاستكشاف ثغرات التفويض.',
    },
  },
  'security.api-reference-https': {
    cweId: 'CWE-319',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'API endpoints referenced over plaintext HTTP expose bearer tokens and user payloads to interception on untrusted networks.',
      ar: 'مراجع API التي تستخدم HTTP غير المشفر تعرض التوكنات وبيانات المستخدمين للاعتراض على الشبكة.',
    },
  },
  'security.api-http-cors': {
    cweId: 'CWE-942',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Reflecting untrusted Origin headers alongside Access-Control-Allow-Credentials: true allows malicious sites to read authenticated API responses.',
      ar: 'عكس ترويسة Origin غير موثوقة مع allow-credentials: true يسمح لمواقع خبيثة بقراءة استجابات API المعتمدة.',
    },
  },
  'security.api-http-hsts': {
    cweId: 'CWE-523',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'API origins missing HSTS allow downgrade attacks on initial non-HTTPS requests.',
      ar: 'غياب HSTS على نقطة API يسمح بهجمات خفض التشفير على الطلبات الأولية.',
    },
  },
  'security.api-http-nosniff': {
    cweId: 'CWE-430',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'API responses without X-Content-Type-Options: nosniff may be MIME-sniffed if rendered in a browser context.',
      ar: 'استجابات API دون nosniff قد يفسرها المتصفح بنوع محتوى مختلف عند فتحها مباشرة.',
    },
  },
  'security.api-http-cookies': {
    cweId: 'CWE-614',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'API Set-Cookie headers lacking Secure or HttpOnly risk session hijacking over script access or unencrypted transport.',
      ar: 'كوكيز API التي تفتقد Secure أو HttpOnly معرضة للاستيلاء على الجلسة عبر السكريبتات أو النقل غير المشفر.',
    },
  },
  'technical.api-http-response': DEFAULT_META,
  'security.api-baseline': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Unverified owner baseline prevents confirming whether API authorization checks distinguish authorized owners from unauthorized callers.',
      ar: 'تعذر إثبات وصول المالك يمنع التأكد من فصل صلاحيات API بين المالك والمستخدمين الآخرين.',
    },
  },
  'security.api-auth': {
    cweId: 'CWE-639',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Broken Object Level Authorization (BOLA/IDOR) lets an attacker read another user or anonymous resource by supplying its identifier.',
      ar: 'ثغرة تفويض على مستوى الكائن (BOLA/IDOR) تتيح للمهاجم قراءة موارد مستخدم آخر أو كزائر عبر تمرير معرف المورد.',
    },
  },
  'security.supabase-rls': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Missing or misconfigured Supabase Row-Level Security permits anon or cross-tenant JWTs to query private table rows or storage objects.',
      ar: 'غياب أو ضعف سياسات RLS في Supabase يسمح للزائر أو مستخدم آخر بقراءة صفوف أو ملفات لا يملكها.',
    },
  },
  'exposure.env-file': EXPOSURE_META,
  'exposure.git-head': {
    cweId: 'CWE-538',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Exposed .git metadata enables attackers to reconstruct source code, commit history, and hardcoded credentials from the web root.',
      ar: 'انكشاف مجلد .git يمكّن المهاجمين من استعادة الشيفرة المصدرية وسجل التعديلات والأسرار المحفوظة.',
    },
  },
  'exposure.sensitive-path': EXPOSURE_META,
  'intel.crtsh-subdomains': {
    cweId: 'CWE-200',
    owaspCategory: 'A05:2021',
    attackVector: {
      en: 'Certificate Transparency logs reveal forgotten staging, admin, or internal subdomains that expand the target attack surface.',
      ar: 'تكشف سجلات شفافية الشهادات نطاقات فرعية قديمة أو تجريبية أو إدارية توسع سطح الهجوم.',
    },
  },
  'intel.urlhaus-host': {
    cweId: 'CWE-829',
    owaspCategory: 'A08:2021',
    attackVector: {
      en: 'References to hosts flagged in malware intelligence feeds can compromise visitors or exfiltrate client data.',
      ar: 'الاعتماد على مضيفين مصنفين في قواعد التهديدات البرمجية يعرض الزوار وبيانات التطبيق للخطر.',
    },
  },
  'repo.secret': {
    cweId: 'CWE-798',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Hardcoded secrets committed to source repositories grant anyone with repo or bundle access direct control over external services or databases.',
      ar: 'الأسرار المضمنة في المستودع تمنح أي مطّلع على الكود أو الحزم وصولًا مباشرًا للخدمات وقواعد البيانات.',
    },
  },
  'repo.public-secret': {
    cweId: 'CWE-200',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Credentials placed in NEXT_PUBLIC_/VITE_/REACT_APP_ variables are bundled into client JavaScript and readable by any end user.',
      ar: 'المتغيرات ذات البادئة العامة تُدمج في حزمة المتصفح ويستطيع أي مستخدم قراءة أسرارها.',
    },
  },
  'secret.bundle': {
    cweId: 'CWE-798',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'High-privilege credentials shipped inside compiled frontend bundles can be extracted directly from browser network assets.',
      ar: 'الأسرار عالية الصلاحية داخل حزم الواجهة المجمعة يمكن استخراجها مباشرة من ملفات المتصفح.',
    },
  },
  'secret.next-public': {
    cweId: 'CWE-798',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'NEXT_PUBLIC_* environment assignments expose sensitive tokens in client-side Next.js build artifacts.',
      ar: 'إسناد أسرار إلى متغيرات NEXT_PUBLIC_* يكشفها داخل مخرجات بناء المتصفح في Next.js.',
    },
  },
  'secret.exposed': {
    cweId: 'CWE-798',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Exposed credential patterns allow unauthorized authentication against third-party APIs or internal infrastructure.',
      ar: 'الأسرار المكشوفة تتيح مصادقة غير مصرح بها ضد الواجهات الخارجية أو البنية الداخلية.',
    },
  },
  'repo.sql-concat': {
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021',
    attackVector: {
      en: 'Attackers supply crafted input that alters dynamically concatenated SQL queries to read, modify, or delete arbitrary database records.',
      ar: 'يمرر المهاجم مدخلات مخصصة تغير بنية استعلام SQL المبني نصيًا لقراءة أو تعديل أو حذف بيانات قاعدة البيانات.',
    },
  },
  'repo.shell': {
    cweId: 'CWE-78',
    owaspCategory: 'A03:2021',
    attackVector: {
      en: 'Unsanitized input interpolated into shell command strings allows OS command injection and arbitrary code execution on the server.',
      ar: 'دمج مدخلات غير منقحة في أوامر النظام يتيح حقن أوامر نظام التشغيل وتنفيذ شيفرات على الخادم.',
    },
  },
  'repo.eval': {
    cweId: 'CWE-95',
    owaspCategory: 'A03:2021',
    attackVector: {
      en: 'Dynamic code evaluation via eval() or new Function() lets attacker-controlled strings execute arbitrary JavaScript.',
      ar: 'التنفيذ الديناميكي عبر eval() أو new Function() يمكّن النصوص التي يتحكم بها المهاجم من تنفيذ JavaScript عشوائي.',
    },
  },
  'repo.html-sink': {
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021',
    attackVector: {
      en: 'Injecting unsanitized data into innerHTML or dangerouslySetInnerHTML triggers Cross-Site Scripting (XSS) in victim browsers.',
      ar: 'حقن بيانات غير منظفة في innerHTML أو dangerouslySetInnerHTML يؤدي إلى ثغرة XSS في متصفح الضحية.',
    },
  },
  'repo.jwt-expiry': {
    cweId: 'CWE-613',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Setting ignoreExpiration: true accepts expired or revoked JWT tokens indefinitely, allowing prolonged unauthorized session reuse.',
      ar: 'تفعيل ignoreExpiration: true يقبل رموز JWT منتهية الصلاحية إلى الأبد مما يتيح استمرار الجلسات المسروقة.',
    },
  },
  'repo.jwt-none': {
    cweId: 'CWE-347',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Accepting the "none" JWT algorithm permits attackers to forge unsigned tokens with arbitrary user claims and bypass authentication.',
      ar: 'قبول خوارزمية none في JWT يتيح للمهاجم تزوير توكن غير موقع بأي صلاحيات وتجاوز المصادقة.',
    },
  },
  'repo.cors-reflection': {
    cweId: 'CWE-942',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Reflecting arbitrary Origin headers (origin: true) with credentials: true lets any malicious site issue authenticated cross-origin requests.',
      ar: 'عكس أي Origin مع credentials: true يسمح لأي موقع خبيث بإرسال طلبات معتمدة باسم المستخدم.',
    },
  },
  'repo.weak-hash': {
    cweId: 'CWE-328',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'Using MD5 or SHA-1 for passwords or security digests exposes values to rapid offline cracking and collision attacks.',
      ar: 'استخدام MD5 أو SHA-1 لكلمات المرور أو المقارنات الأمنية يعرضها للكسر السريع وهجمات التصادم.',
    },
  },
  'repo.tls-bypass': {
    cweId: 'CWE-295',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'Disabling TLS certificate validation enables man-in-the-middle attackers to intercept outbound API calls using forged certificates.',
      ar: 'تعطيل التحقق من شهادات TLS يتيح لهجمات الوسيط اعتراض الاتصالات الصادرة باستخدام شهادات مزورة.',
    },
  },
  'repo.rls-disabled': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Disabling Row-Level Security leaves table rows accessible without row-level authorization policies when exposed via API roles.',
      ar: 'تعطيل RLS يترك صفوف الجدول مكشوفة دون قيود تفويض على مستوى الصف عند الوصول عبر API.',
    },
  },
  'repo.sql.policy-open-read': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'A broad USING (true) SELECT policy allows any public or authenticated caller to read all rows in the table unless intentionally public.',
      ar: 'سياسة قراءة عامة USING (true) تتيح لأي زائر أو مستخدم مسجل قراءة كل صفوف الجدول ما لم تكن البيانات عامة عمدًا.',
    },
  },
  'repo.sql.policy-open-write': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Broad write policies (USING true / WITH CHECK true) let unauthorized users insert, modify, or delete rows belonging to others.',
      ar: 'سياسات الكتابة المفتوحة تتيح لمستخدمين غير مخولين إنشاء أو تعديل أو حذف صفوف تعود لغيرهم.',
    },
  },
  'repo.sql.policy-shape': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Unparsed SQL policy definitions may hide overly permissive access rules that evade automated static inspection.',
      ar: 'تعذر تحليل صيغة سياسة SQL قد يخفي قواعد وصول متساهلة تحتاج مراجعة يدوية.',
    },
  },
  'repo.sql.grant-execute': {
    cweId: 'CWE-269',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Granting EXECUTE to public or anon lets unauthenticated callers invoke privileged or SECURITY DEFINER database functions.',
      ar: 'منح EXECUTE لدور public أو anon يتيح للزوار استدعاء دوال قاعدة البيانات الحساسة.',
    },
  },
  'repo.sql.grant-write': {
    cweId: 'CWE-269',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Granting table write privileges to public or anon widens the database modification surface if RLS is misconfigured.',
      ar: 'منح صلاحيات تعديل الجداول لدور public أو anon يوسع سطح التعديل عند أي خلل في RLS.',
    },
  },
  'repo.sql.definer-search-path': {
    cweId: 'CWE-426',
    owaspCategory: 'A03:2021',
    attackVector: {
      en: 'SECURITY DEFINER functions without a fixed search_path can be hijacked via malicious objects in mutable schemas to escalate privileges.',
      ar: 'دوال SECURITY DEFINER دون search_path ثابت قد تتعرض لاختطاف حل الأسماء لرفع الصلاحيات.',
    },
  },
  'repo.sql.definer-row-security': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Setting row_security = off inside SECURITY DEFINER functions bypasses RLS enforcement across invoked queries.',
      ar: 'تعطيل row_security داخل دوال SECURITY DEFINER يتجاوز تطبيق سياسات RLS في الاستعلامات.',
    },
  },
  'repo.sql.rls-declaration': {
    cweId: 'CWE-284',
    owaspCategory: 'A01:2021',
    attackVector: {
      en: 'Tables created without confirming ENABLE ROW LEVEL SECURITY in migrations may remain exposed to broad API roles.',
      ar: 'إنشاء جدول دون تأكيد تفعيل RLS في ملفات الهجرة قد يتركه مكشوفًا لأدوار API العامة.',
    },
  },
  'repo.sql.parse': DEFAULT_META,
  'repo.supabase-verify-jwt': {
    cweId: 'CWE-306',
    owaspCategory: 'A07:2021',
    attackVector: {
      en: 'Setting verify_jwt = false disables automatic Edge Function JWT authentication, allowing unauthenticated requests unless custom verification exists.',
      ar: 'تعطيل verify_jwt في Edge Function يسمح بالاستدعاء دون توكن JWT ما لم يطبق تحقق توقيع بديل داخل الدالة.',
    },
  },
  'repo.supabase-config-parse': DEFAULT_META,
  'repo.supabase-config-shape': DEFAULT_META,
  'repo.dependencies-cve': OSV_META,
  'repo.dependencies-pinned': OSV_META,
  'repo.dependencies-json': OSV_META,
  'repo.runtime': DEFAULT_META,
  'repo.json-valid': DEFAULT_META,
  'repo.language-rules': DEFAULT_META,
  'technical.http': DEFAULT_META,
  'technical.html': DEFAULT_META,
  'technical.mixed': {
    cweId: 'CWE-319',
    owaspCategory: 'A02:2021',
    attackVector: {
      en: 'Plaintext HTTP subresources embedded in HTTPS pages weaken transport integrity and allow interception.',
      ar: 'تضمين موارد HTTP داخل صفحات HTTPS يضعف سلامة النقل ويعرضها للاعتراض.',
    },
  },
};

export function getRuleSecurityMeta(rule: string): RuleSecurityMeta {
  if (Object.prototype.hasOwnProperty.call(RULE_METADATA, rule)) {
    return RULE_METADATA[rule];
  }
  if (rule.startsWith('repo.osv.')) {
    return OSV_META;
  }
  if (rule.startsWith('exposure.')) {
    return EXPOSURE_META;
  }
  return DEFAULT_META;
}
