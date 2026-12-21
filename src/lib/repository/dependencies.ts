import { redact } from '../redaction';

export type Ecosystem = 'npm' | 'PyPI' | 'Go';

export type InstalledPackage = {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  file: string;
  line: number;
};

export const exactVersion = /^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/;
const packageName = /^(?:@[a-zA-Z0-9_.-]+\/)?[a-zA-Z0-9_.-]+$/;
const pypiPackageName = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const pypiPinnedVersion = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
const goModulePath = /^[A-Za-z0-9._~/-]+$/;
const goModuleVersion = /^v\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?(?:\+[A-Za-z0-9._-]+)?$/;

const MAX_PACKAGES_PER_MANIFEST = 10000;

export function isNpmLockfile(file: string): boolean {
  return /(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/.test(file);
}

export function isSupportedManifest(file: string): boolean {
  return (
    isNpmLockfile(file) ||
    /(?:^|\/)(?:requirements\.txt|poetry\.lock|go\.mod)$/.test(file)
  );
}

export function parseLockfile(
  file: string,
  body: string
): { packages: InstalledPackage[]; incomplete: boolean } {
  const data: unknown = JSON.parse(body);
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('بنية lockfile غير صالحة');
  }
  const root = data as Record<string, unknown>;
  const out = new Map<string, InstalledPackage>();
  const lines = body.split('\n');
  const locations = new Map<string, number>();

  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*("(?:\\.|[^"\\])*")\s*:/);
    if (m) {
      try {
        const key = JSON.parse(m[1]);
        if (!locations.has(key)) locations.set(key, i + 1);
      } catch {
        // Ignore malformed JSON property key on a single line.
      }
    }
  }

  let incomplete = false;
  let seen = 0;

  function add(name: string, entry: unknown, key: string) {
    if (!entry || typeof entry !== 'object') {
      incomplete = true;
      return;
    }
    const e = entry as Record<string, unknown>;
    if (e.link === true) return;
    if (
      name.length > 214 ||
      redact(name) !== name ||
      !packageName.test(name) ||
      typeof e.version !== 'string' ||
      !exactVersion.test(e.version)
    ) {
      incomplete = true;
      return;
    }
    if (e.resolved && typeof e.resolved === 'string') {
      try {
        const u = new URL(e.resolved);
        if (u.protocol !== 'https:' || u.hostname !== 'registry.npmjs.org') {
          incomplete = true;
          return;
        }
      } catch {
        incomplete = true;
        return;
      }
    }
    const id = name + '@' + e.version;
    if (!out.has(id)) {
      out.set(id, {
        name,
        version: e.version,
        ecosystem: 'npm',
        file,
        line: locations.get(key) ?? 1,
      });
    }
  }

  if (
    [2, 3].includes(Number(root.lockfileVersion)) &&
    root.packages &&
    typeof root.packages === 'object' &&
    !Array.isArray(root.packages)
  ) {
    for (const [path, entry] of Object.entries(root.packages)) {
      if (!path) continue;
      if (++seen > MAX_PACKAGES_PER_MANIFEST) {
        incomplete = true;
        break;
      }
      if (!path.includes('node_modules/')) {
        incomplete = true;
        continue;
      }
      const e = entry as Record<string, unknown>;
      const name =
        typeof e?.name === 'string' ? e.name : path.split('node_modules/').at(-1)!;
      add(name, entry, path);
    }
  } else if (
    Number(root.lockfileVersion) === 1 &&
    root.dependencies &&
    typeof root.dependencies === 'object'
  ) {
    const walk = (deps: Record<string, unknown>, depth = 0) => {
      if (depth > 20) {
        incomplete = true;
        return;
      }
      for (const [name, e] of Object.entries(deps)) {
        if (++seen > MAX_PACKAGES_PER_MANIFEST) {
          incomplete = true;
          return;
        }
        add(name, e, name);
        if (e && typeof e === 'object') {
          const child = (e as { dependencies?: unknown }).dependencies;
          if (child && typeof child === 'object' && !Array.isArray(child)) {
            walk(child as Record<string, unknown>, depth + 1);
          }
        }
      }
    };
    walk(root.dependencies as Record<string, unknown>);
  } else {
    throw new Error('يدعم فحص OSV ملفات npm lock بإصدار 1 أو 2 أو 3 فقط');
  }

  return { packages: [...out.values()], incomplete };
}

function canonicalPypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

function parseRequirementsTxt(
  file: string,
  body: string
): { packages: InstalledPackage[]; incomplete: boolean } {
  const out = new Map<string, InstalledPackage>();
  const rawLines = body.split(/\r?\n/);
  const logicalLines: { text: string; line: number }[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    let combined = rawLines[i];
    const startLine = i + 1;
    while (combined.trimEnd().endsWith('\\') && i + 1 < rawLines.length) {
      combined = combined.trimEnd().slice(0, -1) + ' ' + rawLines[++i].trim();
    }
    logicalLines.push({ text: combined, line: startLine });
  }

  let incomplete = false;
  let seen = 0;

  for (const entry of logicalLines) {
    const withoutComment = entry.text.replace(/(?:^|\s)#.*$/, '').trim();
    if (!withoutComment) continue;

    if (withoutComment.startsWith('-')) {
      if (
        /^-(?:r|c|e)\b|^--(?:requirement|constraint|editable)\b/.test(withoutComment)
      ) {
        incomplete = true;
      }
      continue;
    }

    if (++seen > MAX_PACKAGES_PER_MANIFEST) {
      incomplete = true;
      break;
    }

    const withoutMarkers = withoutComment.split(';')[0].trim();
    const spec = withoutMarkers.replace(/\s+--(?:hash|global-option|install-option|config-settings)(?:=|\s+)\S+/g, '').trim();
    const match = spec.match(
      /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._+-]*)$/
    );

    if (!match) {
      incomplete = true;
      continue;
    }

    const name = match[1];
    const version = match[2];
    if (
      name.length > 214 ||
      redact(name) !== name ||
      !pypiPackageName.test(name) ||
      !pypiPinnedVersion.test(version)
    ) {
      incomplete = true;
      continue;
    }

    const key = canonicalPypiName(name) + '@' + version;
    if (!out.has(key)) {
      out.set(key, {
        name,
        version,
        ecosystem: 'PyPI',
        file,
        line: entry.line,
      });
    }
  }

  return { packages: [...out.values()], incomplete };
}

function parsePoetryLock(
  file: string,
  body: string
): { packages: InstalledPackage[]; incomplete: boolean } {
  const out = new Map<string, InstalledPackage>();
  const lines = body.split(/\r?\n/);

  let incomplete = false;
  let seen = 0;
  let current: { name?: string; version?: string; line: number; inTopTable: boolean } | null = null;

  function flushCurrent() {
    if (!current) return;
    const { name, version, line } = current;
    current = null;
    if (++seen > MAX_PACKAGES_PER_MANIFEST) {
      incomplete = true;
      return;
    }
    if (
      !name ||
      !version ||
      name.length > 214 ||
      redact(name) !== name ||
      !pypiPackageName.test(name) ||
      !pypiPinnedVersion.test(version)
    ) {
      incomplete = true;
      return;
    }
    const key = canonicalPypiName(name) + '@' + version;
    if (!out.has(key)) {
      out.set(key, {
        name,
        version,
        ecosystem: 'PyPI',
        file,
        line,
      });
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^\[\[package\]\]\s*(?:#.*)?$/.test(trimmed)) {
      flushCurrent();
      if (seen >= MAX_PACKAGES_PER_MANIFEST) break;
      current = { line: i + 1, inTopTable: true };
      continue;
    }

    if (/^\[.+\]\s*(?:#.*)?$/.test(trimmed)) {
      if (current) {
        current.inTopTable = false;
      }
      continue;
    }

    if (!current || !current.inTopTable) continue;

    const nameMatch = trimmed.match(/^name\s*=\s*(?:"([^"\\]+)"|'([^'\\]+)')/);
    if (nameMatch) {
      current.name = nameMatch[1] ?? nameMatch[2];
      current.line = i + 1;
      continue;
    }

    const versionMatch = trimmed.match(/^version\s*=\s*(?:"([^"\\]+)"|'([^'\\]+)')/);
    if (versionMatch) {
      current.version = versionMatch[1] ?? versionMatch[2];
    }
  }

  flushCurrent();
  return { packages: [...out.values()], incomplete };
}

function stripGoQuotes(value: string): string {
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    return value.slice(1, -1);
  }
  return value;
}

function parseGoMod(
  file: string,
  body: string
): { packages: InstalledPackage[]; incomplete: boolean } {
  const out = new Map<string, InstalledPackage>();
  const lines = body.split(/\r?\n/);

  let incomplete = false;
  let seen = 0;
  let inRequireBlock = false;
  let inOtherBlock = false;

  function addRequireSpec(spec: string, line: number) {
    if (++seen > MAX_PACKAGES_PER_MANIFEST) {
      incomplete = true;
      return;
    }
    const parts = spec.trim().split(/\s+/);
    if (parts.length < 2) {
      incomplete = true;
      return;
    }
    const name = stripGoQuotes(parts[0]);
    const version = stripGoQuotes(parts[1]);
    if (
      name.length > 256 ||
      redact(name) !== name ||
      !goModulePath.test(name) ||
      (!name.includes('.') && !name.includes('/')) ||
      !goModuleVersion.test(version)
    ) {
      incomplete = true;
      return;
    }
    const key = name + '@' + version;
    if (!out.has(key)) {
      out.set(key, {
        name,
        version,
        ecosystem: 'Go',
        file,
        line,
      });
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i].replace(/\/\/.*$/, '').trim();
    if (!clean) continue;

    if (inRequireBlock) {
      if (clean === ')') {
        inRequireBlock = false;
        continue;
      }
      addRequireSpec(clean, i + 1);
      if (seen > MAX_PACKAGES_PER_MANIFEST) break;
      continue;
    }

    if (inOtherBlock) {
      if (clean === ')') {
        inOtherBlock = false;
      }
      continue;
    }

    if (/^require\s*\($/.test(clean)) {
      inRequireBlock = true;
      continue;
    }

    if (/^(?:replace|exclude|retract)\s*\($/.test(clean)) {
      inOtherBlock = true;
      continue;
    }

    if (/^require\s+/.test(clean)) {
      addRequireSpec(clean.replace(/^require\s+/, ''), i + 1);
      if (seen > MAX_PACKAGES_PER_MANIFEST) break;
    }
  }

  return { packages: [...out.values()], incomplete };
}

export function parseManifest(
  file: string,
  body: string
): { packages: InstalledPackage[]; incomplete: boolean } {
  if (isNpmLockfile(file)) {
    return parseLockfile(file, body);
  }
  if (/(?:^|\/)requirements\.txt$/.test(file)) {
    return parseRequirementsTxt(file, body);
  }
  if (/(?:^|\/)poetry\.lock$/.test(file)) {
    return parsePoetryLock(file, body);
  }
  if (/(?:^|\/)go\.mod$/.test(file)) {
    return parseGoMod(file, body);
  }
  throw new Error('نوع ملف الاعتماديات غير مدعوم');
}
