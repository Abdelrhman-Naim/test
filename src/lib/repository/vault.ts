import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

let devFallbackKey: Buffer | undefined;

export function resolveEncryptionKey(isInMemory: boolean): Buffer {
  const configured = process.env.REPOSITORY_ENCRYPTION_KEY?.trim();
  if (configured) {
    if (!/^[a-f\d]{64}$/i.test(configured)) {
      throw new Error('REPOSITORY_ENCRYPTION_KEY must contain exactly 64 hexadecimal characters');
    }
    return Buffer.from(configured, 'hex');
  }
  if (isInMemory) {
    return randomBytes(32);
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('REPOSITORY_ENCRYPTION_KEY is required in production (64 hex characters)');
  }
  return (devFallbackKey ??= randomBytes(32));
}

export function encryptToken(token: string, key: Buffer, aad: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  const encrypted = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
  return [
    'v1',
    iv.toString('base64url'),
    encrypted.toString('base64url'),
    cipher.getAuthTag().toString('base64url'),
  ].join('.');
}

export function decryptToken(value: string, key: Buffer, aad: string): string {
  const [v, iv, data, tag] = value.split('.');
  if (v !== 'v1' || !iv || !data || !tag) {
    throw new Error('تعذر قراءة بيانات اتصال المستودع');
  }
  const cipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
  cipher.setAAD(Buffer.from(aad));
  cipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([cipher.update(Buffer.from(data, 'base64url')), cipher.final()]).toString('utf8');
}

export function credentialOriginAllowed(origin: string): boolean {
  try {
    const url = new URL(origin);
    return (
      url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
    );
  } catch {
    return false;
  }
}
