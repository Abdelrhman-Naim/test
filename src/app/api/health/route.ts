import { NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { serverlessWorkerStatus, withApiError } from '../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  return withApiError(async () => {
    await getStore();
    return NextResponse.json({
      ok: true,
      mode: 'serverless',
      ...serverlessWorkerStatus(),
    });
  });
}
