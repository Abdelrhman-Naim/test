import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { lookupBadgeScoreByToken } from '@/lib/db-extensions';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function renderBadgeSvg(score: number | null): string {
  const valueText = score === null ? 'N/A' : `${score}%`;
  const color =
    score === null
      ? '#5C636A'
      : score >= 90
        ? '#1E7E34'
        : score >= 75
          ? '#B37200'
          : score >= 50
            ? '#D97706'
            : '#C9343A';
  return `<svg xmlns="http://www.w3.org/2000/svg" width="154" height="22" role="img" aria-label="Kestrel security: ${valueText}">
  <rect width="98" height="22" rx="3" fill="#0C0E10"/>
  <rect x="96" width="58" height="22" rx="3" fill="${color}"/>
  <rect x="96" width="6" height="22" fill="${color}"/>
  <text x="48" y="15" text-anchor="middle" fill="#EDEFF2" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="11" font-weight="600">kestrel.sec</text>
  <text x="125" y="15" text-anchor="middle" fill="#FFFFFF" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="11" font-weight="700">${valueText}</text>
</svg>`;
}

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;
  if (!/^[a-zA-Z0-9_-]{12,64}$/.test(token)) {
    return new NextResponse('Not found', { status: 404 });
  }
  const store = await getStore();
  const result = await lookupBadgeScoreByToken(store, token);
  if (!result.found) {
    return new NextResponse('Not found', { status: 404 });
  }
  return new NextResponse(renderBadgeSvg(result.score), {
    status: 200,
    headers: {
      'content-type': 'image/svg+xml; charset=utf-8',
      'cache-control': 'public, max-age=300, s-maxage=300',
      'x-content-type-options': 'nosniff',
    },
  });
}
