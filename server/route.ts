import { createHash } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { clientNet, clientSite } from '@/lib/http/clientIp';
import { checkRateLimit, type BucketState } from '@/lib/gpsr/rateLimit';
import { sendTelegram } from '@/lib/notify/telegram';
import { answer, askInfo, createAsk, createSecret, destroy, open, peek, sameHash, status, VIEWS, type Peek } from '@/lib/send/store';

export const runtime = 'nodejs';

const id = z.string().regex(/^[\w-]{22}$/);
const proof = z.string().regex(/^[\w-]{43}$/);
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const data = z.string().regex(/^[\w-]{300,14200}$/);
const ttl = z.enum(['hour', 'day', 'week']);
const views = z.number().int().refine((n) => (VIEWS as readonly number[]).includes(n));
const pass = z.object({ salt: z.string().regex(/^[\w-]{22}$/), hash });

const Body = z.discriminatedUnion('op', [
  z.object({ op: z.literal('create'), data, proofHash: hash, ttl, views: views.optional(), pass: pass.optional(), statusHash: hash.optional() }),
  z.object({ op: z.literal('peek'), id, proof }),
  z.object({ op: z.literal('open'), id, proof, check: proof.optional() }),
  z.object({ op: z.literal('status'), id, proof }),
  z.object({ op: z.literal('destroy'), id, proof }),
  z.object({ op: z.literal('ask'), key: z.string().min(1).max(200), label: z.string().trim().min(1).max(120), proofHash: hash, pubHash: hash, ttl }),
  z.object({ op: z.literal('askInfo'), id, pubHash: hash }),
  z.object({ op: z.literal('answer'), id, pubHash: hash, data })
]);

// per address and hour
const LIMITS = { create: 20, peek: 200, open: 100, status: 200, destroy: 50, ask: 10, askInfo: 200, answer: 20 } as const;
// a link can live for a week, so an hourly limit alone would let a few networks fill the storage
const CREATE_PER_DAY = 60;
const DAY = 86_400_000;
const buckets = new Map<string, BucketState>();

const reply = (body: object, status = 200) => NextResponse.json(body, { status, headers: { 'cache-control': 'no-store, no-transform' } });
const fail = (error: string, status: number) => reply({ ok: false, error }, status);
const result = (r: Peek | { data: string } | 'gone' | 'broken' | 'wrong_pass') =>
  r === 'wrong_pass' ? fail(r, 403) : typeof r === 'string' ? fail(r, 404) : reply({ ok: true, ...r });

const digest = (s: string) => createHash('sha256').update(s).digest('hex');

export async function POST(req: NextRequest) {
  if (Number(req.headers.get('content-length') ?? 0) > 20_000) return fail('invalid', 413);
  let b: z.infer<typeof Body>;
  try {
    b = Body.parse(await req.json());
  } catch {
    return fail('invalid', 400);
  }
  const net = clientNet(req);
  if (!checkRateLimit(buckets, `${b.op} ${net}`, Date.now(), LIMITS[b.op])) return fail('rate_limited', 429);
  if (b.op === 'create' && !checkRateLimit(buckets, `day ${net}`, Date.now(), CREATE_PER_DAY, DAY)) return fail('rate_limited', 429);
  if (b.op === 'create' && !checkRateLimit(buckets, `day-site ${clientSite(req)}`, Date.now(), CREATE_PER_DAY * 3, DAY)) return fail('rate_limited', 429);

  try {
    switch (b.op) {
      case 'create': {
        const made = await createSecret(b);
        if (!made) return fail('busy', 503);
        console.log('[send] created', b.ttl);
        return reply({ ok: true, ...made });
      }
      case 'peek':
        return result(await peek(b.id, b.proof));
      case 'open': {
        const r = await open(b.id, b.proof, b.check);
        if (typeof r === 'object' && 'data' in r) console.log('[send] opened');
        return result(r);
      }
      case 'ask': {
        // only the studio asks for secrets here: an open form would be a ready-made phishing page
        const own = process.env.SEND_ASK_KEY;
        if (!own || !sameHash(digest(own), digest(b.key.trim()))) return fail('wrong_key', 403);
        const made = await createAsk(b);
        return made ? reply({ ok: true, ...made }) : fail('busy', 503);
      }
      case 'status':
        return result(await status(b.id, b.proof));
      case 'destroy':
        return result(await destroy(b.id, b.proof));
      case 'askInfo':
        return result(await askInfo(b.id, b.pubHash));
      case 'answer': {
        const r = await answer(b.id, b.pubHash, b.data);
        if (typeof r === 'object' && !('state' in r)) {
          void sendTelegram(`send.makseong.com: an answer to "${r.label}" is waiting. Open your own link to read it.`);
          return reply({ ok: true });
        }
        return typeof r === 'string' ? fail(r, 404) : fail('answered', 409);
      }
    }
  } catch (e) {
    console.error('[send]', b.op, 'failed', (e as Error).message);
    return fail('server', 500);
  }
}
