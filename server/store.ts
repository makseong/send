import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createPool, type Pool, type ResultSetHeader, type RowDataPacket } from 'mysql2/promise';

export const TTL = { hour: 3_600_000, day: 86_400_000, week: 604_800_000 } as const;
export type Ttl = keyof typeof TTL;
export const VIEWS = [1, 2, 3, 5, 10] as const;
export const MAX_TRIES = 5;
export type State = 'ready' | 'waiting' | 'opened' | 'destroyed' | 'locked';
export type Peek = {
  state: State;
  label: string | null;
  expiresAt: string;
  openedAt: string | null;
  viewsLeft: number;
  viewsTotal: number;
  // the salt goes to whoever holds the whole link: without the link key it is of no use
  pass: { salt: string; triesLeft: number } | null;
};

// keeps the shared disk safe: 20k texts of the largest size are about 300 MB; an opened row is only a date
const MAX_TEXTS = 20_000;
const MAX_ROWS = 200_000;

type Row = RowDataPacket & {
  kind: 'send' | 'ask';
  label: string | null;
  proof_hash: string;
  pub_hash: string | null;
  data: string | null;
  expires_at: Date;
  opened_at: Date | null;
  views_left: number;
  views_total: number;
  pass_salt: string | null;
  pass_hash: string | null;
  pass_fails: number;
  status_hash: string | null;
  ended: 'destroyed' | 'locked' | null;
};

type New = {
  kind: 'send' | 'ask';
  label?: string;
  proofHash: string;
  pubHash?: string;
  data?: string;
  ttl: Ttl;
  views?: number;
  pass?: { salt: string; hash: string };
  statusHash?: string;
};

let pool: Pool | undefined;

export function sendDb(): Pool {
  if (pool) return pool;
  const uri = process.env.SEND_DATABASE_URL;
  // no fallback to DATABASE_URL: that database goes into the nightly backup
  if (!uri) throw new Error('SEND_DATABASE_URL is not set');
  pool = createPool({ uri, timezone: 'Z', connectionLimit: 4 });
  return pool;
}

export async function endSendDb() {
  await pool?.end();
  pool = undefined;
}

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
export const sameHash = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

export async function purge(now = new Date()): Promise<number> {
  const [r] = await sendDb().query<ResultSetHeader>('DELETE FROM secrets WHERE expires_at <= ?', [now]);
  return r.affectedRows;
}

async function insert(row: New, now: Date) {
  await purge(now);
  // requests need the personal key, so strangers who fill the storage cannot block them
  if (row.kind === 'send') {
    const [[{ n, texts }]] = await sendDb().query<(RowDataPacket & { n: number; texts: number })[]>("SELECT COUNT(*) n, COUNT(data) texts FROM secrets WHERE kind = 'send'");
    if (n >= MAX_ROWS || texts >= MAX_TEXTS) return null;
  }
  const id = randomBytes(16).toString('base64url');
  const expiresAt = new Date(now.getTime() + TTL[row.ttl]);
  await sendDb().query(
    'INSERT INTO secrets (id, kind, label, proof_hash, pub_hash, data, created_at, expires_at, views_left, views_total, pass_salt, pass_hash, status_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
    [id, row.kind, row.label ?? null, row.proofHash, row.pubHash ?? null, row.data ?? null, now, expiresAt, row.views ?? 1, row.views ?? 1, row.pass?.salt ?? null, row.pass?.hash ?? null, row.statusHash ?? null]
  );
  return { id, expiresAt: expiresAt.toISOString() };
}

export const createSecret = (v: { data: string; proofHash: string; ttl: Ttl; views?: number; pass?: { salt: string; hash: string }; statusHash?: string }, now = new Date()) =>
  insert({ kind: 'send', ...v }, now);
export const createAsk = (v: { label: string; proofHash: string; pubHash: string; ttl: Ttl }, now = new Date()) => insert({ kind: 'ask', ...v }, now);

async function find(id: string, now: Date): Promise<Row | undefined> {
  const [rows] = await sendDb().query<Row[]>('SELECT * FROM secrets WHERE id = ? AND expires_at > ?', [id, now]);
  return rows[0];
}

const view = (r: Row): Peek => ({
  state: r.ended ?? (r.data !== null ? 'ready' : r.opened_at ? 'opened' : 'waiting'),
  label: r.label,
  expiresAt: r.expires_at.toISOString(),
  openedAt: r.opened_at?.toISOString() ?? null,
  viewsLeft: r.data === null ? 0 : r.views_left,
  viewsTotal: r.views_total,
  pass: r.pass_salt ? { salt: r.pass_salt, triesLeft: Math.max(0, MAX_TRIES - r.pass_fails) } : null
});

const proves = (hash: string | null, proof: string) => !!hash && sameHash(hash, sha(Buffer.from(proof, 'base64url')));
const holds = (r: Row, proof: string) => proves(r.proof_hash, proof);

export async function peek(id: string, proof: string, now = new Date()): Promise<Peek | 'gone' | 'broken'> {
  const r = await find(id, now);
  if (!r) return 'gone';
  return holds(r, proof) ? view(r) : 'broken';
}

async function reread(id: string, now: Date): Promise<Peek | 'gone'> {
  const r = await find(id, now);
  return r ? view(r) : 'gone';
}

// hands the encrypted text out once per view; the update that takes the last view also clears it and what is left of the passphrase.
// Every assignment reads the old values: MariaDB may evaluate them left to right or all at once.
export async function open(id: string, proof: string, check?: string, now = new Date()): Promise<{ data: string; viewsLeft: number } | Peek | 'gone' | 'broken' | 'wrong_pass'> {
  const r = await find(id, now);
  if (!r) return 'gone';
  if (!holds(r, proof)) return 'broken';
  if (r.data === null) return view(r);
  if (r.pass_hash && !proves(r.pass_hash, check ?? '')) {
    if (!check) return view(r);
    await sendDb().query(
      "UPDATE secrets SET data = IF(pass_fails + 1 >= ?, NULL, data), pass_salt = IF(pass_fails + 1 >= ?, NULL, pass_salt), pass_hash = IF(pass_fails + 1 >= ?, NULL, pass_hash), ended = IF(pass_fails + 1 >= ?, 'locked', ended), pass_fails = pass_fails + 1 WHERE id = ? AND data IS NOT NULL",
      [MAX_TRIES, MAX_TRIES, MAX_TRIES, MAX_TRIES, id]
    );
    const after = await reread(id, now);
    return after !== 'gone' && after.state === 'locked' ? after : 'wrong_pass';
  }
  const [done] = await sendDb().query<ResultSetHeader>(
    'UPDATE secrets SET data = IF(views_left <= 1, NULL, data), pass_salt = IF(views_left <= 1, NULL, pass_salt), pass_hash = IF(views_left <= 1, NULL, pass_hash), opened_at = COALESCE(opened_at, ?), views_left = views_left - 1 WHERE id = ? AND views_left > 0 AND data IS NOT NULL',
    [now, id]
  );
  if (done.affectedRows === 1) return { data: r.data, viewsLeft: r.views_left - 1 };
  return reread(id, now);
}

// the private status link: it can see what happened and delete the text, never read it
export async function status(id: string, statusProof: string, now = new Date()): Promise<Peek | 'gone' | 'broken'> {
  const r = await find(id, now);
  if (!r) return 'gone';
  return proves(r.status_hash, statusProof) ? view(r) : 'broken';
}

export async function destroy(id: string, statusProof: string, now = new Date()): Promise<Peek | 'gone' | 'broken'> {
  const seen = await status(id, statusProof, now);
  if (typeof seen === 'string') return seen;
  await sendDb().query("UPDATE secrets SET data = NULL, pass_salt = NULL, pass_hash = NULL, ended = 'destroyed' WHERE id = ? AND data IS NOT NULL", [id]);
  return reread(id, now);
}

export async function askInfo(id: string, pubHash: string, now = new Date()): Promise<Peek | 'gone' | 'broken'> {
  const r = await find(id, now);
  if (!r || r.kind !== 'ask') return 'gone';
  return sameHash(r.pub_hash ?? '', pubHash) ? view(r) : 'broken';
}

// one answer per request; it then waits a full week, however late it came
export async function answer(id: string, pubHash: string, data: string, now = new Date()): Promise<{ label: string } | Peek | 'gone' | 'broken'> {
  const seen = await askInfo(id, pubHash, now);
  if (typeof seen === 'string' || seen.state !== 'waiting') return seen;
  const [done] = await sendDb().query<ResultSetHeader>(
    "UPDATE secrets SET data = ?, expires_at = ? WHERE id = ? AND kind = 'ask' AND data IS NULL AND opened_at IS NULL",
    [data, new Date(now.getTime() + TTL.week), id]
  );
  if (done.affectedRows === 1) return { label: seen.label ?? '' };
  return askInfo(id, pubHash, now);
}
