
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Inflight, Pools } from '../dist/core.mjs';
import { answerRounds } from '../dist/auth.mjs';

test('Pools: a retired pool goes to retire at once and to idle once its last lease ends', () => {
  const log = [];
  const pools = new Pools({ retire: (pool) => log.push(`retire ${pool}`), idle: (pool) => log.push(`idle ${pool}`) });
  const a = pools.get('k', () => 'A');
  const first = pools.lease(a);
  const second = pools.lease(a);
  pools.rotate(1);
  assert.deepEqual(log, ['retire A']);
  first();
  first();
  assert.deepEqual(log, ['retire A']);
  second();
  assert.deepEqual(log, ['retire A', 'idle A']);
  pools.get('k', () => 'B');
  pools.rotate(2);
  assert.deepEqual(log.slice(-2), ['retire B', 'idle B']);
});

test('Pools: an older or equal generation keeps the pools in use', () => {
  const pools = new Pools({ idle: () => {} });
  pools.rotate(3);
  const current = pools.get('k', () => 'C');
  pools.rotate(3);
  pools.rotate(1);
  assert.equal(pools.get('k', () => 'X'), current);
});

test('Pools: after retireAll a pool is retiring from the start, and take forgets every pool', () => {
  const idled = [];
  const pools = new Pools({ idle: (pool) => idled.push(pool) });
  const kept = pools.get('k', () => 'A');
  const end = pools.lease(kept);
  pools.retireAll();
  const late = pools.get('k', () => 'D');
  assert.notEqual(late, kept);
  const lateEnd = pools.lease(late);
  lateEnd();
  assert.deepEqual(idled, ['D']);
  assert.deepEqual(pools.take().sort(), ['A', 'D']);
  assert.equal(pools.release('A'), false);
  end();
  assert.deepEqual(idled, ['D']);
});

test('Inflight: drained settles once every request has ended, each end counting once', async () => {
  const inflight = new Inflight();
  const first = inflight.begin();
  const second = inflight.begin();
  let drained = false;
  const waiting = inflight.drained().then(() => (drained = true));
  first();
  first();
  await Promise.resolve();
  assert.equal(drained, false);
  assert.equal(inflight.busy, true);
  second();
  await waiting;
  assert.equal(inflight.busy, false);
});

const session = (answers, initial) => {
  const asked = [];
  return {
    asked,
    session: {
      ...(initial !== undefined && { initial: async () => initial }),
      respond: async (challenges, sameConnection) => {
        asked.push([challenges, sameConnection]);
        const next = answers.shift();
        if (next instanceof Error) throw next;
        return next;
      },
    },
  };
};
const wait = (waiting) => waiting;

test('answerRounds: respond answers at most three times, and the last attempt is told so', async () => {
  const { session: answering, asked } = session(['a', 'b', 'c', 'd']);
  const sends = [];
  const result = await answerRounds({
    session: answering,
    fallback: () => 'url',
    wait,
    send: async (credentials, last) => {
      sends.push([credentials, last]);
      return last ? { done: 'last' } : { challenges: ['Token'], sameConnection: false, refused: () => 'refused' };
    },
  });
  assert.equal(result, 'last');
  assert.deepEqual(sends, [['url', false], ['a', false], ['b', false], ['c', true]]);
  assert.equal(asked.length, 3);
});

test('answerRounds: without a session the one attempt is the last', async () => {
  const sends = [];
  await answerRounds({ session: undefined, fallback: () => undefined, wait, send: async (c, last) => (sends.push(last), { done: 1 }) });
  assert.deepEqual(sends, [true]);
});

test('answerRounds: discard runs before the next attempt and before an error from respond, and refused ends it', async () => {
  const discarded = [];
  const outcome = (n) => ({ challenges: ['Token'], sameConnection: false, refused: () => `refused ${n}`, discard: () => discarded.push(n) });
  let n = 0;
  const answered = session(['a']);
  assert.equal(
    await answerRounds({ session: answered.session, fallback: () => undefined, wait, send: async () => (n++ === 0 ? outcome(n) : { done: 'ok' }) }),
    'ok',
  );
  assert.deepEqual(discarded, [1]);

  const failing = session([new Error('respond failed')]);
  await assert.rejects(answerRounds({ session: failing.session, fallback: () => undefined, wait, send: async () => outcome('x') }), /respond failed/);
  assert.deepEqual(discarded, [1, 'x']);

  const givingUp = session([undefined]);
  assert.equal(await answerRounds({ session: givingUp.session, fallback: () => undefined, wait, send: async () => outcome('y') }), 'refused y');
  assert.deepEqual(discarded, [1, 'x']);
});

test("answerRounds: initial's answer goes first, null falls back, and a restart starts over with every round", async () => {
  const sent = [];
  const fresh = session(['after'], 'restarted');
  let attempt = 0;
  const result = await answerRounds({
    session: session([], 'first').session,
    fallback: () => 'url',
    wait,
    send: async (credentials, last) => {
      sent.push([credentials, last]);
      attempt += 1;
      if (attempt === 1) return { restart: fresh.session };
      if (attempt === 2) return { challenges: ['Token'], sameConnection: true, refused: () => 'refused' };
      return { done: 'ok' };
    },
  });
  assert.equal(result, 'ok');
  assert.deepEqual(sent, [['first', false], ['restarted', false], ['after', false]]);
  assert.deepEqual(await answerRounds({ session: session([], null).session, fallback: () => 'url', wait, send: async (c) => ({ done: c }) }), 'url');
});
