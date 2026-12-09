// The kind-30114 and oc-lock:device sidecar of oc-dtag-filter.py: one JSON line in per event
// ({id, event, sourceType, sourceInfo}), one line out ({id, action, msg?}).
// Chain facts come from an Esplora API (mempool.space unless OC_DIR_GATE_ESPLORA
// says otherwise); device records and stored listings from this relay itself.

import { createInterface } from 'node:readline';

import { verifySignature } from '@orangecheck/bip322';
import { esploraCoinReader } from '@orangecheck/lock-core/directory';
import { mempoolHeaderSource } from '@orangecheck/stamp-ots';

import { createGate } from './rules.mjs';
import { createTally } from './tally.mjs';

const ESPLORA = (process.env.OC_DIR_GATE_ESPLORA || 'https://mempool.space/api').replace(/\/+$/, '');
// strfry itself, behind oc-relay-front: a read through the front would arrive with no visitor
// address and count as one (fd00::).
const RELAY = process.env.OC_DIR_GATE_RELAY || 'ws://127.0.0.1:7778';
// Public relays read for bindings too: where the apps write device records, nostr-core
// 0.8.4's and 0.9.1's DEFAULT_RELAYS without this relay. A v2 bind's original may sit on any of
// them. On 2026-12-09, over the 22 device slots this relay holds, every record relay.damus.io
// or nostr.oxtr.dev held, which are not read, was also on this relay, nos.lol,
// relay.primal.net and nostr-01.yakihonne.com.
const PUBLIC_RELAYS = (process.env.OC_DIR_GATE_PUBLIC_RELAYS ?? 'wss://nos.lol,wss://relay.primal.net,wss://nostr.mom,wss://nostr-01.yakihonne.com')
    .split(',')
    .map((r) => r.trim())
    .filter(Boolean);
const COUNTS = process.env.OC_DIR_GATE_COUNTS ?? '/data/strfry/db/dir-gate-counts.json';
const HTTP_TIMEOUT_MS = 2000;
const RELAY_TIMEOUT_MS = 1500;

const timedFetch = (url, init = {}) => fetch(url, { ...init, signal: AbortSignal.timeout(HTTP_TIMEOUT_MS) });

/** Every event a relay (this one by default) returns for one filter, paged by `until`, or 'no-answer'. */
async function query(filter, { pages = 1, relay = RELAY } = {}) {
    const all = new Map();
    let until;
    for (let page = 0; page < pages; page++) {
        const got = await new Promise((resolve) => {
            const out = [];
            let ws;
            const done = (v) => {
                clearTimeout(timer);
                try {
                    ws?.close();
                } catch {}
                resolve(v);
            };
            const timer = setTimeout(() => done('no-answer'), RELAY_TIMEOUT_MS);
            try {
                ws = new WebSocket(relay);
            } catch {
                return done('no-answer');
            }
            ws.onopen = () => ws.send(JSON.stringify(['REQ', 'g', until === undefined ? filter : { ...filter, until }]));
            ws.onerror = () => done('no-answer');
            ws.onmessage = (m) => {
                let frame;
                try {
                    frame = JSON.parse(m.data);
                } catch {
                    return;
                }
                // A relay that ignores the limit sends no more than it would count as one page.
                if (frame[0] === 'EVENT' && frame[1] === 'g' && out.length < filter.limit) out.push(frame[2]);
                else if (frame[0] === 'EOSE' && frame[1] === 'g') done(out);
                else if (frame[0] === 'CLOSED' && frame[1] === 'g') done('no-answer');
            };
        });
        if (got === 'no-answer') return got;
        let added = 0;
        for (const ev of got) {
            if (!all.has(ev.id)) {
                all.set(ev.id, ev);
                added++;
            }
            until = until === undefined ? ev.created_at : Math.min(until, ev.created_at);
        }
        // A short page is the end; a full page that adds nothing, or no pages left, is an incomplete read.
        if (got.length < filter.limit) break;
        if (added === 0 || page === pages - 1) return 'no-answer';
    }
    return [...all.values()];
}

const coinReader = esploraCoinReader({ baseUrl: ESPLORA, fetch: timedFetch, timeoutMs: HTTP_TIMEOUT_MS });

const gate = createGate({
    async tip() {
        const r = await timedFetch(`${ESPLORA}/blocks/tip/height`);
        if (!r.ok) throw new Error(`tip: HTTP ${r.status}`);
        const text = (await r.text()).trim();
        if (!/^[0-9]{1,9}$/.test(text)) throw new Error('tip: unexpected answer');
        return Number(text);
    },
    headers: mempoolHeaderSource({ baseUrl: ESPLORA, fetch: timedFetch }),
    coin: (outpoint) => coinReader(outpoint),
    deviceEvents: (address) => query({ kinds: [30078], '#d': [`oc-lock:device:${address}`], limit: 500 }, { pages: 4 }),
    deviceEventsBy: (address, pubkey) =>
        query({ kinds: [30078], '#d': [`oc-lock:device:${address}`], authors: [pubkey], limit: 50 }),
    // Each public relay's slot is paged like this relay's: anyone can add copies to it there too.
    async publicDeviceEvents(address) {
        const reads = await Promise.all(
            PUBLIC_RELAYS.map((relay) =>
                query({ kinds: [30078], '#d': [`oc-lock:device:${address}`], limit: 500 }, { pages: 4, relay })
            )
        );
        return {
            events: reads.flatMap((r) => (r === 'no-answer' ? [] : r)),
            allAnswered: reads.every((r) => r !== 'no-answer'),
        };
    },
    stored: (d) => query({ kinds: [30114], '#d': [d], limit: 500 }),
    allStored: () => query({ kinds: [30114], limit: 500 }, { pages: 40 }),
    verifyBip322: ({ address, message, signature }) => verifySignature(address, message, signature),
    now: () => Date.now(),
});

const tally = createTally({ file: COUNTS || undefined });

// strfry sends one event at a time and waits; answers go out in arrival order.
let chain = Promise.resolve();
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on('line', (line) => {
    chain = chain.then(async () => {
        let msg;
        try {
            msg = JSON.parse(line);
        } catch {
            return;
        }
        const id = typeof msg?.event?.id === 'string' ? msg.event.id : msg?.id;
        const started = Date.now();
        const out = await gate.check(msg);
        const d = (msg?.event?.tags ?? []).find((t) => Array.isArray(t) && t[0] === 'd')?.[1] ?? '';
        const reason = out.action === 'accept' ? 'accept' : out.msg;
        const n = tally.count(reason);
        process.stderr.write(`dir-gate: ${reason} (${n} today) d=${String(d).slice(0, 30)} ${Date.now() - started}ms\n`);
        process.stdout.write(JSON.stringify({ id: msg.id ?? id, ...out }) + '\n');
    });
});
lines.on('close', () => chain.then(() => process.exit(0)));
