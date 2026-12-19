// Censys (under test) — Censys Platform API host lookup and search for VINEYARD.
//
// Registered by the VINEYARD operator for academic research. It may be removed in the future.
//
// KEY MODEL: the analyst's own Censys Personal Access Token, sent as `Authorization: Bearer` to
// api.platform.censys.io through the manifest's `network` allowlist. An organization ID is
// optional: without one Censys bills the request to the user's free account.
//
// TIERS (Censys docs, 2026-09):
//   free account  — host / certificate / web-property LOOKUPS only, 100 credits a month,
//                   1 credit per host, one request at a time.
//   Starter+      — search, 5 credits per page (8 with regex). A free account gets 403 there
//                   ("requires an organization ID"; measured 2026-10-01), so censys_search says so
//                   and stops instead of failing once per selected node.
//
// PLATFORM: desktop only. The API answers no CORS headers at all (its preflight is a 404), so
// the browser build cannot read a response; the desktop shell supplies the headers for origins
// a pack declares.
//
// Graph writes are STAGED: nothing reaches the project until the analyst reviews and applies.
import { definePlugin, definePluginPack } from './sdk';
import type {
    ConfigValue,
    GraphNode,
    GraphScope,
    HostContext,
    NetworkScope,
    PluginManifest,
    RunResult,
    SafeResponse,
    VineyardPluginPack,
} from './sdk';

const API = 'https://api.platform.censys.io/v3/global';
// Two versions: an installed project is offered an update by the PACK's version alone, so a change
// to the pack document bumps only PACK_VERSION; PLUGIN_VERSION moves when a plugin changes.
const PACK_VERSION = '0.10.1';
const PLUGIN_VERSION = '0.5.1';
const RESEARCH_NOTE = 'Registered by the VINEYARD operator for academic research. It may be removed in the future.';
const INFRA = 'run.vineyard.typepacks.infrastructure';

const PLATFORMS: PluginManifest['platforms'] = {
    primary: 'desktop',
    web: { runtime: 'sandbox-js', entry: 'dist/pack.mjs' },
    desktop: { runtime: 'sandbox-js', entry: 'dist/pack.mjs' },
};
const NET_SCOPE: NetworkScope[] = [
    {
        endpoint: API,
        methods: ['GET', 'POST'],
        purpose: 'Look up hosts, run searches, and aggregate counts on Censys.',
    },
];
const CONFIG: ConfigValue[] = [
    { key: 'api_key', label: 'Censys Personal Access Token', type: 'string', secret: true, optional: false },
    { key: 'organization_id', label: 'Censys Organization ID (optional)', type: 'string', optional: true },
];
const GRAPH_SCOPES: GraphScope[] = ['node:read', 'node:create', 'node:update', 'edge:create'];
const LIFECYCLE: NonNullable<PluginManifest['lifecycle']> = {
    persistence: 'opt-in',
    controls: ['progress', 'cancel'],
    progress: 'determinate',
};

// ---- request plumbing ------------------------------------------------------------------------

const abortErr = () => new Error('cancelled');

const sleep = (ms: number, signal?: AbortSignal): Promise<void> =>
    new Promise((resolve, reject) => {
        const timer = setTimeout(done, ms);
        function done() {
            signal?.removeEventListener('abort', onAbort);
            resolve();
        }
        function onAbort() {
            clearTimeout(timer);
            reject(abortErr());
        }
        signal?.addEventListener('abort', onAbort, { once: true });
    });

/** A non-2xx answer that may be about one item rather than the whole run. */
class CensysError extends Error {
    constructor(
        readonly status: number,
        msg: string,
    ) {
        super(`${msg} (HTTP ${status})`);
    }
}

/** A 2xx answer: the parsed body, and the response it came from for keep(). */
interface CensysReply {
    json: any;
    res: SafeResponse;
}

/**
 * One call with the analyst's token. 429 (the account's one-request-at-a-time limit) and 503 (the
 * per-IP rate limit) are retried with backoff; 401 ends the run, since every later call would fail
 * the same way. Everything else comes back as a CensysError for the caller to judge.
 *
 * Only the FINAL 2xx response leaves here, in the reply: a throttled 429/503 that was retried says
 * nothing about the host and must never be kept in place of the answer.
 */
async function censys(ctx: HostContext, method: 'GET' | 'POST', path: string, body?: unknown): Promise<CensysReply> {
    if (ctx.run?.platform && ctx.run.platform !== 'desktop') {
        throw new Error('Censys sends no CORS headers — this pack only works in the VINEYARD desktop app');
    }
    const token = ctx.config?.api_key;
    if (typeof token !== 'string' || !token.trim()) {
        throw new Error('Censys Personal Access Token is not set — configure it in the plugin settings first');
    }
    const headers: Record<string, string> = { Authorization: `Bearer ${token.trim()}`, Accept: 'application/json' };
    const org = ctx.config?.organization_id;
    if (typeof org === 'string' && org.trim()) headers['X-Organization-ID'] = org.trim();
    if (body !== undefined) headers['Content-Type'] = 'application/json';

    for (let attempt = 0; ; attempt++) {
        if (ctx.signal?.aborted) throw abortErr();
        const res = await ctx.net!.fetch!(API + path, {
            method,
            headers,
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        if ((res.status === 429 || res.status === 503) && attempt < 3) {
            const wait = Math.min(30_000, 2_000 * 2 ** attempt);
            ctx.progress?.log?.(`Censys is throttling (HTTP ${res.status}) — retrying in ${wait / 1000}s`);
            await sleep(wait, ctx.signal);
            continue;
        }
        if (res.ok) return { json: await res.json(), res };
        let msg = '';
        try {
            const j = (await res.json()) as any;
            // The Platform answers in problem+json: `detail` is one line ("Query error"), and the
            // `errors` list is where it says WHICH part of the request was wrong. Keeping only the
            // first line left an agent that had guessed a field name nothing to correct it from.
            // Bounded: the message goes into the agent's context and a toast as it is, and nothing
            // limits how many entries a body may carry.
            const head = j?.error?.message ?? j?.message ?? j?.detail ?? j?.title ?? '';
            const clip = (t: string) => (t.length > 300 ? `${t.slice(0, 300)}…` : t);
            const seen = new Set<string>([head]);
            const parts: string[] = [];
            let more = 0;
            for (const x of Array.isArray(j?.errors) ? j.errors : []) {
                const part = [x?.location, x?.message].filter((v) => typeof v === 'string' && v).join(': ');
                if (!part || seen.has(part)) continue;
                seen.add(part);
                if (parts.length < 5) parts.push(clip(part));
                else more++;
            }
            if (more) parts.push(`${more} more`);
            msg = [head, ...parts].filter(Boolean).join(' — ');
        } catch {
            /* non-JSON error body — the status line has to do */
        }
        if (res.status === 401) {
            // Censys Platform v3 returns HTTP 401 both for invalid tokens and for plan-restricted
            // CenQL fields (e.g. host.services.jarm.fingerprint on Research Access). Preserve `msg`
            // so the analyst and agent can distinguish a bad PAT from a restricted field.
            const looksLikeBadToken =
                !msg ||
                (/(?:credential|token|api[-_\s]?key|unauthenticated|invalid\s+auth)/i.test(msg) &&
                    !/(?:field|plan|tier|entitle|subscription|search|aggregate)/i.test(msg));
            if (looksLikeBadToken) {
                throw new Error(
                    msg
                        ? `Censys rejected this Personal Access Token (HTTP 401) — ${msg}`
                        : 'Censys rejected this Personal Access Token (HTTP 401)',
                );
            }
            throw new Error(
                `Censys unauthorized (HTTP 401) — ${msg} (your token may still be valid; this field or endpoint may not be included in your Censys plan)`,
            );
        }
        throw new CensysError(res.status, msg || 'Censys error');
    }
}

/** Refusals already logged in this run, so a budget refusal over 100 hits is one line, not 100. */
const keepNoted = new WeakMap<HostContext, Set<string>>();

/**
 * Keep a call's raw answer on the node it describes (plugin raw results, spec §5). Every call site
 * goes through here, for three reasons:
 *   - desktop builds before ctx.retain have none, and a bare call there is a TypeError that would
 *     fail a run that otherwise works, so the check is `typeof`, not truthiness;
 *   - only status, response headers and body are handed over, built afresh: nothing about the
 *     request (the URL, the Bearer token, the X-Organization-ID header) can ride along on a
 *     response object the host would have to trust;
 *   - a refusal (over budget, a config value seen in the body) or a throw costs the raw copy, never
 *     the run: the mapped fields are already staged and are what the analyst ran this for.
 */
async function keep(ctx: HostContext, nodeId: string, op: string, res: SafeResponse): Promise<void> {
    if (typeof ctx.retain !== 'function') return;
    let reason = '';
    try {
        // The response's own text, not a re-serialised parse, so the host hashes the bytes Censys sent.
        const body = await res.text();
        const out = await ctx.retain(nodeId, op, { status: res.status, headers: { ...(res.headers ?? {}) }, body });
        if (out && out.kept === false) reason = typeof out.reason === 'string' && out.reason ? out.reason : 'refused';
    } catch {
        reason = 'the host could not keep it';
    }
    if (!reason) return;
    let noted = keepNoted.get(ctx);
    if (!noted) keepNoted.set(ctx, (noted = new Set()));
    if (noted.has(`${op}\0${reason}`)) return;
    noted.add(`${op}\0${reason}`);
    ctx.progress?.log?.(`Raw ${op} result not kept — ${reason}`);
}

/**
 * Keep the part of a page that is about one node (spec §5-3, analyst's decision 2026-11-25): the
 * host cuts what `pointer` names out of the response and records that it is an excerpt, with its
 * pointer. Only through ctx.retainExcerpt: a host without it would keep the
 * whole page on every node through retain, so there nothing is kept. Refusals as keep().
 */
async function keepExcerpt(ctx: HostContext, nodeId: string, op: string, res: SafeResponse, pointer: string): Promise<void> {
    if (typeof ctx.retainExcerpt !== 'function') return;
    let reason = '';
    try {
        const body = await res.text();
        const out = await ctx.retainExcerpt(nodeId, op, { status: res.status, headers: { ...(res.headers ?? {}) }, body }, pointer);
        if (out && out.kept === false) reason = typeof out.reason === 'string' && out.reason ? out.reason : 'refused';
    } catch {
        reason = 'the host could not keep it';
    }
    if (!reason) return;
    let noted = keepNoted.get(ctx);
    if (!noted) keepNoted.set(ctx, (noted = new Set()));
    if (noted.has(`${op}\0${reason}`)) return;
    noted.add(`${op}\0${reason}`);
    ctx.progress?.log?.(`Raw ${op} result not kept — ${reason}`);
}

/** Why this one item was skipped, or null when the error has to end the run. */
function itemMiss(e: unknown): string | null {
    if (!(e instanceof CensysError)) return null;
    if (e.status === 404) return 'no Censys record';
    if (e.status === 403) return `not visible to this Censys account — ${e.message}`;
    if (e.status === 400 || e.status === 422) return `rejected by Censys — ${e.message}`;
    return null;
}

// ---- graph helpers ---------------------------------------------------------------------------

const hex64 = (v: unknown): string | null =>
    typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v.trim()) ? v.trim().toLowerCase() : null;
const hex40 = (v: unknown): string | null =>
    typeof v === 'string' && /^[0-9a-fA-F]{40}$/.test(v.trim()) ? v.trim().toLowerCase() : null;

/** Drop empty values so a delta never overwrites a field with nothing. */
function compact(o: Record<string, unknown>): Record<string, unknown> {
    return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== ''));
}

async function selected(ctx: HostContext, types: string[]): Promise<GraphNode[]> {
    const out: GraphNode[] = [];
    for (const id of ctx.input.selection ?? []) {
        if (ctx.signal?.aborted) throw abortErr();
        const n = await ctx.graph?.get?.(id);
        if (n && types.includes(n.type)) out.push(n);
    }
    return out;
}

/** Suffixes no public certificate can name. Appliance default certificates carry them
 *  (`unifi.local`), and as nodes they would join every such device into one hub. */
const INTERNAL_SUFFIX = /\.(local|localdomain|localhost|internal|lan|home\.arpa)$/;
const DOMAIN_RE = /^[a-z0-9._-]+\.[a-z]{2,}$/;

/**
 * The public DNS names a service's certificate lists: the parsed SAN dNSNames, or Censys' `names`
 * (CN plus SANs) when those are absent. `*.` stripped (the wildcard's parent is the name the holder
 * controls), deduped; IP entries, single labels and internal names dropped.
 */
function certNames(svc: any): string[] {
    const raw = svc?.cert?.parsed?.extensions?.subject_alt_name?.dns_names ?? svc?.cert?.names;
    const out = new Set<string>();
    for (const v of Array.isArray(raw) ? raw : []) {
        if (typeof v !== 'string') continue;
        const name = v.trim().toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
        if (DOMAIN_RE.test(name) && !INTERNAL_SUFFIX.test(name)) out.add(name);
    }
    return [...out];
}

/** The leaf certificate a service presented, as typepack properties. */
function certData(svc: any): Record<string, unknown> | null {
    const fp = hex64(svc?.cert?.fingerprint_sha256) ?? hex64(svc?.tls?.fingerprint_sha256);
    if (!fp) return null;
    const p = svc?.cert?.parsed ?? {};
    const cn = Array.isArray(p.subject?.common_name) ? p.subject.common_name[0] : undefined;
    return compact({
        fingerprint_sha256: fp,
        // Censys' certificate record carries the SHA-1 next to the SHA-256. It is kept because the
        // abuse.ch SSLBL blacklist names certificates by SHA-1 alone and a SHA-256 cannot be turned
        // into one; identity stays the SHA-256. Only the certificate object is read: `tls` here is
        // handshake data, and its fingerprint is the SHA-256 alone.
        fingerprint_sha1: hex40(svc?.cert?.fingerprint_sha1),
        subject_common_name: cn,
        issuer: p.issuer_dn,
        // Hex, as VirusTotal writes it — both packs fill the same certificate node.
        serial_number: p.serial_number_hex ?? p.serial_number,
        not_before: p.validity_period?.not_before,
        not_after: p.validity_period?.not_after,
        // How many names it lists, kept even when they are too many to add (see addSanDomains).
        san_count: certNames(svc).length || undefined,
    });
}

/** More SAN names than this and none become nodes. */
const MAX_SANS = 25;

/**
 * A certificate's names as Domain nodes, linked certificate → domain by 'names domain' — not 'has
 * certificate', since a name a certificate lists may never have served it.
 *
 * Past MAX_SANS names nothing fans out. A list that long is a CDN or shared-hosting certificate
 * whose tenants have nothing to do with each other; the certificate node is already the point they
 * share, and san_count on it says how many there are. Returns how many were linked.
 *
 * Once per certificate per run (`done`): when several selected IPs present one certificate, its
 * names are the certificate's, and linking them again for each IP would only repeat the edges.
 */
async function addSanDomains(ctx: HostContext, certId: string, names: string[], who: string, done: Set<string>): Promise<number> {
    if (done.has(certId)) return 0;
    done.add(certId);
    if (names.length > MAX_SANS) {
        ctx.progress?.log?.(`${who}: a certificate lists ${names.length} names — over ${MAX_SANS}, so none were added (san_count is on the certificate)`);
        return 0;
    }
    for (const name of names) {
        if (ctx.signal?.aborted) throw abortErr();
        const node = await ctx.graph!.createNode!({ type: 'infrastructure.domain', data: { domain_name: name } });
        await ctx.graph!.createEdge!({ from: certId, to: node.id, label: 'names domain' });
    }
    return names.length;
}

/**
 * The key algorithm, from which public key Censys parsed. `host_key_algorithm` is the negotiated
 * SIGNATURE algorithm, so an RSA key shows up there as rsa-sha2-256/512 — mapped back to ssh-rsa.
 */
function keyType(ssh: any): string | undefined {
    const hk = ssh?.server_host_key ?? {};
    const alg = ssh?.algorithm_selection?.host_key_algorithm;
    if (hk.ed25519_public_key) return 'ssh-ed25519';
    if (hk.rsa_public_key) return 'ssh-rsa';
    if (hk.dsa_public_key) return 'ssh-dss';
    if (hk.ecdsa_public_key) return typeof alg === 'string' && alg.startsWith('ecdsa-') ? alg : 'ecdsa';
    return typeof alg === 'string' && alg ? alg.replace(/^rsa-sha2-(256|512)$/, 'ssh-rsa') : undefined;
}

// =============================================================================================
// 1. censys_host_lookup — what an IP presents: TLS certificates and SSH host keys
// =============================================================================================
/** Compact ISO date (YYYY-MM-DD) from a Censys timestamp, or null. */
const scanDay = (v: unknown): string | null => {
    if (typeof v !== 'string') return null;
    const m = v.match(/^(\d{4}-\d{2}-\d{2})/);
    return m ? m[1] : null;
};

/** Format per-port values ("80: a; 4000: b") sorted by port, capped for noisy hosts. */
function byPort(m: Map<number, string>, max = 25): string | undefined {
    const parts = [...m.entries()].sort((a, b) => a[0] - b[0]).map(([p, v]) => `${p}: ${v}`);
    if (!parts.length) return undefined;
    return parts.length <= max ? parts.join('; ') : `${parts.slice(0, max).join('; ')} (+${parts.length - max} more)`;
}

/** Extract compact per-port scan date, HTTP title, and HTTP body SHA-256 maps from Censys services. */
function perPortObservations(services: any[]): {
    portSeen: Map<number, string>;
    httpTitle: Map<number, string>;
    httpBodySha256: Map<number, string>;
} {
    const portSeen = new Map<number, string>();
    const httpTitle = new Map<number, string>();
    const httpBodySha256 = new Map<number, string>();
    for (const s of services) {
        if (typeof s?.port !== 'number') continue;
        const day = scanDay(s?.scan_time);
        if (day) {
            const prev = portSeen.get(s.port);
            if (!prev || day > prev) portSeen.set(s.port, day);
        }
        const eps = Array.isArray(s?.endpoints) ? s.endpoints : [];
        for (const ep of eps) {
            const titleRaw = ep?.http?.html_title;
            if (typeof titleRaw === 'string' && !httpTitle.has(s.port)) {
                const clean = titleRaw.replace(/\s+/g, ' ').trim().slice(0, 200);
                if (clean) httpTitle.set(s.port, clean);
            }
            const bodyHash = hex64(ep?.http?.body_hash_sha256);
            if (bodyHash && !httpBodySha256.has(s.port)) {
                httpBodySha256.set(s.port, bodyHash);
            }
        }
    }
    return { portSeen, httpTitle, httpBodySha256 };
}

/** Summarize one host's active services, scan date(s), and distinct HTTP titles for the run summary. */
function hostSnapshotLine(ip: string, services: any[]): { line: string; latestDay: string | null } {
    const listed = services
        .filter((s) => typeof s?.port === 'number')
        .map((s) => `${s.port}/${s.protocol || s.transport_protocol || '?'}`);
    const days = services.map((s) => scanDay(s?.scan_time)).filter((d): d is string => d !== null).sort();
    const oldest = days[0] ?? null;
    const latest = days.length ? days[days.length - 1] : null;
    const titles: string[] = [];
    const seenTitles = new Set<string>();
    for (const s of services) {
        const eps = Array.isArray(s?.endpoints) ? s.endpoints : [];
        for (const ep of eps) {
            const raw = ep?.http?.html_title;
            if (typeof raw !== 'string') continue;
            const clean = raw.replace(/\s+/g, ' ').trim();
            if (!clean || seenTitles.has(clean)) continue;
            seenTitles.add(clean);
            titles.push(clean.length > 40 ? `${clean.slice(0, 39)}…` : clean);
            if (titles.length >= 3) break;
        }
        if (titles.length >= 3) break;
    }
    const maxPorts = 16;
    const shownPorts =
        listed.length > maxPorts ? `${listed.slice(0, maxPorts).join(', ')}, +${listed.length - maxPorts} more` : listed.join(', ');
    const parts = [
        shownPorts || '0 services',
        latest ? (oldest && oldest !== latest ? `scan ${oldest}..${latest}` : `scan ${latest}`) : '',
        titles.length ? `titles: ${titles.map((t) => JSON.stringify(t)).join(', ')}` : '',
    ].filter(Boolean);
    return { line: `${ip} [${parts.join('; ')}]`, latestDay: latest };
}

export const censysHostLookup = definePlugin({
    manifest: {
        identifier: 'run.vineyard.plugins.censys_host_lookup',
        content_type: 'vineyard:plugin',
        name: 'Censys Host Lookup',
        version: PLUGIN_VERSION,
        description:
            "Looks up each selected IP Address on Censys and adds what its services present: TLS certificates (with subject CN, issuer, serial, validity and san_count) linked by 'presents certificate', the domain names each certificate lists as Domains linked from it by 'names domain' (only when it lists 25 or fewer), and SSH host keys (identified by the SHA-256 of the key) linked by 'presents host key'. Also records open ports, scan dates, HTTP titles and HTTP body SHA-256 hashes in the summary and as censys_services, censys_port_seen, censys_http_title and censys_http_body_sha256. Costs 1 Censys credit per IP; works on a free Censys account. Desktop only.",
        icon: 'server',
        platforms: PLATFORMS,
        io: {
            consumes: [{ typepack: INFRA, category: 'infrastructure', name: 'ip_address' }],
            produces: [
                { typepack: INFRA, category: 'infrastructure', name: 'certificate' },
                { typepack: INFRA, category: 'infrastructure', name: 'ssh_host_key' },
                { typepack: INFRA, category: 'infrastructure', name: 'domain' },
            ],
        },
        scopes: { graph: GRAPH_SCOPES, network: NET_SCOPE, config: CONFIG },
        lifecycle: LIFECYCLE,
    },
    async run(ctx): Promise<RunResult> {
        const nodes = await selected(ctx, ['infrastructure.ip_address']);
        const counts = { checked: 0, services: 0, certificates: 0, cert_names: 0, host_keys: 0, misses: 0 };
        if (!nodes.length) return { summary: 'Select one or more IP Address nodes first', counts };
        const namedCerts = new Set<string>();
        const snapshots: string[] = [];
        for (let i = 0; i < nodes.length; i++) {
            if (ctx.signal?.aborted) throw abortErr();
            const n = nodes[i];
            const ip = String(n.data.ip_address ?? '').trim();
            ctx.progress?.set?.({ percent: Math.round((i / nodes.length) * 100), message: `Looking up ${ip}` });
            let reply: CensysReply;
            try {
                reply = await censys(ctx, 'GET', `/asset/host/${encodeURIComponent(ip)}`);
            } catch (e) {
                const why = itemMiss(e);
                if (!why) throw e;
                // Not kept (analyst's decision, 2026-11-25): a miss or an error carries nothing
                // about the IP and only fills its raw results with noise.
                counts.misses++;
                ctx.progress?.log?.(`${ip}: ${why}`);
                continue;
            }
            const host = reply.json?.result?.resource;
            // Only an answer that holds a host record; an empty one keeps nothing, as a miss does.
            if (host && typeof host === 'object') await keep(ctx, n.id, 'host', reply.res);
            counts.checked++;
            const services: any[] = Array.isArray(host?.services) ? host.services : [];

            const listed = services
                .filter((s) => typeof s?.port === 'number')
                .map((s) => `${s.port}/${s.protocol || s.transport_protocol || '?'}`);
            counts.services += listed.length;
            const snap = hostSnapshotLine(ip, services);
            snapshots.push(snap.line);
            const perPort = perPortObservations(services);
            const patch = compact({
                censys_services: listed.length ? listed.join(', ') : undefined,
                censys_last_scan: snap.latestDay ?? undefined,
                censys_port_seen: byPort(perPort.portSeen),
                censys_http_title: byPort(perPort.httpTitle),
                censys_http_body_sha256: byPort(perPort.httpBodySha256),
            });
            if (Object.keys(patch).length) await ctx.graph!.updateNode!(n.id, patch);

            const seenCerts = new Set<string>();
            const seenKeys = new Set<string>();
            for (const svc of services) {
                const cert = certData(svc);
                if (cert && !seenCerts.has(cert.fingerprint_sha256 as string)) {
                    seenCerts.add(cert.fingerprint_sha256 as string);
                    const node = await ctx.graph!.createNode!({ type: 'infrastructure.certificate', data: cert });
                    await ctx.graph!.createEdge!({ from: n.id, to: node.id, label: 'presents certificate' });
                    counts.certificates++;
                    counts.cert_names += await addSanDomains(ctx, node.id, certNames(svc), ip, namedCerts);
                }
                const fp = hex64(svc?.ssh?.server_host_key?.fingerprint_sha256);
                if (fp && !seenKeys.has(fp)) {
                    seenKeys.add(fp);
                    const node = await ctx.graph!.createNode!({
                        type: 'infrastructure.ssh_host_key',
                        data: compact({ fingerprint_sha256: fp, key_type: keyType(svc.ssh) }),
                    });
                    await ctx.graph!.createEdge!({ from: n.id, to: node.id, label: 'presents host key' });
                    counts.host_keys++;
                }
            }
        }
        ctx.progress?.set?.({ percent: 100 });
        const maxSnaps = 5;
        const detail =
            snapshots.length > 0
                ? ` — ${snapshots.slice(0, maxSnaps).join('; ')}${
                      snapshots.length > maxSnaps ? `; +${snapshots.length - maxSnaps} more IP(s)` : ''
                  }`
                : '';
        const summary = `${counts.checked} of ${nodes.length} IP(s) found on Censys: ${counts.services} service(s), ${
            counts.certificates
        } certificate(s)${counts.cert_names ? ` naming ${counts.cert_names} domain(s)` : ''}, ${counts.host_keys} SSH host key(s)${
            counts.misses ? `, ${counts.misses} skipped` : ''
        }${detail}`;
        return { summary, counts };
    },
});

// =============================================================================================
// 2. censys_search — one CenQL query, nothing else
// =============================================================================================
const isIp = (v: string): boolean =>
    /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (v.includes(':') && /^[0-9a-fA-F:]+$/.test(v));

export const censysSearch = definePlugin({
    manifest: {
        identifier: 'run.vineyard.plugins.censys_search',
        content_type: 'vineyard:plugin',
        name: 'Censys Search',
        version: PLUGIN_VERSION,
        description:
            "Runs one Censys Query Language (CenQL) query and adds what it matches: hosts as IP Addresses, certificates as TLS Certificates, web properties as Domains. The query is the only input — it takes nothing from the canvas — and the syntax and common fields are in the query parameter's description. Needs a paid Censys account (Starter or higher) and its organization ID; each search costs credits. Desktop only.",
        icon: 'search',
        platforms: PLATFORMS,
        params: {
            type: 'object',
            // The query is the whole input: with nothing typed there is nothing to search, so the
            // Run button stays disabled until it is filled. The agent path does not gate on this
            // (invoke_plugin passes params straight through), which is why run() still refuses an
            // empty query itself.
            required: ['query'],
            properties: {
                query: {
                    type: 'string',
                    title: 'CenQL query',
                    // A summary of https://docs.censys.com/docs/censys-query-language, carried here
                    // because an agent writing a query reads THIS. Given a single example, an agent
                    // guesses the rest from memory, mixes in Legacy Search forms, and loses whole
                    // pivots to 422s (measured: 4 of 16 and 16 of 34 free queries rejected, every
                    // one a field path that does not exist).
                    // Each field below resolves in the Platform's search OpenAPI schema.
                    description: [
                        'A Censys Query Language (CenQL) query, searched across hosts, certificates and web properties at once. Platform syntax, not Legacy Search: every full field path starts with host., cert. or web., and the prefix decides what matches (host.* finds hosts, cert.* certificates, web.* web properties); only the aliases below and the names inside a nested group are written without it. There is no unprefixed ip or services.* field: Legacy ip is host.ip, and Legacy services.tls.certificates.leaf_data.* is host.services.cert.* (host.services.tls.* still exists, for handshake data such as ja3s and ja4s). There is no …parsed.names and no …parsed.fingerprint_sha256.',
                        'Operators: field="v" exact and case-sensitive; field: "v" case-insensitive token match; field=~`regex`; > < >= <= for ranges, with numbers and dates in quotes; field: * any non-zero value (an empty string does not match). Prefer field="v" over field:"v" for short titles or tokens to avoid broad token-match noise, and batch multiple rare hashes, certificates, or IPs with `or` in one query when you only need candidate hits (5 credits/page) — never mix stock/empty/404 body hashes or broad tokens into an `or` batch, because a high-volume term caps the 50-hit page and drowns out rare matches. Use censys_aggregate first to check per-value counts (~1 credit), and if an `or` search comes back capped, split the rare terms into separate queries. On cert.names and *.common_name, ":" also matches subdomains: cert.names: "example.com" finds certificates for example.com and any sub.example.com, and host.services.cert.names: "example.com" finds the hosts serving such a certificate. Part of a label, such as "example", does not match with ":"; use =~ for that. Combine with and / or / not and parentheses. host.services: (port="22" and protocol="SSH") requires both on the same service. Quote values with "…", \'…\' or `…` — always for hashes, IPs and CIDR blocks (an unquoted value must match [a-zA-Z][a-zA-Z0-9._-]*).',
                        'Common fields: host.ip (a CIDR block too: host.ip: "203.0.113.0/24"), host.services.port, host.services.protocol, host.autonomous_system.asn, host.dns.names, host.services.cert.fingerprint_sha256, host.services.cert.names (subject CN and SANs), host.services.cert.parsed.subject.common_name, host.services.cert.parsed.subject.organization, host.services.cert.parsed.issuer.organization, host.services.ssh.server_host_key.fingerprint_sha256, host.services.jarm.fingerprint, host.services.endpoints.http.html_title, host.services.endpoints.http.body, host.services.endpoints.http.body_hash_sha256, host.services.endpoints.http.favicons.hash_sha256, web.hostname, cert.names, cert.fingerprint_sha256. Aliases search several fields at once, but not inside a nested group: sha256 (certificate fingerprints and HTTP body, favicon and banner hashes, not SSH host keys), org (WHOIS, AS and certificate subject or issuer organization).',
                        'Full reference: https://docs.censys.com/docs/censys-query-language. The query is the only input: selected nodes are not used. To find the hosts that share a certificate or SSH key, search its fingerprint (host.services.cert.fingerprint_sha256 or host.services.ssh.server_host_key.fingerprint_sha256).',
                    ].join('\n'),
                },
                limit: {
                    type: 'integer',
                    title: 'Results per search',
                    description:
                        'Maximum results added per search. 1–100, default 25.',
                },
            },
        },
        io: {
            // Empty on purpose: this plugin reads only its own query. It used to also accept selected
            // certificates and SSH host keys and search for every host presenting them, which meant
            // two unrelated jobs behind one Run button and a result that depended on what happened to
            // be selected.
            consumes: [],
            produces: [
                { typepack: INFRA, category: 'infrastructure', name: 'ip_address' },
                { typepack: INFRA, category: 'infrastructure', name: 'certificate' },
                { typepack: INFRA, category: 'infrastructure', name: 'domain' },
            ],
        },
        scopes: { graph: GRAPH_SCOPES, network: NET_SCOPE, config: CONFIG },
        lifecycle: LIFECYCLE,
    },
    async run(ctx): Promise<RunResult> {
        const query = typeof ctx.params?.query === 'string' ? ctx.params.query.trim() : '';
        const counts = { searches: 0, hosts: 0, certificates: 0, domains: 0, misses: 0 };
        if (!query) return { summary: 'Enter a CenQL query', counts };
        const raw = Number(ctx.params?.limit);
        const limit = Number.isInteger(raw) && raw >= 1 ? Math.min(raw, 100) : 25;
        const capped: string[] = [];

        /** One page of results. Search is a paid feature, so a 403 ends the run rather than an item. */
        const search = async (q: string): Promise<CensysReply> => {
            try {
                return await censys(ctx, 'POST', '/search/query', { query: q, page_size: limit });
            } catch (e) {
                if (e instanceof CensysError && e.status === 403) {
                    throw new Error(`Censys search needs a paid account (Starter or higher) — ${e.message}`);
                }
                throw e;
            }
        };
        const hitsOf = (result: any): any[] => (Array.isArray(result?.hits) ? result.hits : []);

        ctx.progress?.set?.({ percent: 0, message: 'Running the query' });
        if (query) {
            let result: any;
            let res: SafeResponse;
            try {
                const reply = await search(query);
                result = reply.json?.result;
                res = reply.res;
            } catch (e) {
                if (e instanceof CensysError && (e.status === 400 || e.status === 422)) {
                    // The corrections are the three wrong guesses the 2026-10-07 transcripts made
                    // over and over; the query parameter's description has the rest.
                    throw new Error(
                        `Censys rejected the query — ${e.message}. Check every field against the CenQL notes in this plugin's query parameter: ` +
                            'full field paths start with host., cert. or web. (host.ip, not ip); a certificate fingerprint is host.services.cert.fingerprint_sha256, not …cert.parsed.fingerprint_sha256; ' +
                            'certificate names are host.services.cert.names or cert.names, not …parsed.names.',
                    );
                }
                throw e;
            }
            counts.searches++;
            // Each hit is kept as an excerpt on the node it became (analyst's decision, 2026-11-25):
            // the search is often the only answer there will be about that node, and the host marks
            // the part as cut from this page (its pointer), so it never
            // reads as an answer Censys gave about the node.
            const hits = hitsOf(result);
            for (let i = 0; i < hits.length; i++) {
                const h = hits[i];
                if (ctx.signal?.aborted) throw abortErr();
                let node: GraphNode | null = null;
                const ip = h?.host_v1?.resource?.ip;
                const cert = h?.certificate_v1?.resource;
                const hostname = h?.webproperty_v1?.resource?.hostname;
                if (typeof ip === 'string' && ip) {
                    node = await ctx.graph!.createNode!({ type: 'infrastructure.ip_address', data: { ip_address: ip } });
                    counts.hosts++;
                } else if (cert) {
                    const data = certData({ cert });
                    if (data) {
                        node = await ctx.graph!.createNode!({ type: 'infrastructure.certificate', data });
                        counts.certificates++;
                    }
                } else if (typeof hostname === 'string' && hostname) {
                    const ipName = isIp(hostname);
                    node = await ctx.graph!.createNode!({
                        type: ipName ? 'infrastructure.ip_address' : 'infrastructure.domain',
                        data: ipName ? { ip_address: hostname } : { domain_name: hostname.toLowerCase() },
                    });
                    if (ipName) counts.hosts++;
                    else counts.domains++;
                }
                if (node) await keepExcerpt(ctx, node.id, 'search', res, `/result/hits/${i}`);
            }
            const total = Number(result?.total_hits ?? 0);
            if (total > hits.length) {
                const orHint = /\bor\b/i.test(query)
                    ? '; OR query truncated — a broad term can drown out rare terms, so split into separate queries or pre-check counts with censys_aggregate'
                    : '';
                capped.push(`query ${hits.length} of ${total}${orHint}`);
            }
        }

        ctx.progress?.set?.({ percent: 100 });
        const added = [
            `${counts.hosts} IP(s)`,
            counts.certificates ? `${counts.certificates} certificate(s)` : '',
            counts.domains ? `${counts.domains} domain(s)` : '',
        ].filter(Boolean);
        const summary = `${counts.searches} search(es), ${added.join(', ')}${
            capped.length ? ` — capped: ${capped.join('; ')}` : ''
}`;
        return { summary, counts };
    },
});

// =============================================================================================
// 3. censys_aggregate — group-by counts without pulling host records
// =============================================================================================
export const censysAggregate = definePlugin({
    manifest: {
        identifier: 'run.vineyard.plugins.censys_aggregate',
        content_type: 'vineyard:plugin',
        name: 'Censys Aggregate',
        version: PLUGIN_VERSION,
        description:
            'Aggregates (group-by count) global Censys matches for one CenQL query on a target field without adding nodes to the graph. Use this to measure global rarity (population holder count) before attributing a shared pivot, or to pre-check an `or` list of candidate hashes/attributes with filter_by_query=true so high-volume stock values do not truncate rare hits in censys_search. Needs a paid Censys account (Starter or higher) and its organization ID; costs fewer credits than full search pages. Desktop only.',
        icon: 'bar-chart-3',
        platforms: PLATFORMS,
        params: {
            type: 'object',
            required: ['query', 'field'],
            properties: {
                query: {
                    type: 'string',
                    title: 'CenQL query',
                    description:
                        'A Censys Query Language (CenQL) filter expression (same Platform v3 syntax as censys_search, e.g. host.services.endpoints.http.body_hash_sha256="…" or host.services.port=2022 and host.services.protocol="FTP").',
                },
                field: {
                    type: 'string',
                    title: 'Group-by field',
                    description:
                        'The Censys field path to bucket and count by (e.g. host.services.endpoints.http.body_hash_sha256, host.autonomous_system.asn, host.services.port, host.services.cert.fingerprint_sha256, host.location.country).',
                },
                number_of_buckets: {
                    type: 'integer',
                    title: 'Max buckets',
                    description: 'Maximum value buckets to return (1–100, default 25).',
                },
                filter_by_query: {
                    type: 'boolean',
                    title: 'Filter buckets by query',
                    description:
                        'When true, restrict nested-field buckets strictly to values that matched the query (recommended when pre-checking an `or` list of candidate hashes or ports so unrelated services on matching hosts are not counted).',
                },
                count_by_level: {
                    type: 'string',
                    title: 'Count by level (optional)',
                    description:
                        'Optional nested document level to count per bucket (for example, host or service) when aggregating a nested field.',
                },
            },
        },
        io: {
            consumes: [],
            produces: [],
        },
        scopes: { network: NET_SCOPE, config: CONFIG },
        lifecycle: LIFECYCLE,
    },
    async run(ctx): Promise<RunResult> {
        const query = typeof ctx.params?.query === 'string' ? ctx.params.query.trim() : '';
        const field = typeof ctx.params?.field === 'string' ? ctx.params.field.trim() : '';
        const counts = { aggregations: 0, total: 0, buckets: 0, other: 0 };
        if (!query || !field) return { summary: 'Enter both a CenQL query and a group-by field', counts };

        const rawBuckets = Number(ctx.params?.number_of_buckets);
        const number_of_buckets = Number.isInteger(rawBuckets) && rawBuckets >= 1 ? Math.min(rawBuckets, 100) : 25;
        const body: Record<string, unknown> = { query, field, number_of_buckets };
        if (ctx.params?.filter_by_query === true) body.filter_by_query = true;
        const level = typeof ctx.params?.count_by_level === 'string' ? ctx.params.count_by_level.trim() : '';
        if (level) body.count_by_level = level;

        ctx.progress?.set?.({ percent: 0, message: `Aggregating by ${field}` });
        let reply: CensysReply;
        try {
            reply = await censys(ctx, 'POST', '/search/aggregate', body);
        } catch (e) {
            if (e instanceof CensysError && e.status === 403) {
                throw new Error(`Censys aggregate needs a paid account (Starter or higher) — ${e.message}`);
            }
            if (e instanceof CensysError && (e.status === 400 || e.status === 422)) {
                throw new Error(
                    `Censys rejected the aggregate request — ${e.message}. Check that both query and field use Platform v3 paths starting with host., cert. or web.`,
                );
            }
            throw e;
        }

        const res = reply.json?.result ?? reply.json ?? {};
        const rawList: any[] = Array.isArray(res?.buckets) ? res.buckets : [];
        const buckets = rawList
            .filter((b) => b && b.key !== undefined && b.key !== null)
            .map((b) => ({
                key: String(b.key),
                count: Number(b.count ?? 0),
            }));
        const other = Number(res?.other_count ?? res?.total_omitted ?? 0);
        const bucketSum = buckets.reduce((acc, b) => acc + (Number.isFinite(b.count) ? b.count : 0), 0);
        const rawTotal = res?.total_count ?? res?.total;
        const total = typeof rawTotal === 'number' && Number.isFinite(rawTotal) ? rawTotal : bucketSum + (Number.isFinite(other) ? other : 0);
        const dev = Number(res?.potential_deviation ?? 0);
        const moreThanTotal = res?.is_more_than_total_hits === true;

        counts.aggregations = 1;
        counts.total = total;
        counts.buckets = buckets.length;
        counts.other = Number.isFinite(other) ? other : 0;

        ctx.progress?.set?.({ percent: 100 });
        const meta = [
            `${buckets.length} bucket(s) on ${field}`,
            counts.other > 0 ? `+${counts.other} in other buckets` : '',
            Number.isFinite(dev) && dev > 0 ? `±${dev} est. dev` : '',
            moreThanTotal ? 'total lower-bound' : '',
        ].filter(Boolean);
        const preview = buckets
            .slice(0, 25)
            .map((b) => `${JSON.stringify(b.key.length > 80 ? `${b.key.slice(0, 79)}…` : b.key)}=${b.count}`);
        const omittedInSummary = buckets.length > 25 ? `, +${buckets.length - 25} more bucket(s)` : '';
        const summary = `total ${total} (${meta.join(', ')})${preview.length ? `: ${preview.join(', ')}${omittedInSummary}` : ''}`;
        return { summary, counts };
    },
});

// The pack's page in the marketplace drawer, in Markdown. Lines in an array rather than one template
// literal, because the Markdown is full of backticks.
const PAGE = [
    "For pivoting on what servers present to the internet, from Censys' own scan data: which TLS certificates and SSH host keys an IP presents, which other hosts match a CenQL search, and global group-by counts (aggregations) to check attribute rarity before attributing or batching.",
    '',
    "**Needs:** a Censys Personal Access Token, created at https://accounts.censys.io/settings/personal-access-tokens. Leave the organization ID empty to use a free account; set it to bill an organization's credits.",
    '',
    '**Cost:** per the Censys documentation as of 2026-09, a free account gets 100 credits a month and one request at a time; a search costs 5 credits per page of results (8 with regex), and aggregations count matches without pulling full host pages.',
    '',
    "**Who sees it:** Censys sees each IP looked up and each query run, under the analyst's account. The hosts under investigation are never contacted.",
    '',
    '**Read results with care:**',
    '',
    "- A certificate or SSH host key that many hosts present is usually a shared or default one (an appliance image, a hosting panel), not one operator's infrastructure.",
    "- Censys records one host key per SSH service, the one its scanner negotiated (often ECDSA). A server's RSA or Ed25519 key seen by another source will not match it.",
    '- A name a certificate lists may never have served that certificate, which is why the link is `names domain` and not `has certificate`.',
    '',
    '**Data and licences:** Censys data, under the Censys terms: https://censys.com/terms-of-service/',
    '',
    '**Source:** https://github.com/Vineyard-Intelligence/pluginpack-censys (Apache-2.0).',
].join('\n');

const pack: VineyardPluginPack & {
    author: { name: string; url: string };
    license: string;
    icon: string;
    platforms: PluginManifest['platforms'];
} = {
    identifier: 'run.vineyard.pluginpacks.censys',
    content_type: 'vineyard:pluginpack',
    name: 'Censys (under test)',
    version: PACK_VERSION,
    summary: `Censys lookups with your own token: certificates, SSH host keys and services an IP presents; CenQL searches; global group-by aggregations. Desktop only. ${RESEARCH_NOTE}`,
    description: PAGE,
    author: { name: 'VINEYARD', url: 'https://vineyard.run' },
    license: 'Apache-2.0',
    icon: 'scan-line',
    platforms: PLATFORMS,
    plugins: [censysHostLookup, censysSearch, censysAggregate],
};

export const censysPack = definePluginPack(pack);
export default censysPack;
