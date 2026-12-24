const { app, shell } = require('electron');

const crypto = require('crypto');
const fsOriginal = require('original-fs');
const { Readable } = require('stream');
const { pipeline } = require('stream/promises');

const i18next = require('i18next');

const { BAIDU_APP_KEY = '', BAIDU_SECRET_KEY = '', BAIDU_APP_NAME = 'GSM' } = require('../secret_config');
const { request, signInRequired, tokenStore, signInWait } = require('./shared');

// Baidu's token calls take the secret, which a desktop app cannot hide (as with Google's)
const client = { id: BAIDU_APP_KEY, secret: BAIDU_SECRET_KEY };

const SCOPE = 'basic,netdisk';
// Each app gets one folder, named as the app was registered (names are 12 characters at most); Baidu shows /apps as 我的应用数据
const FOLDER = `/apps/${BAIDU_APP_NAME}`;
const CHUNK = 4 * 1024 * 1024;  // fixed for free accounts
const MAX_CHUNKS = 1024;
const PAGE = 1000;
const RETRIES = 3;
// Device code polls: more than 5 s apart, and 5 s more after "slow down"
const POLL = { least: 5000, margin: 1000, slower: 5000 };

const endpoints = {
    oauth: 'https://openapi.baidu.com/oauth/2.0',
    api: 'https://pan.baidu.com/rest/2.0/xpan',
    locate: 'https://d.pcs.baidu.com/rest/2.0/pcs/file',
    web: 'https://pan.baidu.com/disk/main',
};

// A stand-in server for tests, never in a packaged app
if (!app.isPackaged && process.env.GSM_TEST_BAIDU) {
    const server = process.env.GSM_TEST_BAIDU;
    Object.assign(endpoints, { oauth: `${server}/oauth/2.0`, api: `${server}/rest/2.0/xpan`, locate: `${server}/rest/2.0/pcs/file`, web: `${server}/disk/main` });
    Object.assign(client, { id: 'test-key', secret: 'test-secret' });
    Object.assign(POLL, { least: 0, margin: 20, slower: 300 });
}

// Baidu's examples send it, and downloads require it
const AGENT = { 'User-Agent': 'pan.baidu.com' };
const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };

// errno values from Baidu's documentation; 111 is also "another task is running"
const EXPIRED = [-6, 111, 20016, 31045];
const REVOKED = [20017];
const BUSY = [31034, 20012];
const NOT_FOUND = [-9, -3, 31066];
const EXISTS = [-8, 31061];
const USER_LIMIT = 20011;

const store = tokenStore('cloud_baidu.dat');
const pathOf = (key) => `${FOLDER}/${key}`;
const md5 = (data) => crypto.createHash('md5').update(data).digest('hex');
// Baidu's own hash of the content: not its MD5, but it changes with it
const versionOf = (entry) => entry.md5 || `${entry.fs_id}-${entry.server_mtime || entry.mtime}-${entry.size}`;

// A wait that ends early when the signal aborts
const pause = (ms, signal) => new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    if (signal) {
        signal.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(signal.reason);
        }, { once: true });
    }
});

// ======================================================================
// Sign-in
// ======================================================================
// Errors come as { error, error_description }
async function oauth(route, parameters, signal) {
    const response = await request(`${endpoints.oauth}/${route}?${new URLSearchParams(parameters)}`, { headers: AGENT, signal });
    const body = await response.json().catch(() => ({}));
    return { ok: response.ok && !body.error, body, status: response.status };
}

const failure = ({ body, status }) => new Error(String(body.error_description || body.error || `Baidu sign-in failed (${status})`));
const tokensFrom = (body) => ({ refresh: body.refresh_token, access: body.access_token, expires: Date.now() + (Number(body.expires_in) || 0) * 1000 });

// Baidu refuses localhost redirects, so the user approves a device code in the browser instead
async function signIn(showCode) {
    const started = await oauth('device/code', { response_type: 'device_code', client_id: client.id, scope: SCOPE });
    if (!started.ok) throw failure(started);
    const { device_code: deviceCode, user_code: userCode, verification_url: verification, expires_in: life, interval } = started.body;

    return signInWait(async (signal) => {
        showCode(userCode);
        // With the code filled in, as in the QR code Baidu describes
        const page = new URL(verification);
        page.searchParams.set('code', userCode);
        shell.openExternal(page.toString());

        const until = Date.now() + (Number(life) || 300) * 1000;
        let wait = Math.max((Number(interval) || 0) * 1000, POLL.least) + POLL.margin;
        while (Date.now() + wait < until) {
            await pause(wait, signal);
            // A lost poll is tried again
            const polled = await oauth('token', { grant_type: 'device_token', code: deviceCode, client_id: client.id, client_secret: client.secret }, signal)
                .catch((error) => {
                    if (signal.aborted) throw error;
                    return null;
                });
            if (!polled) continue;
            if (polled.ok && polled.body.access_token) return { ...tokensFrom(polled.body), scope: SCOPE };

            const { error } = polled.body;
            if (error === 'authorization_pending') continue;
            if (error === 'slow_down') {
                wait += POLL.slower;
                continue;
            }
            if (error === 'authorization_declined') throw new Error(i18next.t('cloud.access_not_allowed', { storage: i18next.t('cloud.storage_baidu') }));
            if (error === 'expired_token' || error === 'invalid_grant') break;
            throw failure(polled);
        }
        throw new Error(i18next.t('cloud.sign_in_timeout'));
    });
}

// ======================================================================
// The connector
// ======================================================================
module.exports = function baiduConnector() {
    let tokens = store.load();
    const ids = new Map();  // key -> fs_id, which downloads go by

    // One renewal at a time: a refresh token works once, and a failed renewal ends it too
    let renewing = null;
    async function renew() {
        const renewed = await oauth('token', { grant_type: 'refresh_token', refresh_token: tokens.refresh, client_id: client.id, client_secret: client.secret });
        if (!renewed.ok) {
            if (['invalid_grant', 'expired_token', 'invalid_request'].includes(renewed.body.error)) throw signInRequired();
            throw failure(renewed);
        }
        if (!tokens) return;  // disconnected meanwhile
        tokens = { ...tokens, ...tokensFrom(renewed.body) };
        store.save(tokens);
    }

    async function accessToken() {
        // A sign-in made for other permissions
        if (tokens && tokens.scope !== SCOPE) throw signInRequired();
        if (tokens && tokens.refresh && (!tokens.access || Date.now() > tokens.expires - 60000)) {
            renewing = renewing || renew().finally(() => { renewing = null; });
            await renewing;
        }
        if (!tokens || !tokens.refresh) throw signInRequired();
        return tokens.access;
    }

    // Errors come as an errno in the answer. Retries dropped connections, server errors and "too busy";
    // an expired access token is renewed once.
    async function call(method, { url = `${endpoints.api}/file`, query = {}, form, body, headers, signal } = {}) {
        let renewed = false;
        for (let attempt = 0; ; attempt++) {
            if (signal) signal.throwIfAborted();
            const used = await accessToken();
            let status = 0, answer = null;
            try {
                const response = await request(`${url}?${new URLSearchParams({ method, ...query, access_token: used })}`, {
                    method: form || body ? 'POST' : 'GET',
                    headers: { ...AGENT, ...(form && FORM), ...headers },
                    body: form ? new URLSearchParams(form).toString() : body,
                    signal,
                });
                status = response.status;
                answer = await response.json().catch(() => null);
            } catch (error) {
                if ((signal && signal.aborted) || attempt >= RETRIES) throw error;
                await pause(1000 * 2 ** attempt, signal);
                continue;
            }

            const errno = answer ? Number(answer.errno || answer.error_code || 0) : null;
            if (status < 400 && errno === 0) return answer;
            const said = answer && (answer.errmsg || answer.error_msg || answer.show_msg);
            const words = `${errno === null ? `HTTP ${status}` : errno}${said ? `: ${said}` : ''}`;

            if (EXPIRED.includes(errno) && !renewed) {
                renewed = true;
                if (tokens && tokens.access === used) tokens.access = null;
                continue;
            }
            if ((errno === 111 || BUSY.includes(errno) || status === 429 || status >= 500) && attempt < RETRIES) {
                await pause(1000 * 2 ** attempt, signal);
                continue;
            }
            if (errno === 111 || BUSY.includes(errno)) throw new Error(i18next.t('cloud.baidu_busy', { answer: words }));
            if (EXPIRED.includes(errno) || REVOKED.includes(errno)) throw signInRequired();
            if (errno === USER_LIMIT) throw new Error(i18next.t('cloud.baidu_user_limit'));
            throw Object.assign(new Error(`Baidu answered ${words}`), { errno, answer });
        }
    }

    function listed(entry) {
        const key = String(entry.path).slice(FOLDER.length + 1);
        if (Number(entry.isdir)) return { key, folder: true };
        ids.set(key, entry.fs_id);
        return { key, size: Number(entry.size) || 0, modified: (Number(entry.server_mtime) || 0) * 1000, version: versionOf(entry) };
    }

    // The whole folder, a thousand entries a call
    async function list() {
        const found = [];
        ids.clear();
        for (let start = 0; ;) {
            let page;
            try {
                page = await call('listall', { url: `${endpoints.api}/multimedia`, query: { path: FOLDER, recursion: 1, start, limit: PAGE } });
            } catch (error) {
                if (NOT_FOUND.includes(error.errno)) return [];  // made with the first upload
                throw error;
            }
            for (const entry of page.list || []) {
                if (String(entry.path).startsWith(`${FOLDER}/`)) found.push(listed(entry));
            }
            if (!Number(page.has_more)) return found;
            const next = Number(page.cursor);
            if (!(next > start)) throw new Error('Baidu Netdisk listed the same page twice');
            start = next;
        }
    }

    // From the last listing, else looked up in the file's folder
    async function idOf(key) {
        if (ids.has(key)) return ids.get(key);
        const target = pathOf(key);
        const dir = target.slice(0, target.lastIndexOf('/'));
        for (let start = 0; ; start += PAGE) {
            const entries = (await call('list', { query: { dir, start, limit: PAGE } })).list || [];
            const match = entries.find(entry => entry.path === target && !Number(entry.isdir));
            if (match) {
                ids.set(key, match.fs_id);
                return match.fs_id;
            }
            if (entries.length < PAGE) throw new Error(`${key} is not a file in Baidu Netdisk`);
        }
    }

    // A download address for the file, which takes the token and the User-Agent and redirects to the content
    async function content(key, signal) {
        const { list: found = [] } = await call('filemetas', { url: `${endpoints.api}/multimedia`, query: { fsids: JSON.stringify([await idOf(key)]), dlink: 1 }, signal });
        if (!found[0] || !found[0].dlink) throw new Error(`${key} is not a file in Baidu Netdisk`);
        const address = new URL(found[0].dlink);
        address.searchParams.set('access_token', await accessToken());
        const response = await request(address.toString(), { headers: AGENT, signal });
        if (!response.ok) {
            const answer = await response.json().catch(() => null);
            throw new Error(`Baidu answered ${(answer && (answer.errno || answer.error_code)) || `HTTP ${response.status}`} to a download`);
        }
        return response;
    }

    // Folders on the way, where Baidu does not make them along with the file
    async function intoFolders(key, send) {
        try {
            return await send();
        } catch (error) {
            if (!NOT_FOUND.includes(error.errno)) throw error;
        }
        const parts = key.split('/').slice(0, -1);
        for (let depth = 0; depth <= parts.length; depth++) {
            await call('create', { form: { path: [FOLDER, ...parts.slice(0, depth)].join('/'), size: 0, isdir: 1, rtype: 0 } }).catch((error) => {
                if (!EXISTS.includes(error.errno)) throw error;
            });
        }
        return send();
    }

    // Asked for each upload, as Baidu says not to keep one
    async function uploadHost(target, uploadId, signal) {
        const answer = await call('locateupload', { url: endpoints.locate, query: { appid: 250528, path: target, uploadid: uploadId, upload_version: '2.0' }, signal });
        const named = [...(answer.servers || []), ...(answer.bak_servers || [])].map(entry => String(entry.server || '')).find(Boolean);
        const { protocol, host } = new URL(endpoints.locate);
        return `${protocol}//${named ? named.replace(/^\w+:\/\//, '').replace(/\/+$/, '') : host}`;
    }

    async function sendPart({ host, target, uploadId, part, data, signal }) {
        const boundary = `gsm-${crypto.randomBytes(12).toString('hex')}`;
        const answer = await call('upload', {
            url: `${host}/rest/2.0/pcs/superfile2`,
            query: { type: 'tmpfile', path: target, uploadid: uploadId, partseq: part },
            headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
            body: Buffer.concat([
                Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="part"\r\nContent-Type: application/octet-stream\r\n\r\n`),
                data,
                Buffer.from(`\r\n--${boundary}--\r\n`),
            ]),
            signal,
        });
        if (answer.md5 && answer.md5 !== md5(data)) throw new Error('A piece of the file arrived damaged at Baidu Netdisk');
    }

    // Announced with every piece's MD5, sent piece by piece, then put together; the file appears once complete
    async function put(key, size, read, onProgress = () => { }, signal) {
        // 4 MB pieces, larger where that would take too many (members only)
        const piece = size <= CHUNK * MAX_CHUNKS ? CHUNK : (tokens && tokens.vip >= 2 ? 32 : 16) * 1024 * 1024;
        const span = (part) => [part * piece, Math.min(piece, size - part * piece)];
        const blocks = [];
        for (let part = 0; part < Math.max(1, Math.ceil(size / piece)); part++) {
            if (signal) signal.throwIfAborted();
            blocks.push(md5(await read(...span(part))));
        }

        const target = pathOf(key);
        const blockList = JSON.stringify(blocks);
        // rtype 3 replaces a file already there
        const started = await intoFolders(key, () => call('precreate', { form: { path: target, size, isdir: 0, autoinit: 1, rtype: 3, block_list: blockList }, signal }));
        // Baidu already holding the content makes the file at once
        let made = Number(started.return_type) === 2 && started.info;
        if (made) {
            onProgress(size);
        } else {
            const wanted = (started.block_list || []).length ? started.block_list.map(Number) : blocks.map((block, part) => part);
            const host = await uploadHost(target, started.uploadid, signal);
            let skipped = size;
            for (const part of wanted) {
                const [offset, length] = span(part);
                await sendPart({ host, target, uploadId: started.uploadid, part, data: await read(offset, length), signal });
                skipped -= length;
                onProgress(length);
            }
            if (skipped > 0) onProgress(skipped);
            made = await intoFolders(key, () => call('create', { form: { path: target, size, isdir: 0, rtype: 3, uploadid: started.uploadid, block_list: blockList }, signal }));
        }
        if (made.fs_id) ids.set(key, made.fs_id);
        return { version: versionOf(made) };
    }

    return {
        // Only an interactive check opens the browser. showCode: the code to show while Baidu waits for approval.
        async check({ interactive = false, showCode = () => { } } = {}) {
            if (!client.id || !client.secret) throw new Error(i18next.t('cloud.storage_unavailable', { storage: i18next.t('cloud.storage_baidu') }));

            if (!tokens || !tokens.refresh) {
                if (!interactive) throw signInRequired();
                tokens = await signIn(showCode);
                store.save(tokens);
            }
            const user = await call('uinfo', { url: `${endpoints.api}/nas` });
            tokens = { ...tokens, account: user.netdisk_name || user.baidu_name || '', vip: Number(user.vip_type) || 0 };
            store.save(tokens);
            return { account: tokens.account };
        },

        // The folder is fixed, so there is no Change Folder
        where() {
            return tokens ? { name: BAIDU_APP_NAME, parents: ['我的应用数据'], url: `${endpoints.web}#/index?category=all&path=${encodeURIComponent(FOLDER)}` } : null;
        },

        // No revoke call: the user can remove the app in Baidu's settings
        async disconnect() {
            tokens = null;
            ids.clear();
            await store.clear();
        },

        list,

        async read(key) {
            return Buffer.from(await (await content(key)).arrayBuffer());
        },

        write(key, data) {
            const buffer = Buffer.from(data);
            return put(key, buffer.length, async (offset, length) => buffer.subarray(offset, offset + length));
        },

        async upload(key, filePath, onProgress, signal) {
            const file = await fsOriginal.promises.open(filePath, 'r');
            try {
                const { size } = await file.stat();
                return await put(key, size, async (offset, length) => {
                    const piece = Buffer.alloc(length);
                    await file.read(piece, 0, length, offset);
                    return piece;
                }, onProgress, signal);
            } finally {
                await file.close();
            }
        },

        async download(key, filePath, onProgress = () => { }, signal) {
            const response = await content(key, signal);
            await pipeline(
                Readable.fromWeb(response.body),
                async function* (source) {
                    for await (const chunk of source) {
                        onProgress(chunk.length);
                        yield chunk;
                    }
                },
                fsOriginal.createWriteStream(filePath),
                { signal });
        },

        // To the recycle bin, folders with their contents
        async remove(key) {
            try {
                await call('filemanager', { query: { opera: 'delete' }, form: { async: 0, filelist: JSON.stringify([pathOf(key)]) } });
            } catch (error) {
                // Already gone, reported for the call or for the one item
                const items = (error.answer && error.answer.info) || [];
                if (!NOT_FOUND.includes(error.errno) && !(items.length && items.every(item => NOT_FOUND.includes(Number(item.errno))))) throw error;
            }
            for (const known of [...ids.keys()]) {
                if (known === key || known.startsWith(`${key}/`)) ids.delete(known);
            }
        },
    };
};
