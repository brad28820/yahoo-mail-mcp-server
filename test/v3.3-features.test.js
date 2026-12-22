import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import {
    YahooMailMCPServer,
    parseListUnsubscribeHeaders,
    isBlockedIp,
    validateUnsubscribeUrl,
    postOneClickUnsubscribe,
    extractLinksFromEmail,
    parseAuthenticationResults,
    normalizeSubjectForThread,
    extractSenderAddress
} from '../server.js';

/**
 * Helper: Build a minimal valid single-page PDF buffer containing `text`.
 */
function buildMinimalPdfBuffer(text) {
    const escaped = String(text || '').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
    const contentStream = `BT\n/F1 12 Tf\n72 720 Td\n(${escaped}) Tj\nET\n`;
    const objects = [
        '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
        '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
        `4 0 obj\n<< /Length ${Buffer.byteLength(contentStream, 'utf8')} >>\nstream\n${contentStream}endstream\nendobj\n`,
        '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n'
    ];
    let body = '%PDF-1.4\n' + ('%' + 'A'.repeat(99) + '\n').repeat(60);
    const offsets = [0];
    for (const obj of objects) {
        offsets.push(Buffer.byteLength(body, 'utf8'));
        body += obj;
    }
    const xrefOffset = Buffer.byteLength(body, 'utf8');
    body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i < offsets.length; i++) {
        body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    return Buffer.from(body, 'utf8');
}

/**
 * Helper: Create a mock IMAP connection that returns raw headers or messages by folder.
 */
function makeHeaderMockImap(headerTextByUid) {
    return {
        openBox: (folder, ro, cb) => process.nextTick(() => cb(null, { messages: { total: Object.keys(headerTextByUid).length } })),
        fetch: (uids) => {
            const emitter = new EventEmitter();
            process.nextTick(() => {
                for (const uid of uids) {
                    const raw = headerTextByUid[uid];
                    if (raw === undefined) continue;
                    const msg = new EventEmitter();
                    emitter.emit('message', msg, uid);
                    const s = new PassThrough();
                    msg.emit('body', s, {});
                    s.end(Buffer.from(raw, 'utf8'));
                    msg.emit('attributes', { uid, flags: [], size: Buffer.byteLength(raw) });
                    msg.emit('end');
                }
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    };
}

test('RFC 8058 List-Unsubscribe header parsing handles one-click, mailto-only, and missing headers', async () => {
    const oneClick = parseListUnsubscribeHeaders(
        '<mailto:unsub@news.example.com?subject=unsub>, <https://news.example.com/unsub?token=abc>',
        'List-Unsubscribe=One-Click'
    );
    assert.equal(oneClick.supportsOneClick, true);
    assert.equal(oneClick.httpsUrl, 'https://news.example.com/unsub?token=abc');
    assert.equal(oneClick.mailto, 'mailto:unsub@news.example.com?subject=unsub');

    const noPost = parseListUnsubscribeHeaders(
        '<https://news.example.com/unsub?token=abc>',
        ''
    );
    assert.equal(noPost.supportsOneClick, false);
    assert.equal(noPost.httpsUrl, 'https://news.example.com/unsub?token=abc');

    const mailtoOnly = parseListUnsubscribeHeaders(
        '<mailto:unsub@news.example.com>',
        'List-Unsubscribe=One-Click'
    );
    assert.equal(mailtoOnly.supportsOneClick, false);
    assert.equal(mailtoOnly.httpsUrl, null);
    assert.equal(mailtoOnly.mailto, 'mailto:unsub@news.example.com');

    const httpOnly = parseListUnsubscribeHeaders(
        '<http://insecure.example.com/unsub>',
        'List-Unsubscribe=One-Click'
    );
    assert.equal(httpOnly.supportsOneClick, false);
    assert.equal(httpOnly.httpsUrl, null);

    // Via getUnsubscribeInfo MCP method
    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => makeHeaderMockImap({
        801: [
            'List-Unsubscribe: <mailto:leave@promo.example.com>, <https://promo.example.com/u/1>',
            'List-Unsubscribe-Post: List-Unsubscribe=One-Click',
            ''
        ].join('\r\n')
    });

    const res = await server.getUnsubscribeInfo(801, 'INBOX');
    const data = JSON.parse(res.content[0].text);
    assert.equal(data.supportsOneClick, true);
    assert.equal(data.httpsUrl, 'https://promo.example.com/u/1');
    assert.equal(data.mailto, 'mailto:leave@promo.example.com');
});

test('SSRF protection blocks IPv4/IPv6 private, loopback, link-local, CGNAT, multicast, non-HTTPS, and malicious redirects', async () => {
    const blockedIps = [
        '127.0.0.1', '127.255.255.254',
        '10.0.0.1', '10.255.255.255',
        '172.16.0.1', '172.31.255.254',
        '192.168.0.1', '192.168.1.50',
        '169.254.169.254',
        '100.64.0.1', '100.127.255.254',
        '0.0.0.0', '224.0.0.1', '255.255.255.255',
        '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1',
        '::ffff:127.0.0.1', '::ffff:10.0.0.5', '::ffff:169.254.169.254',
        'not-an-ip'
    ];
    for (const ip of blockedIps) {
        assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
    }

    const publicIps = ['93.184.216.34', '1.1.1.1', '172.32.0.1', '100.128.0.1', '2606:2800:220:1:248:1893:25c8:1946'];
    for (const ip of publicIps) {
        assert.equal(isBlockedIp(ip), false, `Expected public IP ${ip} to be allowed`);
    }

    // Non-HTTPS rejected
    await assert.rejects(() => validateUnsubscribeUrl('http://example.com/unsub'), /only https:\/\//i);
    await assert.rejects(() => validateUnsubscribeUrl('file:///etc/passwd'), /only https:\/\//i);
    await assert.rejects(() => validateUnsubscribeUrl('https://localhost/unsub'), /local\/internal/i);
    await assert.rejects(() => validateUnsubscribeUrl('https://user:pass@example.com/unsub'), /credentials/i);
    await assert.rejects(() => validateUnsubscribeUrl('https://169.254.169.254/latest/meta-data'), /private or restricted/i);
    await assert.rejects(() => validateUnsubscribeUrl('https://[::1]/unsub'), /private or restricted/i);

    // DNS resolving to private IP rejected
    await assert.rejects(
        () => validateUnsubscribeUrl('https://evil.example.com/unsub', async () => [{ address: '127.0.0.1', family: 4 }]),
        /restricted IP/i
    );

    // Redirect to private IP blocked
    const fakeRedirectRequest = (opts, cb) => {
        const req = new EventEmitter();
        req.write = () => {};
        req.end = () => {
            const res = new EventEmitter();
            res.statusCode = 302;
            res.headers = { location: 'https://169.254.169.254/latest/meta-data/' };
            res.resume = () => {};
            cb(res);
            process.nextTick(() => res.emit('end'));
        };
        req.destroy = () => {};
        return req;
    };

    await assert.rejects(
        () => postOneClickUnsubscribe('https://legit.example.com/unsub', {
            lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
            requestFn: fakeRedirectRequest
        }),
        /private or restricted/i
    );

    // Redirect to http:// blocked
    const fakeHttpDowngrade = (opts, cb) => {
        const req = new EventEmitter();
        req.write = () => {};
        req.end = () => {
            const res = new EventEmitter();
            res.statusCode = 307;
            res.headers = { location: 'http://legit.example.com/unsub' };
            res.resume = () => {};
            cb(res);
            process.nextTick(() => res.emit('end'));
        };
        req.destroy = () => {};
        return req;
    };

    await assert.rejects(
        () => postOneClickUnsubscribe('https://legit.example.com/unsub', {
            lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
            requestFn: fakeHttpDowngrade
        }),
        /only https:\/\//i
    );
});

test('unsubscribeEmail sends RFC 8058 POST with List-Unsubscribe=One-Click, supports dryRun, and refuses non-one-click emails', async () => {
    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => makeHeaderMockImap({
        810: [
            'List-Unsubscribe: <https://mailer.example.com/unsub?id=99>, <mailto:u@mailer.example.com>',
            'List-Unsubscribe-Post: List-Unsubscribe=One-Click',
            ''
        ].join('\r\n'),
        811: [
            'List-Unsubscribe: <https://mailer.example.com/manual>, <mailto:u@mailer.example.com>',
            ''
        ].join('\r\n')
    });

    const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
    let capturedReq = null;
    const fakeRequest = (opts, cb) => {
        const chunks = [];
        const req = new EventEmitter();
        req.write = (data) => chunks.push(String(data));
        req.end = () => {
            capturedReq = { opts, body: chunks.join('') };
            const res = new EventEmitter();
            res.statusCode = 200;
            res.headers = {};
            res.resume = () => {};
            cb(res);
            process.nextTick(() => res.emit('end'));
        };
        req.destroy = () => {};
        return req;
    };

    // 1. dryRun does not send HTTP POST
    const dryRes = await server.unsubscribeEmail(810, 'INBOX', true, { lookupFn: publicLookup, requestFn: fakeRequest });
    const dryData = JSON.parse(dryRes.content[0].text);
    assert.equal(dryData.dryRun, true);
    assert.equal(dryData.unsubscribed, false);
    assert.equal(dryData.body, 'List-Unsubscribe=One-Click');
    assert.equal(capturedReq, null);

    // 2. Real one-click POST
    const liveRes = await server.unsubscribeEmail(810, 'INBOX', false, { lookupFn: publicLookup, requestFn: fakeRequest });
    const liveData = JSON.parse(liveRes.content[0].text);
    assert.equal(liveData.unsubscribed, true);
    assert.equal(liveData.statusCode, 200);
    assert.equal(capturedReq.opts.method, 'POST');
    assert.equal(capturedReq.opts.headers['Content-Type'], 'application/x-www-form-urlencoded');
    assert.equal(capturedReq.body, 'List-Unsubscribe=One-Click');

    // 3. Non-one-click email returns manual info without sending any request
    capturedReq = null;
    const manualRes = await server.unsubscribeEmail(811, 'INBOX', false, { lookupFn: publicLookup, requestFn: fakeRequest });
    const manualData = JSON.parse(manualRes.content[0].text);
    assert.equal(manualData.unsubscribed, false);
    assert.equal(manualData.manualHttpsUrl, 'https://mailer.example.com/manual');
    assert.equal(manualData.mailto, 'mailto:u@mailer.example.com');
    assert.equal(capturedReq, null);
});

test('read_email includeLinks, includeHtml, includeHeaders and get_email_headers parse SPF/DKIM/DMARC accurately', async () => {
    const authParsed = parseAuthenticationResults(
        'mta123.mail.yahoo.com; dkim=pass header.d=bank.example.com; spf=softfail smtp.mailfrom=spoof.test; dmarc=fail action=none'
    );
    assert.equal(authParsed.dkim, 'pass');
    assert.equal(authParsed.spf, 'softfail');
    assert.equal(authParsed.dmarc, 'fail');
    assert.match(authParsed.raw, /mta123\.mail\.yahoo\.com/);

    const boundary = '----=_RichRead_001';
    const rawEmail = [
        'Return-Path: <bounces@bank.example.com>',
        'Authentication-Results: mta.yahoo.com; spf=pass smtp.mailfrom=bank.example.com; dkim=pass header.d=bank.example.com; dmarc=pass',
        'From: Bank Alerts <alerts@bank.example.com>',
        'Reply-To: support@bank.example.com',
        'To: brad@yahoo.com',
        'Subject: Statement Notice',
        'Date: Tue, 22 Dec 2026 10:00:00 -0800',
        'Message-ID: <stmt-100@bank.example.com>',
        'In-Reply-To: <stmt-099@bank.example.com>',
        'References: <stmt-098@bank.example.com> <stmt-099@bank.example.com>',
        'List-Unsubscribe: <https://bank.example.com/unsub>',
        'List-Unsubscribe-Post: List-Unsubscribe=One-Click',
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        '',
        'Your monthly statement is ready to view in your account.',
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        '',
        '<html><body><p>Hello!</p><a href="https://bank.example.com/stmt?id=1&amp;ref=2">View Statement</a><a href="https://bank.example.com/stmt?id=1&amp;ref=2">Duplicate</a></body></html>',
        `--${boundary}--`,
        ''
    ].join('\r\n');

    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        fetch: (uids, opts) => {
            const emitter = new EventEmitter();
            process.nextTick(() => {
                const msg = new EventEmitter();
                emitter.emit('message', msg, 1);
                if (opts.bodies !== undefined) {
                    const s = new PassThrough();
                    msg.emit('body', s, { which: opts.bodies });
                    const payload = opts.bodies === 'HEADER' ? rawEmail.split('\r\n\r\n')[0] + '\r\n\r\n' : rawEmail;
                    s.end(Buffer.from(payload, 'utf8'));
                }
                msg.emit('attributes', { uid: 901, flags: ['\\Seen'], size: Buffer.byteLength(rawEmail), struct: [] });
                msg.emit('end');
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    });

    const readRes = await server.readEmails([901], 'INBOX', {
        includeLinks: true,
        includeHtml: true,
        includeHeaders: true
    });
    const text = readRes.content[0].text;
    assert.match(text, /--- Headers ---/);
    assert.match(text, /"spf":"pass"/);
    assert.match(text, /"dkim":"pass"/);
    assert.match(text, /"dmarc":"pass"/);
    assert.match(text, /--- Links \(1\) ---/);
    assert.match(text, /"url":"https:\/\/bank\.example\.com\/stmt\?id=1&ref=2"/);
    assert.match(text, /"domain":"bank\.example\.com"/);
    assert.match(text, /--- HTML ---/);
    assert.match(text, /<html><body><p>Hello!<\/p>/);

    // Dedicated get_email_headers tool
    const hdrRes = await server.getEmailHeaders(901, 'INBOX');
    const hdr = JSON.parse(hdrRes.content[0].text);
    assert.equal(hdr.messageId, '<stmt-100@bank.example.com>');
    assert.equal(hdr.inReplyTo, '<stmt-099@bank.example.com>');
    assert.deepEqual(hdr.references, ['<stmt-098@bank.example.com>', '<stmt-099@bank.example.com>']);
    assert.equal(hdr.returnPath, '<bounces@bank.example.com>');
    assert.equal(hdr.replyTo, 'support@bank.example.com');
    assert.equal(hdr.authenticationResults.spf, 'pass');
    assert.equal(hdr.authenticationResults.dkim, 'pass');
    assert.equal(hdr.authenticationResults.dmarc, 'pass');
    assert.equal(hdr.listUnsubscribe, '<https://bank.example.com/unsub>');
    assert.equal(hdr.listUnsubscribePost, 'List-Unsubscribe=One-Click');

    // Plain-text fallback link extraction
    const plainLinks = extractLinksFromEmail('', 'Visit https://example.org/docs. Also http://test.example.org/a');
    assert.equal(plainLinks.length, 2);
    assert.equal(plainLinks[0].url, 'https://example.org/docs');
});

test('readAttachmentText extracts CSV and PDF text in-server and rejects unsupported binaries', async () => {
    const server = new YahooMailMCPServer();
    const pdfBuf = buildMinimalPdfBuffer('CareCredit Statement Balance $412.50 Due 01/20/2027');

    // 1. CSV attachment
    server.fetchAttachmentPayload = async () => ({
        uid: 910,
        folder: 'INBOX',
        partId: '2',
        filename: 'charges.csv',
        contentType: 'text/csv',
        size: 32,
        content: Buffer.from('date,amount\n2026-12-20,42.50\n', 'utf8')
    });
    const csvRes = await server.readAttachmentText({ uid: 910, filename: 'charges.csv' });
    const csvData = JSON.parse(csvRes.content[0].text);
    assert.equal(csvData.kind, 'text');
    assert.match(csvData.text, /2026-12-20,42\.50/);

    // 2. Real PDF attachment
    server.fetchAttachmentPayload = async () => ({
        uid: 911,
        folder: 'INBOX',
        partId: '2',
        filename: 'statement.pdf',
        contentType: 'application/pdf',
        size: pdfBuf.length,
        content: pdfBuf
    });
    const pdfRes = await server.readAttachmentText({ uid: 911, partId: '2' });
    const pdfData = JSON.parse(pdfRes.content[0].text);
    assert.equal(pdfData.kind, 'pdf');
    assert.equal(pdfData.pageCount, 1);
    assert.match(pdfData.text, /CareCredit Statement Balance \$412\.50/);

    // 3. Unsupported binary attachment returns clear error
    server.fetchAttachmentPayload = async () => ({
        uid: 912,
        folder: 'INBOX',
        partId: '3',
        filename: 'photo.png',
        contentType: 'image/png',
        size: 512,
        content: Buffer.from([0x89, 0x50, 0x4e, 0x47])
    });
    await assert.rejects(
        () => server.readAttachmentText({ uid: 912, filename: 'photo.png' }),
        /Unsupported binary attachment/i
    );
});

test('getThread reconstructs threads chronologically across folders via headers and falls back to normalized subject', async () => {
    assert.equal(normalizeSubjectForThread('Re: Fwd: Re[2]: Kitchen Remodel Quote'), 'kitchen remodel quote');

    const folderData = {
        INBOX: {
            101: [
                'From: Alice <alice@example.com>',
                'To: brad@yahoo.com',
                'Subject: Kitchen Remodel Quote',
                'Date: Mon, 21 Dec 2026 09:00:00 +0000',
                'Message-ID: <m1@example.com>',
                ''
            ].join('\r\n'),
            103: [
                'From: Alice <alice@example.com>',
                'To: brad@yahoo.com',
                'Subject: Re: Kitchen Remodel Quote',
                'Date: Mon, 21 Dec 2026 11:00:00 +0000',
                'Message-ID: <m3@example.com>',
                'In-Reply-To: <m2@yahoo.com>',
                'References: <m1@example.com> <m2@yahoo.com>',
                ''
            ].join('\r\n')
        },
        Sent: {
            202: [
                'From: Brad <brad@yahoo.com>',
                'To: alice@example.com',
                'Subject: Re: Kitchen Remodel Quote',
                'Date: Mon, 21 Dec 2026 10:00:00 +0000',
                'Message-ID: <m2@yahoo.com>',
                'In-Reply-To: <m1@example.com>',
                'References: <m1@example.com>',
                ''
            ].join('\r\n')
        }
    };

    const server = new YahooMailMCPServer();
    let currentFolder = 'INBOX';
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => {
            if (!folderData[f]) {
                process.nextTick(() => cb(new Error(`Folder ${f} not found`)));
                return;
            }
            currentFolder = f;
            process.nextTick(() => cb(null, {}));
        },
        search: (criteria, cb) => {
            const uids = Object.keys(folderData[currentFolder] || {}).map(Number);
            process.nextTick(() => cb(null, uids));
        },
        fetch: (uids) => {
            const emitter = new EventEmitter();
            const map = folderData[currentFolder] || {};
            process.nextTick(() => {
                for (const u of uids) {
                    if (!map[u]) continue;
                    const msg = new EventEmitter();
                    emitter.emit('message', msg, u);
                    const s = new PassThrough();
                    msg.emit('body', s, {});
                    s.end(Buffer.from(map[u], 'utf8'));
                    msg.emit('attributes', { uid: u, flags: [], size: map[u].length });
                    msg.emit('end');
                }
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    });

    const threadRes = await server.getThread(103, { folder: 'INBOX', folders: ['INBOX', 'Archive', 'Sent'] });
    const thread = JSON.parse(threadRes.content[0].text);
    assert.equal(thread.matchStrategy, 'headers');
    assert.equal(thread.count, 3);
    assert.deepEqual(
        thread.messages.map(m => `${m.folder}:${m.uid}`),
        ['INBOX:101', 'Sent:202', 'INBOX:103']
    );
});

test('searchEmails supports readOnly and hasAttachments filters; searchAllFolders tags folder and skips missing folders', async () => {
    const capturedCriteria = [];
    const mailboxes = {
        INBOX: [
            { uid: 10, date: 'Tue, 22 Dec 2026 12:00:00 +0000', subject: 'With PDF', struct: [{ type: 'application', subtype: 'pdf', disposition: { type: 'attachment', params: { filename: 'a.pdf' } }, partID: '2' }] },
            { uid: 11, date: 'Tue, 22 Dec 2026 13:00:00 +0000', subject: 'No Att', struct: [{ type: 'text', subtype: 'plain', partID: '1' }] }
        ],
        Sent: [
            { uid: 20, date: 'Tue, 22 Dec 2026 14:00:00 +0000', subject: 'Sent PDF', struct: [{ type: 'application', subtype: 'pdf', disposition: { type: 'attachment', params: { filename: 'b.pdf' } }, partID: '2' }] }
        ]
    };

    let currentFolder = 'INBOX';
    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => {
            if (!mailboxes[f]) {
                process.nextTick(() => cb(new Error('No such mailbox')));
                return;
            }
            currentFolder = f;
            process.nextTick(() => cb(null, {}));
        },
        search: (criteria, cb) => {
            capturedCriteria.push(criteria);
            process.nextTick(() => cb(null, mailboxes[currentFolder].map(m => m.uid)));
        },
        fetch: (uids) => {
            const emitter = new EventEmitter();
            const list = mailboxes[currentFolder];
            process.nextTick(() => {
                for (const u of uids) {
                    const item = list.find(m => m.uid === u);
                    if (!item) continue;
                    const msg = new EventEmitter();
                    emitter.emit('message', msg, u);
                    const s = new PassThrough();
                    msg.emit('body', s, {});
                    s.end(Buffer.from(`From: a@example.com\r\nSubject: ${item.subject}\r\nDate: ${item.date}\r\n\r\n`));
                    msg.emit('attributes', { uid: u, flags: ['\\Seen'], size: 1000, struct: item.struct });
                    msg.emit('end');
                }
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    });

    // search_emails with readOnly: true and hasAttachments: true
    const sRes = await server.searchEmails('', { readOnly: true, hasAttachments: true, folder: 'INBOX' });
    const sData = JSON.parse(sRes.content[0].text);
    assert.deepEqual(capturedCriteria[0], ['SEEN']);
    assert.deepEqual(sData.emails.map(e => e.uid), [10]);
    assert.equal(sData.emails[0].hasAttachments, true);

    // search_all_folders across INBOX, Archive (missing), Sent
    const allRes = await server.searchAllFolders('', { hasAttachments: true, folders: ['INBOX', 'Archive', 'Sent'] });
    const allData = JSON.parse(allRes.content[0].text);
    assert.deepEqual(allData.foldersSearched, ['INBOX', 'Sent']);
    assert.equal(allData.skippedFolders.length, 1);
    assert.equal(allData.skippedFolders[0].folder, 'Archive');
    assert.deepEqual(allData.emails.map(e => `${e.folder}:${e.uid}`), ['Sent:20', 'INBOX:10']);
});

test('getFolderStats closes selected mailbox before STATUS and returns total/unread counts', async () => {
    const server = new YahooMailMCPServer();
    let closedSelectedBox = false;

    server.createImapConnection = async () => ({
        _box: { name: 'INBOX' },
        closeBox: (autoExpunge, cb) => {
            assert.equal(autoExpunge, false, 'closeBox must not auto-expunge');
            closedSelectedBox = true;
            process.nextTick(() => cb(null));
        },
        getBoxes: (cb) => process.nextTick(() => cb(null, {
            INBOX: { attribs: [] },
            Archive: { attribs: [] },
            Trash: { attribs: [] }
        })),
        status: (name, cb) => {
            assert.equal(closedSelectedBox, true, 'Selected mailbox must be closed before calling STATUS');
            const counts = {
                INBOX: { messages: { total: 42, unseen: 5 } },
                Archive: { messages: { total: 1200, unseen: 0 } },
                Trash: { messages: { total: 12, unseen: 1 } }
            };
            process.nextTick(() => cb(null, counts[name]));
        },
        end: () => {}
    });

    const res = await server.getFolderStats();
    const data = JSON.parse(res.content[0].text);
    assert.equal(data.count, 3);
    assert.deepEqual(data.folders, [
        { folder: 'INBOX', total: 42, unread: 5 },
        { folder: 'Archive', total: 1200, unread: 0 },
        { folder: 'Trash', total: 12, unread: 1 }
    ]);
});

test('listTopSenders aggregates sender volume, domain, unreadCount, and latestDate', async () => {
    assert.deepEqual(extractSenderAddress('"CareCredit" <Alerts@CareCredit.com>'), {
        sender: 'alerts@carecredit.com',
        domain: 'carecredit.com'
    });

    const msgs = [
        { uid: 1, from: 'Promo <deals@shop.example.com>', date: 'Mon, 21 Dec 2026 10:00:00 +0000', flags: [] },
        { uid: 2, from: 'Deals <deals@shop.example.com>', date: 'Tue, 22 Dec 2026 12:00:00 +0000', flags: ['\\Seen'] },
        { uid: 3, from: 'Deals <deals@shop.example.com>', date: 'Tue, 22 Dec 2026 15:00:00 +0000', flags: [] },
        { uid: 4, from: 'Alice <alice@work.example.org>', date: 'Tue, 22 Dec 2026 16:00:00 +0000', flags: ['\\Seen'] }
    ];

    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        search: (criteria, cb) => process.nextTick(() => cb(null, msgs.map(m => m.uid))),
        fetch: (uids) => {
            const emitter = new EventEmitter();
            process.nextTick(() => {
                for (const u of uids) {
                    const m = msgs.find(x => x.uid === u);
                    const msg = new EventEmitter();
                    emitter.emit('message', msg, u);
                    const s = new PassThrough();
                    msg.emit('body', s, {});
                    s.end(Buffer.from(`From: ${m.from}\r\nDate: ${m.date}\r\n\r\n`));
                    msg.emit('attributes', { uid: u, flags: m.flags });
                    msg.emit('end');
                }
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    });

    const res = await server.listTopSenders({ folder: 'INBOX', days: 30, limit: 10, maxScan: 50 });
    const data = JSON.parse(res.content[0].text);
    assert.equal(data.scannedCount, 4);
    assert.equal(data.senders.length, 2);
    assert.equal(data.senders[0].sender, 'deals@shop.example.com');
    assert.equal(data.senders[0].domain, 'shop.example.com');
    assert.equal(data.senders[0].count, 3);
    assert.equal(data.senders[0].unreadCount, 2);
    assert.equal(data.senders[0].latestDate, '2026-12-22T15:00:00.000Z');
    assert.equal(data.senders[1].sender, 'alice@work.example.org');
    assert.equal(data.senders[1].count, 1);
    assert.equal(data.senders[1].unreadCount, 0);
});

test('regression: get_unsubscribe_info and unsubscribe_email fetch full HEADER (avoiding Yahoo HEADER.FIELDS omission) and agree with get_email_headers', async () => {
    const rawFullHeader = [
        'From: Promo Newsletter <news@mailer.example.com>',
        'To: brad@yahoo.com',
        'Subject: Weekly Deals',
        'Date: Tue, 22 Dec 2026 09:00:00 -0800',
        'Message-ID: <deals-720228@mailer.example.com>',
        'List-Unsubscribe: <mailto:unsub-720228@mailer.example.com>, <https://mailer.example.com/unsub?uid=720228>',
        'List-Unsubscribe-Post: List-Unsubscribe=One-Click',
        ''
    ].join('\r\n');

    const fetchSpecsSeen = [];
    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        fetch: (uids, opts) => {
            fetchSpecsSeen.push(opts.bodies);
            const emitter = new EventEmitter();
            process.nextTick(() => {
                const msg = new EventEmitter();
                emitter.emit('message', msg, 1);
                const s = new PassThrough();
                msg.emit('body', s, { which: opts.bodies });
                // Simulate Yahoo IMAP quirk: HEADER.FIELDS (LIST-UNSUBSCRIBE ...) returns empty,
                // while full HEADER returns the complete header block.
                const payload = opts.bodies === 'HEADER' ? rawFullHeader : '\r\n';
                s.end(Buffer.from(payload, 'utf8'));
                msg.emit('attributes', { uid: 720228, flags: [] });
                msg.emit('end');
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    });

    const hdrData = JSON.parse((await server.getEmailHeaders(720228, 'INBOX')).content[0].text);
    const unsubInfo = JSON.parse((await server.getUnsubscribeInfo(720228, 'INBOX')).content[0].text);
    const dryRun = JSON.parse((await server.unsubscribeEmail(720228, 'INBOX', true, {
        lookupFn: async () => [{ address: '93.184.216.34', family: 4 }]
    })).content[0].text);

    assert.deepEqual(fetchSpecsSeen, ['HEADER', 'HEADER', 'HEADER'], 'All three tools must fetch full HEADER');
    assert.equal(hdrData.listUnsubscribePost, 'List-Unsubscribe=One-Click');
    assert.equal(unsubInfo.supportsOneClick, true);
    assert.equal(unsubInfo.httpsUrl, 'https://mailer.example.com/unsub?uid=720228');
    assert.equal(unsubInfo.mailto, 'mailto:unsub-720228@mailer.example.com');
    assert.equal(unsubInfo.rawHeaders.listUnsubscribe, hdrData.listUnsubscribe);
    assert.equal(unsubInfo.rawHeaders.listUnsubscribePost, hdrData.listUnsubscribePost);
    assert.equal(dryRun.dryRun, true);
    assert.equal(dryRun.url, 'https://mailer.example.com/unsub?uid=720228');
    assert.equal(dryRun.body, 'List-Unsubscribe=One-Click');
});
