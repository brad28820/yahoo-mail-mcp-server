import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import Imap from 'imap';
import {
    YahooMailMCPServer,
    htmlToText,
    isHtmlOnlyPlainStub,
    selectEmailBody,
    parseEmailContent,
    extractAttachmentText,
    DEFAULT_MAX_INLINE_BASE64_BYTES
} from '../server.js';

/**
 * Helper: Build a mock node-imap connection that emits realistic message streams,
 * attributes (including uid, flags, size, struct), and end events.
 */
function createMockImap({ messages = [], searchUids = null, boxTotal = 100 } = {}) {
    const fetchCalls = [];

    const makeFetch = (source, options) => {
        fetchCalls.push({ source, options });
        const fetchEmitter = new EventEmitter();

        process.nextTick(() => {
            for (const item of messages) {
                const msg = new EventEmitter();
                fetchEmitter.emit('message', msg, item.seqno || 1);

                const stream = new PassThrough();
                msg.emit('body', stream, { which: options.bodies ?? '', size: item.raw.length });
                msg.emit('attributes', {
                    uid: item.uid,
                    flags: item.flags || ['$NotJunk'],
                    size: options.size ? (item.size ?? item.raw.length) : undefined,
                    struct: options.struct ? item.struct : undefined
                });

                // Emit raw bytes in chunks to exercise Buffer concatenation
                const rawBuf = Buffer.isBuffer(item.raw) ? item.raw : Buffer.from(item.raw, 'utf8');
                const mid = Math.floor(rawBuf.length / 2);
                if (mid > 0) {
                    stream.write(rawBuf.subarray(0, mid));
                    stream.write(rawBuf.subarray(mid));
                } else {
                    stream.write(rawBuf);
                }
                stream.end();

                msg.emit('end');
            }
            // Deliberately fire fetch 'end' immediately after msg 'end' to verify
            // that readEmails awaits async simpleParser promises instead of racing!
            fetchEmitter.emit('end');
        });

        return fetchEmitter;
    };

    return {
        fetchCalls,
        openBox: (folder, readOnly, cb) => {
            process.nextTick(() => cb(null, { name: folder, messages: { total: boxTotal } }));
        },
        fetch: (source, options) => makeFetch(source, options),
        seq: {
            fetch: (source, options) => makeFetch(source, options)
        },
        search: (criteria, cb) => {
            const uids = searchUids ?? messages.map(m => m.uid);
            process.nextTick(() => cb(null, uids));
        },
        end: () => {}
    };
}

// ============================================================================
// Fixture 1: Gmail forward without attachments (UID 697706 pattern)
// ============================================================================
const GMAIL_FORWARD_NO_ATTACHMENTS = [
    'From: Puneet Girdhar <puneetgirdhar.in@gmail.com>',
    'To: bradsmith28820@yahoo.com',
    'Subject: Fwd: Prep for Appliance Delivery! - Order # WN48304374',
    'Date: Fri, 6 Feb 2026 15:10:00 -0600',
    'MIME-Version: 1.0',
    'Content-Type: multipart/alternative; boundary="000000000000abc123"',
    '',
    '--000000000000abc123',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    'FYI =E2=80=94 delivery details below.',
    '',
    '---------- Forwarded message ---------',
    'From: Appliance Delivery <delivery@retailer.example>',
    'Date: Fri, Feb 6, 2026 at 2:45 PM',
    'Subject: Prep for Appliance Delivery! - Order # WN48304374',
    'To: puneetgirdhar.in@gmail.com',
    '',
    'Your delivery window is 8:00 AM - 12:00 PM. Clear a 36-inch pathway.',
    '--000000000000abc123',
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    '<div dir=3D"ltr">FYI &mdash; delivery details below.<br><br>',
    '<div class=3D"gmail_quote"><div class=3D"gmail_attr">---------- Forwarded message ---------</div>',
    '<p>Your delivery window is <b>8:00 AM - 12:00 PM</b>. Clear a 36-inch pathway.</p></div></div>',
    '--000000000000abc123--',
    ''
].join('\r\n');

// ============================================================================
// Fixture 1b: Forwarded email with nested message/rfc822 part (inline + attached)
// ============================================================================
function buildNestedRfc822(disposition = 'inline') {
    return [
        'From: Puneet Girdhar <puneetgirdhar.in@gmail.com>',
        'To: bradsmith28820@yahoo.com',
        'Subject: Fwd: Appliance Delivery Attached',
        'Date: Fri, 6 Feb 2026 15:15:00 -0600',
        'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="outer_rfc822"',
        '',
        '--outer_rfc822',
        'Content-Type: text/plain; charset="UTF-8"',
        '',
        'See attached original delivery notice.',
        '--outer_rfc822',
        'Content-Type: message/rfc822',
        `Content-Disposition: ${disposition}`,
        '',
        'From: Appliance Delivery <delivery@retailer.example>',
        'To: puneetgirdhar.in@gmail.com',
        'Subject: Prep for Appliance Delivery! - Order # WN48304374',
        'Date: Fri, 6 Feb 2026 14:45:00 -0600',
        'Content-Type: text/plain; charset="UTF-8"',
        '',
        'Order # WN48304374 is scheduled for Saturday morning.',
        '--outer_rfc822--',
        ''
    ].join('\r\n');
}

// ============================================================================
// Fixture 2: Gmail forward with a PDF attachment (UID 718243 pattern)
// ============================================================================
function buildGmailForwardWithPdf(pdfSizeBytes = 1024 * 64) {
    const pdfHeader = Buffer.from('%PDF-1.4\n%Amazon UPS Return Codes\n');
    const pdfPadding = Buffer.alloc(Math.max(0, pdfSizeBytes - pdfHeader.length), 0x41);
    const pdfBytes = Buffer.concat([pdfHeader, pdfPadding]);
    const pdfBase64 = pdfBytes.toString('base64').match(/.{1,76}/g).join('\r\n');

    const raw = [
        'From: Puneet Girdhar <puneetgirdhar.in@gmail.com>',
        'To: bradsmith28820@yahoo.com',
        'Subject: Fwd: amazon-ups-return-codes',
        'Date: Tue, 24 Nov 2026 11:20:00 -0600',
        'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="mixed_boundary_718243"',
        '',
        '--mixed_boundary_718243',
        'Content-Type: multipart/alternative; boundary="alt_boundary_718243"',
        '',
        '--alt_boundary_718243',
        'Content-Type: text/plain; charset="UTF-8"',
        '',
        'Here are the UPS return codes for Amazon.',
        '',
        '---------- Forwarded message ---------',
        'Drop off at any UPS Store before Dec 15.',
        '--alt_boundary_718243',
        'Content-Type: text/html; charset="UTF-8"',
        '',
        '<div dir="ltr">Here are the UPS return codes for Amazon.<div class="gmail_quote">Drop off at any UPS Store before Dec 15.</div></div>',
        '--alt_boundary_718243--',
        '--mixed_boundary_718243',
        'Content-Type: application/pdf; name="amazon-ups-return-codes.pdf"',
        'Content-Disposition: attachment; filename="amazon-ups-return-codes.pdf"',
        'Content-Transfer-Encoding: base64',
        '',
        pdfBase64,
        '--mixed_boundary_718243--',
        ''
    ].join('\r\n');

    const struct = [
        { type: 'mixed' },
        [
            { type: 'alternative' },
            [{ partID: '1.1', type: 'text', subtype: 'plain', size: 120 }],
            [{ partID: '1.2', type: 'text', subtype: 'html', size: 180 }]
        ],
        [
            {
                partID: '2',
                type: 'application',
                subtype: 'pdf',
                params: { name: 'amazon-ups-return-codes.pdf' },
                disposition: { type: 'ATTACHMENT', params: { filename: 'amazon-ups-return-codes.pdf' } },
                encoding: 'BASE64',
                size: pdfBase64.length
            }
        ]
    ];

    return { raw, pdfBytes, struct };
}

// ============================================================================
// Fixture 3: Plain HTML retail email (UID 719343 pattern, HTML-only)
// ============================================================================
const PLAIN_HTML_RETAIL_EMAIL = [
    'From: "Amazon.com" <auto-confirm@amazon.com>',
    'To: bradsmith28820@yahoo.com',
    'Subject: Ordered 1 item: Shoes',
    'Date: Tue, 8 Dec 2026 11:29:16 +0000',
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    '<html><head><style>.hidden { display: none; }</style></head>',
    '<body>',
    '<h1>Bradley, thanks for your order!</h1>',
    '<p>Order # <b>111-3300065-0969843</b> &amp; Grand Total: $15.14 USD</p>',
    '<p><a href=3D"https://www.amazon.com/your-orders/order-details?orderID=3D111-3300065-0969843">View or edit order</a></p>',
    '<script>alert("ignore me");</script>',
    '</body></html>',
    ''
].join('\r\n');

// ============================================================================
// Regression Tests
// ============================================================================

test('Case 1: Gmail forward without attachments returns text/plain and handles UTF-8 quoted-printable', async () => {
    const server = new YahooMailMCPServer();
    const mockImap = createMockImap({
        messages: [{
            uid: 697706,
            seqno: 4210,
            raw: GMAIL_FORWARD_NO_ATTACHMENTS,
            struct: [
                { type: 'alternative' },
                [{ partID: '1', type: 'text', subtype: 'plain', size: 300 }],
                [{ partID: '2', type: 'text', subtype: 'html', size: 420 }]
            ]
        }]
    });
    server.createImapConnection = async () => mockImap;

    const result = await server.readEmails([697706], 'INBOX');
    const text = result.content[0].text;

    assert.ok(text.length > 0, 'read_email must never return empty output');
    assert.match(text, /Email UID: 697706/);
    assert.match(text, /Prep for Appliance Delivery! - Order # WN48304374/);
    assert.match(text, /Clear a 36-inch pathway\./);
    assert.match(text, /Has Attachments: No/);
    assert.doesNotMatch(text, /Size: 0 bytes/, 'Size must be populated');
    assert.equal(mockImap.fetchCalls[0].options.size, true);
});

test('Case 1b: Nested message/rfc822 parts (inline and attachment) include forwarded headers and body', async () => {
    for (const disp of ['inline', 'attachment; filename="forwarded.eml"']) {
        const parsed = await parseEmailContent(Buffer.from(buildNestedRfc822(disp), 'utf8'));

        assert.match(parsed.content, /See attached original delivery notice\./);
        assert.match(parsed.content, /From: .*delivery@retailer\.example/);
        assert.match(parsed.content, /Subject: Prep for Appliance Delivery! - Order # WN48304374/);
        assert.match(parsed.content, /Order # WN48304374 is scheduled for Saturday morning\./);
    }
});

test('Case 2: Gmail forward with PDF attachment lists metadata in read_email and respects token-saving get_attachment modes', async () => {
    const { raw, pdfBytes, struct } = buildGmailForwardWithPdf(64 * 1024); // 64 KB PDF (within 128 KB base64 cap)
    const server = new YahooMailMCPServer();
    const makeImap = () => createMockImap({
        messages: [{
            uid: 718243,
            seqno: 9650,
            raw,
            struct
        }]
    });
    server.createImapConnection = async () => makeImap();

    // 2a. read_email awaits async simpleParser and returns body + attachment listing
    const readResult = await server.readEmails([718243], 'INBOX');
    const text = readResult.content[0].text;

    assert.ok(text.length > 0, 'read_email must not return empty on large PDF forward');
    assert.match(text, /Email UID: 718243/);
    assert.match(text, /Fwd: amazon-ups-return-codes/);
    assert.match(text, /Drop off at any UPS Store before Dec 15\./);
    assert.match(text, /Has Attachments: Yes/);
    assert.match(text, /Attachments \(1\):/);
    assert.match(text, /\[Part 2\] amazon-ups-return-codes\.pdf \(application\/pdf, 65536 bytes\)/);

    // 2b. get_attachment with explicit mode="base64" returns exact bytes when <= 128 KB
    const attResult = await server.getAttachment({ uid: 718243, folder: 'INBOX', partId: '2', mode: 'base64' });
    const attJson = JSON.parse(attResult.content[0].text);
    assert.equal(attJson.uid, 718243);
    assert.equal(attJson.partId, '2');
    assert.equal(attJson.filename, 'amazon-ups-return-codes.pdf');
    assert.equal(attJson.contentType, 'application/pdf');
    assert.equal(attJson.size, pdfBytes.length);
    assert.equal(Buffer.from(attJson.contentBase64, 'base64').equals(pdfBytes), true);

    // 2c. get_attachment by filename (case-insensitive) also works
    const attByName = await server.getAttachment({ uid: 718243, filename: 'AMAZON-UPS-RETURN-CODES.PDF', mode: 'base64' });
    const attByNameJson = JSON.parse(attByName.content[0].text);
    assert.equal(attByNameJson.partId, '2');

    // 2d. get_attachment mode="base64" enforces size cap with explicit error
    await assert.rejects(
        () => server.getAttachment({ uid: 718243, partId: '2', mode: 'base64', maxSizeBytes: 1024 }),
        /exceeds the 1024-byte limit/
    );
});

test('Case 3: Plain HTML retail email converts HTML to readable text without script/style noise', async () => {
    const server = new YahooMailMCPServer();
    const mockImap = createMockImap({
        messages: [{
            uid: 719343,
            seqno: 10000,
            raw: PLAIN_HTML_RETAIL_EMAIL,
            struct: [{ partID: '1', type: 'text', subtype: 'html', size: PLAIN_HTML_RETAIL_EMAIL.length }]
        }]
    });
    server.createImapConnection = async () => mockImap;

    const result = await server.readEmails([719343], 'INBOX');
    const text = result.content[0].text;

    assert.match(text, /Bradley, thanks for your order!/i);
    assert.match(text, /Order # 111-3300065-0969843 & Grand Total: \$15\.14 USD/);
    assert.match(text, /https:\/\/www\.amazon\.com\/your-orders\/order-details\?orderID=111-3300065-0969843/);
    assert.doesNotMatch(text, /display: none/);
    assert.doesNotMatch(text, /alert\("ignore me"\)/);
    assert.doesNotMatch(text, /<h1>|<p>|<b>/);

    // Direct htmlToText fallback verification
    const converted = htmlToText('<style>p{color:red}</style><p>Hello &amp; <a href="https://example.com">click</a></p>');
    assert.equal(converted, 'Hello & click (https://example.com)');
});

test('Large message body is truncated with a visible note instead of returning empty', async () => {
    const longBody = 'Line of order tracking detail.\n'.repeat(500);
    const raw = [
        'From: alerts@example.com',
        'To: bradsmith28820@yahoo.com',
        'Subject: Huge Report',
        'Date: Tue, 8 Dec 2026 12:00:00 +0000',
        'Content-Type: text/plain; charset="UTF-8"',
        '',
        longBody
    ].join('\r\n');

    const parsed = await parseEmailContent(Buffer.from(raw, 'utf8'), { maxBodyChars: 500 });
    assert.equal(parsed.truncated, true);
    assert.match(parsed.content, /\[Truncated: showing 500 of [\d,]+ characters\. Full body exceeded the 500-character limit\.\]/);
});

test('read_email returns an explicit error naming UID on empty payload or missing UID', async () => {
    const server = new YahooMailMCPServer();

    // Empty raw payload from IMAP -> explicit parse error naming UID
    server.createImapConnection = async () => createMockImap({
        messages: [{ uid: 999001, seqno: 1, raw: Buffer.alloc(0) }]
    });
    await assert.rejects(
        () => server.readEmails([999001], 'INBOX'),
        /UID 999001.*Empty raw email payload/
    );

    // Missing UID -> explicit error naming UID
    server.createImapConnection = async () => createMockImap({ messages: [] });
    await assert.rejects(
        () => server.readEmails([999002], 'INBOX'),
        /999002/
    );
});

test('list_emails and search_emails request size: true and populate non-zero size', async () => {
    const server = new YahooMailMCPServer();
    const headerRaw = [
        'From: Puneet Girdhar <puneetgirdhar.in@gmail.com>',
        'To: bradsmith28820@yahoo.com',
        'Subject: Fwd: amazon-ups-return-codes',
        'Date: Tue, 24 Nov 2026 11:20:00 -0600',
        '',
        ''
    ].join('\r\n');
    const pdfStruct = [
        { type: 'mixed' },
        [{ partID: '1', type: 'text', subtype: 'plain', size: 100 }],
        [{ partID: '2', type: 'application', subtype: 'pdf', disposition: { type: 'ATTACHMENT', params: { filename: 'return.pdf' } }, size: 2415120 }]
    ];

    const listImap = createMockImap({
        messages: [{ uid: 718243, seqno: 9650, raw: headerRaw, size: 2516582, struct: pdfStruct }]
    });
    server.createImapConnection = async () => listImap;

    const listRes = await server.listEmails(10, 'INBOX', 0);
    const listData = JSON.parse(listRes.content[0].text);
    assert.equal(listImap.fetchCalls[0].options.size, true);
    assert.equal(listData.emails[0].size, 2516582);
    assert.equal(listData.emails[0].hasAttachments, true);

    const searchImap = createMockImap({
        messages: [{ uid: 718243, seqno: 9650, raw: headerRaw, size: 2516582, struct: pdfStruct }]
    });
    server.createImapConnection = async () => searchImap;

    const searchRes = await server.searchEmails('amazon-ups-return-codes', { count: 10, folder: 'INBOX' });
    const searchData = JSON.parse(searchRes.content[0].text);
    assert.equal(searchImap.fetchCalls[0].options.size, true);
    assert.equal(searchData.emails[0].size, 2516582);
    assert.equal(searchData.emails[0].hasAttachments, true);
});

// ============================================================================
// Helper: Build a valid single-page PDF 1.4 Buffer (optionally padded to simulate multi-MB PDFs)
// ============================================================================
function buildValidPdf(text, padBytes = 0) {
    const escaped = String(text || '').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
    const contentStream = text
        ? `BT\n/F1 12 Tf\n72 720 Td\n(${escaped}) Tj\nET\n`
        : '';

    const objects = [
        '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
        '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
        `4 0 obj\n<< /Length ${Buffer.byteLength(contentStream, 'utf8')} >>\nstream\n${contentStream}endstream\nendobj\n`,
        '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n'
    ];

    let body = '%PDF-1.4\n';
    if (padBytes > 0) {
        // Add PDF comment padding lines to simulate large multi-MB PDFs while remaining valid PDF 1.4
        const line = '%' + 'A'.repeat(99) + '\n';
        const repeats = Math.ceil(padBytes / line.length);
        body += line.repeat(repeats);
    }

    const offsets = [0];
    for (const obj of objects) {
        offsets.push(Buffer.byteLength(body, 'utf8'));
        body += obj;
    }

    const xrefOffset = Buffer.byteLength(body, 'utf8');
    body += `xref\n0 ${objects.length + 1}\n`;
    body += '0000000000 65535 f \n';
    for (let i = 1; i < offsets.length; i++) {
        body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    return Buffer.from(body, 'utf8');
}

function buildEmailWithAttachment({ filename, contentType, contentBuf, partId = '2' }) {
    const b64 = contentBuf.toString('base64').match(/.{1,76}/g).join('\r\n');
    const [mainType, subType] = contentType.split('/');
    const raw = [
        'From: sender@example.com',
        'To: bradsmith28820@yahoo.com',
        `Subject: Attachment ${filename}`,
        'Date: Tue, 8 Dec 2026 12:00:00 +0000',
        'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="att_bound"',
        '',
        '--att_bound',
        'Content-Type: text/plain; charset="UTF-8"',
        '',
        'See attached.',
        '--att_bound',
        `Content-Type: ${contentType}; name="${filename}"`,
        `Content-Disposition: attachment; filename="${filename}"`,
        'Content-Transfer-Encoding: base64',
        '',
        b64,
        '--att_bound--',
        ''
    ].join('\r\n');

    const struct = [
        { type: 'mixed' },
        [{ partID: '1', type: 'text', subtype: 'plain', size: 13 }],
        [{
            partID: partId,
            type: mainType,
            subtype: subType || 'octet-stream',
            params: { name: filename },
            disposition: { type: 'ATTACHMENT', params: { filename } },
            encoding: 'BASE64',
            size: contentBuf.length
        }]
    ];

    return { raw, struct };
}

test('Large 2.6 MB PDF in mode="auto" returns compact extracted text + signed downloadUrl with zero base64', async () => {
    const prevSecret = process.env.OAUTH_CLIENT_SECRET;
    process.env.OAUTH_CLIENT_SECRET = 'test-oauth-secret-key';

    try {
        const pdfBuf = buildValidPdf('Amazon UPS Return Code: 1Z999AA10123456784 - Drop off by Dec 15', 2.6 * 1024 * 1024);
        assert.ok(pdfBuf.length > 2_520_355, 'Fixture PDF should exceed the 2.52 MB production failure size');

        const { raw, struct } = buildEmailWithAttachment({
            filename: 'amazon-ups-return-codes.pdf',
            contentType: 'application/pdf',
            contentBuf: pdfBuf
        });

        const server = new YahooMailMCPServer();
        server.createImapConnection = async () => createMockImap({
            messages: [{ uid: 718243, seqno: 9650, raw, struct }]
        });

        const res = await server.getAttachment(
            { uid: 718243, partId: '2' },
            { baseUrl: 'https://yahoo-mail-mcp-server-0djn.onrender.com' }
        );
        const rawText = res.content[0].text;
        const data = JSON.parse(rawText);

        assert.equal(data.encoding, 'text');
        assert.equal(data.contentBase64, undefined, 'mode="auto" must never include base64');
        assert.equal(data.pageCount, 1);
        assert.match(data.text, /1Z999AA10123456784/);
        assert.ok(data.downloadUrl.startsWith('https://yahoo-mail-mcp-server-0djn.onrender.com/attachments/download?token='));
        assert.ok(rawText.length < 1000, `Response should be tiny (< 1 KB), got ${rawText.length} chars`);

        // Explicit mode="base64" must reject > 128 KB PDF
        await assert.rejects(
            () => server.getAttachment({ uid: 718243, partId: '2', mode: 'base64' }),
            new RegExp(`exceeds the ${DEFAULT_MAX_INLINE_BASE64_BYTES}-byte limit`)
        );
    } finally {
        if (prevSecret === undefined) delete process.env.OAUTH_CLIENT_SECRET;
        else process.env.OAUTH_CLIENT_SECRET = prevSecret;
    }
});

test('Scanned / image-only PDF flags likelyScanned and returns signed downloadUrl without base64', async () => {
    const prevSecret = process.env.OAUTH_CLIENT_SECRET;
    process.env.OAUTH_CLIENT_SECRET = 'test-oauth-secret-key';

    try {
        const scannedPdf = buildValidPdf('', 8192); // Valid PDF with empty text stream > 2 KB
        const { raw, struct } = buildEmailWithAttachment({
            filename: 'scanned-qr-code.pdf',
            contentType: 'application/pdf',
            contentBuf: scannedPdf
        });

        const server = new YahooMailMCPServer();
        server.createImapConnection = async () => createMockImap({
            messages: [{ uid: 800001, seqno: 1, raw, struct }]
        });

        const res = await server.getAttachment(
            { uid: 800001, partId: '2' },
            { baseUrl: 'https://example.onrender.com' }
        );
        const data = JSON.parse(res.content[0].text);

        assert.equal(data.likelyScanned, true);
        assert.equal(data.contentBase64, undefined);
        assert.ok(data.downloadUrl.includes('/attachments/download?token='));
        assert.match(data.note, /image-based\/scanned/i);
    } finally {
        if (prevSecret === undefined) delete process.env.OAUTH_CLIENT_SECRET;
        else process.env.OAUTH_CLIENT_SECRET = prevSecret;
    }
});

test('Text, CSV, and HTML attachments extract compact text with truncation; binaries omit base64', async () => {
    const prevSecret = process.env.OAUTH_CLIENT_SECRET;
    process.env.OAUTH_CLIENT_SECRET = 'test-oauth-secret-key';

    try {
        // Direct extractAttachmentText checks
        const csvRes = await extractAttachmentText(Buffer.from('a,b,c\n1,2,3\n'.repeat(200)), 'text/csv', 'report.csv', { maxTextChars: 100 });
        assert.equal(csvRes.kind, 'text');
        assert.equal(csvRes.truncated, true);
        assert.match(csvRes.text, /\[Truncated: showing 100 of/);

        const htmlRes = await extractAttachmentText(Buffer.from('<style>b{color:red}</style><p>Invoice <b>#42</b></p>'), 'text/html', 'invoice.html');
        assert.equal(htmlRes.kind, 'html');
        assert.equal(htmlRes.text, 'Invoice #42');

        // Binary PNG in mode="auto" -> metadata + downloadUrl only (zero base64)
        const pngBuf = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47]), Buffer.alloc(1024, 0x00)]);
        const { raw, struct } = buildEmailWithAttachment({
            filename: 'receipt.png',
            contentType: 'image/png',
            contentBuf: pngBuf
        });

        const server = new YahooMailMCPServer();
        server.createImapConnection = async () => createMockImap({
            messages: [{ uid: 800002, seqno: 1, raw, struct }]
        });

        const res = await server.getAttachment(
            { uid: 800002, partId: '2' },
            { baseUrl: 'https://example.onrender.com' }
        );
        const data = JSON.parse(res.content[0].text);
        assert.equal(data.contentBase64, undefined);
        assert.equal(data.filename, 'receipt.png');
        assert.ok(data.downloadUrl.includes('/attachments/download?token='));
        assert.match(data.note, /base64 omitted/i);

        // mode="text" on binary -> explicit error
        await assert.rejects(
            () => server.getAttachment({ uid: 800002, partId: '2', mode: 'text' }),
            /binary file and cannot be extracted as text/i
        );
    } finally {
        if (prevSecret === undefined) delete process.env.OAUTH_CLIENT_SECRET;
        else process.env.OAUTH_CLIENT_SECRET = prevSecret;
    }
});

test('mode="download_url" uses lightweight BODYSTRUCTURE fetch without downloading full message body', async () => {
    const prevSecret = process.env.OAUTH_CLIENT_SECRET;
    process.env.OAUTH_CLIENT_SECRET = 'test-oauth-secret-key';

    try {
        const pdfBuf = Buffer.alloc(1024, 0x42);
        const { raw, struct } = buildEmailWithAttachment({
            filename: 'huge-manual.pdf',
            contentType: 'application/pdf',
            contentBuf: pdfBuf
        });

        const mockImap = createMockImap({
            messages: [{ uid: 800003, seqno: 1, raw, struct }]
        });
        const server = new YahooMailMCPServer();
        server.createImapConnection = async () => mockImap;

        const res = await server.getAttachment(
            { uid: 800003, partId: '2', mode: 'download_url' },
            { baseUrl: 'https://example.onrender.com' }
        );
        const data = JSON.parse(res.content[0].text);

        assert.equal(mockImap.fetchCalls.length, 1);
        assert.equal(mockImap.fetchCalls[0].options.bodies, undefined, 'BODYSTRUCTURE lookup must not fetch full bodies');
        assert.equal(mockImap.fetchCalls[0].options.struct, true);
        assert.equal(data.filename, 'huge-manual.pdf');
        assert.equal(data.contentBase64, undefined);
        assert.equal(data.text, undefined);
        assert.ok(data.downloadUrl.startsWith('https://example.onrender.com/attachments/download?token='));
    } finally {
        if (prevSecret === undefined) delete process.env.OAUTH_CLIENT_SECRET;
        else process.env.OAUTH_CLIENT_SECRET = prevSecret;
    }
});

test('Signed attachment download tokens enforce expiry, signature integrity, and OAuth domain separation', () => {
    const prevSecret = process.env.OAUTH_CLIENT_SECRET;
    process.env.OAUTH_CLIENT_SECRET = 'test-oauth-secret-key';

    try {
        const server = new YahooMailMCPServer();

        const attToken = server.signAttachmentToken({
            uid: 718243,
            folder: 'INBOX',
            partId: '2',
            filename: 'amazon-ups-return-codes.pdf'
        }, 60);
        assert.ok(attToken);

        // Valid attachment token verifies cleanly
        const claims = server.verifyAttachmentToken(attToken);
        assert.equal(claims.uid, 718243);
        assert.equal(claims.folder, 'INBOX');
        assert.equal(claims.partId, '2');

        // Domain separation: attachment token MUST NOT pass OAuth Bearer verification
        assert.equal(server.verifyAccessToken(attToken), false);

        // Domain separation: OAuth access token MUST NOT pass attachment download verification
        const oauthToken = server.signAccessToken('client-123', 'mcp', 3600);
        assert.equal(server.verifyAccessToken(oauthToken), true);
        assert.equal(server.verifyAttachmentToken(oauthToken), null);

        // Tampered token fails
        const [p, s] = attToken.split('.');
        const tamperedSig = s.slice(0, -1) + (s.endsWith('a') ? 'b' : 'a');
        assert.equal(server.verifyAttachmentToken(`${p}.${tamperedSig}`), null);

        // Expired token fails
        const expiredToken = server.signAttachmentToken({ uid: 718243, partId: '2' }, -10);
        assert.equal(server.verifyAttachmentToken(expiredToken), null);
    } finally {
        if (prevSecret === undefined) delete process.env.OAUTH_CLIENT_SECRET;
        else process.env.OAUTH_CLIENT_SECRET = prevSecret;
    }
});

test('htmlToText strips tracking query params and omits ultra-long opaque redirect URLs', () => {
    const trackedHtml = '<p><a href="https://shop.example.com/order?id=42&utm_source=email&utm_medium=promo&fbclid=xyz123">Track Order</a></p>';
    assert.equal(htmlToText(trackedHtml), 'Track Order (https://shop.example.com/order?id=42)');

    const longOpaque = 'https://clicks.example.com/r/' + 'a'.repeat(200);
    const opaqueHtml = `<p><a href="${longOpaque}">Unsubscribe</a></p>`;
    assert.equal(htmlToText(opaqueHtml), 'Unsubscribe');
});

test('readEmails selectively fetches only HEADER + text/HTML parts for emails with large attachments (>= 512 KB)', async () => {
    const fetchCalls = [];
    const headerStr = [
        'From: Sender <sender@example.com>',
        'To: bradsmith28820@yahoo.com',
        'Subject: Huge PDF Attachment',
        'Date: Tue, 8 Dec 2026 12:00:00 +0000',
        ''
    ].join('\r\n');
    const plainPartStr = 'Please review the attached 3 MB report.';
    const struct = [
        { type: 'mixed' },
        [
            { type: 'alternative' },
            [{ partID: '1.1', type: 'text', subtype: 'plain', encoding: '7BIT', params: { charset: 'utf-8' }, size: plainPartStr.length }],
            [{ partID: '1.2', type: 'text', subtype: 'html', encoding: '7BIT', params: { charset: 'utf-8' }, size: 60 }]
        ],
        [{
            partID: '2',
            type: 'application',
            subtype: 'pdf',
            disposition: { type: 'ATTACHMENT', params: { filename: 'annual-report.pdf' } },
            encoding: 'BASE64',
            size: 3 * 1024 * 1024
        }]
    ];

    const customImap = {
        openBox: (folder, ro, cb) => process.nextTick(() => cb(null, { name: folder })),
        fetch: (source, options) => {
            fetchCalls.push({ source, options });
            const emitter = new EventEmitter();
            process.nextTick(() => {
                const msg = new EventEmitter();
                emitter.emit('message', msg, 1);

                if (Array.isArray(options.bodies)) {
                    for (const which of options.bodies) {
                        const s = new PassThrough();
                        msg.emit('body', s, { which });
                        if (which === 'HEADER') s.end(Buffer.from(headerStr, 'utf8'));
                        else if (which === '1.1') s.end(Buffer.from(plainPartStr, 'utf8'));
                        else if (which === '1.2') s.end(Buffer.from('<p>Please review the attached 3 MB report.</p>', 'utf8'));
                    }
                }

                msg.emit('attributes', { uid: 901001, flags: ['\\Seen'], size: 3_200_000, struct });
                msg.emit('end');
                emitter.emit('end');
            });
            return emitter;
        },
        end: () => {}
    };

    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => customImap;

    const res = await server.readEmails([901001], 'INBOX');
    const text = res.content[0].text;

    assert.equal(fetchCalls.length, 2, 'Should run BODYSTRUCTURE inspection then selective part fetch');
    assert.equal(fetchCalls[0].options.bodies, undefined);
    assert.deepEqual(fetchCalls[1].options.bodies, ['HEADER', '1.1', '1.2']);
    assert.match(text, /Please review the attached 3 MB report\./);
    assert.match(text, /\[Part 2\] annual-report\.pdf \(application\/pdf, 3145728 bytes\)/);
});

test('modifyEmails passes UID arrays (never comma-joined strings) and falls back per-UID on batch error', async () => {
    const server = new YahooMailMCPServer();

    // 1. Batch success -> single IMAP operation call with an Array of integer UIDs
    const batchCalls = [];
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        addFlags: (source, flag, cb) => {
            batchCalls.push({ source, flag });
            process.nextTick(() => cb(null));
        },
        end: () => {}
    });

    const okRes = await server.markAsRead([101, 102, 103], 'INBOX');
    assert.equal(batchCalls.length, 1);
    assert.ok(Array.isArray(batchCalls[0].source), 'source must be an Array so node-imap validateUIDList does not truncate via parseInt');
    assert.deepEqual(batchCalls[0].source, [101, 102, 103]);
    assert.match(okRes.content[0].text, /Successfully marked as read 3 email\(s\)/);

    // 2. Batch error -> falls back to individual UIDs and reports partial success
    const fallbackCalls = [];
    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        addFlags: (source, flag, cb) => {
            fallbackCalls.push(source);
            process.nextTick(() => {
                if (source.length > 1 || source[0] === 202) cb(new Error('UID not found'));
                else cb(null);
            });
        },
        end: () => {}
    });

    const partialRes = await server.markAsRead([201, 202, 203], 'INBOX');
    assert.deepEqual(fallbackCalls, [[201, 202, 203], [201], [202], [203]]);
    assert.match(partialRes.content[0].text, /2 of 3/);
    assert.match(partialRes.content[0].text, /Failed: 202/);
});

test('deleteEmails and moveEmails verify removal, retry silently skipped UIDs sequentially, and never report missing UIDs as moved', async () => {
    const server = new YahooMailMCPServer();

    // Mailbox has 301, 302, 303 (304 does NOT exist).
    // Simulate a server that only moves the first UID on a multi-UID move,
    // and fails to move 303 even on single-UID retry.
    const mailboxUids = new Set([301, 302, 303]);
    const trashUids = new Set();
    const moveCalls = [];

    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        search: (criteria, cb) => {
            // criteria is [['UID', ...candidateUids]]
            const requested = criteria[0].slice(1);
            const present = requested.filter(u => mailboxUids.has(u));
            process.nextTick(() => cb(null, present));
        },
        move: (source, dest, cb) => {
            assert.ok(Array.isArray(source), 'imap.move must receive an Array of UIDs');
            moveCalls.push({ source: [...source], dest });
            if (source.length > 1) {
                // Simulate server silently moving only the first UID
                const first = source[0];
                if (mailboxUids.delete(first)) trashUids.add(first);
            } else {
                const uid = source[0];
                if (uid !== 303 && mailboxUids.delete(uid)) {
                    trashUids.add(uid);
                }
            }
            process.nextTick(() => cb(null));
        },
        end: () => {}
    });

    const res = await server.deleteEmails([301, 302, 303, 304], 'INBOX');
    const text = res.content[0].text;

    // 301 moved in batch, 302 moved in sequential retry, 303 remained in INBOX, 304 never existed
    assert.deepEqual([...trashUids].sort(), [301, 302]);
    assert.deepEqual(moveCalls, [
        { source: [301, 302, 303], dest: 'Trash' },
        { source: [302], dest: 'Trash' },
        { source: [303], dest: 'Trash' }
    ]);
    assert.match(text, /Successfully moved to Trash 2 of 4 email\(s\)/);
    assert.match(text, /Successful: 301, 302/);
    assert.match(text, /Failed: 304, 303/);
});

test('withImap serializes concurrent tool calls over a single reused IMAP login and reconnects if stale', async () => {
    const server = new YahooMailMCPServer();
    let loginCount = 0;
    let activeOps = 0;
    let maxConcurrentOps = 0;
    const moved = [];

    const makeMockImap = ({ failFirstOpen = false } = {}) => {
        const conn = new EventEmitter();
        conn.state = 'authenticated';
        let firstOpen = failFirstOpen;
        conn.openBox = (folder, ro, cb) => {
            activeOps++;
            maxConcurrentOps = Math.max(maxConcurrentOps, activeOps);
            setTimeout(() => {
                if (firstOpen) {
                    firstOpen = false;
                    activeOps--;
                    conn.state = 'disconnected';
                    cb(new Error('Socket unexpectedly closed'));
                    return;
                }
                cb(null, {});
            }, 5);
        };
        conn.move = (uids, dest, cb) => {
            setTimeout(() => {
                moved.push(...uids);
                activeOps--;
                cb(null);
            }, 5);
        };
        conn.end = () => {
            conn.state = 'disconnected';
            conn.emit('end');
        };
        return conn;
    };

    server.createImapConnection = async () => {
        loginCount++;
        return makeMockImap();
    };

    // Fire 5 parallel single-UID deleteEmails calls (previously triggered 5 simultaneous LOGINs)
    await Promise.all([
        server.deleteEmails([401], 'INBOX'),
        server.deleteEmails([402], 'INBOX'),
        server.deleteEmails([403], 'INBOX'),
        server.deleteEmails([404], 'INBOX'),
        server.deleteEmails([405], 'INBOX')
    ]);

    assert.equal(loginCount, 1, 'All 5 concurrent calls must reuse a single IMAP login');
    assert.equal(maxConcurrentOps, 1, 'IMAP operations must be serialized (never overlap on one connection)');
    assert.deepEqual(moved, [401, 402, 403, 404, 405]);

    // Simulate the pooled connection going stale before the next call -> should transparently reconnect once
    const staleConn = server._imapConn;
    staleConn.openBox = (f, ro, cb) => {
        staleConn.state = 'disconnected';
        process.nextTick(() => cb(new Error('Not authenticated')));
    };

    await server.deleteEmails([406], 'INBOX');
    assert.equal(loginCount, 2, 'Should open 1 fresh connection after stale pooled connection fails');
    assert.deepEqual(moved, [401, 402, 403, 404, 405, 406]);

    server.closeImapConnection();
});

test('createDraft uses literal \\Draft flag and getReplyContext fetches headers only', async () => {
    const prevEmail = process.env.YAHOO_EMAIL;
    process.env.YAHOO_EMAIL = 'bradsmith28820@yahoo.com';

    try {
        const server = new YahooMailMCPServer();
        const headerOnlyRaw = [
            'From: Alice <alice@example.com>',
            'To: bradsmith28820@yahoo.com',
            'Subject: Project Update',
            'Message-ID: <msg-123@example.com>',
            ''
        ].join('\r\n');

        const fetchOptionsSeen = [];
        const appendCalls = [];

        server.createImapConnection = async () => ({
            openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
            fetch: (source, options) => {
                fetchOptionsSeen.push(options);
                const emitter = new EventEmitter();
                process.nextTick(() => {
                    const msg = new EventEmitter();
                    emitter.emit('message', msg, 1);
                    const s = new PassThrough();
                    msg.emit('body', s, { which: options.bodies });
                    s.end(Buffer.from(headerOnlyRaw, 'utf8'));
                    msg.emit('end');
                    emitter.emit('end');
                });
                return emitter;
            },
            append: (rawMsg, opts, cb) => {
                appendCalls.push(opts);
                process.nextTick(() => cb(null));
            },
            end: () => {}
        });

        const res = await server.createDraft({ replyToUid: 555, body: 'Sounds good!' });
        const data = JSON.parse(res.content[0].text);

        assert.equal(fetchOptionsSeen.length, 1);
        assert.match(fetchOptionsSeen[0].bodies, /^HEADER\.FIELDS/, 'getReplyContext must fetch headers only');
        assert.equal(appendCalls.length, 1);
        assert.deepEqual(appendCalls[0].flags, ['\\Draft'], 'Draft flag must include literal backslash');
        assert.equal(data.status, 'draft_created');
        assert.equal(data.subject, 'Re: Project Update');
        assert.equal(data.inReplyTo, '<msg-123@example.com>');
    } finally {
        if (prevEmail === undefined) delete process.env.YAHOO_EMAIL;
        else process.env.YAHOO_EMAIL = prevEmail;
    }
});

test('searchEmails supports body, flaggedOnly, and offset pagination; createFolder calls imap.addBox', async () => {
    const server = new YahooMailMCPServer();
    let capturedCriteria = null;
    const fetchedUids = [];

    server.createImapConnection = async () => ({
        openBox: (f, ro, cb) => process.nextTick(() => cb(null, {})),
        search: (criteria, cb) => {
            capturedCriteria = criteria;
            process.nextTick(() => cb(null, [10, 20, 30, 40, 50]));
        },
        fetch: (uids) => {
            fetchedUids.push(...uids);
            const emitter = new EventEmitter();
            process.nextTick(() => {
                for (const u of uids) {
                    const msg = new EventEmitter();
                    emitter.emit('message', msg, u);
                    const s = new PassThrough();
                    msg.emit('body', s, {});
                    s.end(Buffer.from(`From: a@b.com\r\nSubject: Msg ${u}\r\nDate: Tue, 8 Dec 2026 12:00:00 +0000\r\n\r\n`));
                    msg.emit('attributes', { uid: u, flags: ['\\Flagged'], size: 512, struct: [] });
                    msg.emit('end');
                }
                emitter.emit('end');
            });
            return emitter;
        },
        addBox: (name, cb) => process.nextTick(() => cb(null)),
        end: () => {}
    });

    const res = await server.searchEmails('', { body: 'invoice', flaggedOnly: true, count: 2, offset: 1 });
    const data = JSON.parse(res.content[0].text);

    assert.deepEqual(capturedCriteria, [['TEXT', 'invoice'], 'FLAGGED']);
    assert.deepEqual(fetchedUids, [30, 40]);
    assert.equal(data.totalMatches, 5);
    assert.equal(data.offset, 1);
    assert.deepEqual(data.emails.map(e => e.uid), [40, 30]);
    assert.equal(data.emails[0].sequenceNumber, undefined, 'Compact search output omits sequenceNumber');
    assert.equal(data.filters, undefined, 'Compact search output omits echoed filters');

    const folderRes = await server.createFolder('Receipts');
    const folderData = JSON.parse(folderRes.content[0].text);
    assert.equal(folderData.status, 'folder_created');
    assert.equal(folderData.folder, 'Receipts');
});

test('real node-imap Connection.prototype.move receives full multi-UID list without validateUIDList truncation', async () => {
    const server = new YahooMailMCPServer();
    const enqueuedCommands = [];

    server.createImapConnection = async () => {
        const conn = Object.create(Imap.prototype);
        conn._box = { name: 'INBOX', permFlags: ['\\Deleted'], flags: ['\\Deleted'] };
        conn._caps = ['MOVE', 'UIDPLUS'];
        conn.serverSupports = (cap) => conn._caps.includes(cap);
        conn.openBox = (folder, ro, cb) => process.nextTick(() => cb(null, conn._box));
        conn._enqueue = (cmd, cb) => {
            enqueuedCommands.push(cmd);
            process.nextTick(() => cb(null));
        };
        conn.search = undefined; // test pure move wire command directly
        conn.end = () => {};
        return conn;
    };

    const delRes = await server.deleteEmails([501, 502, 503], 'INBOX');
    assert.match(delRes.content[0].text, /Successfully moved to Trash 3 email\(s\) with UIDs: 501, 502, 503/);

    const moveRes = await server.moveEmails([601, 602], 'Receipts', 'INBOX');
    assert.match(moveRes.content[0].text, /Successfully moved to Receipts 2 email\(s\) with UIDs: 601, 602/);

    assert.deepEqual(enqueuedCommands, [
        'UID MOVE 501,502,503 "Trash"',
        'UID MOVE 601,602 "Receipts"'
    ]);
});

test('Synchrony/CareCredit multipart/alternative HTML-only stub falls back to clean text/html preserving tables and links', async () => {
    const boundary = '----=_SynchronyPart_001';
    const rawEmail = [
        'From: CareCredit <carecredit@emails.synchrony.com>',
        'To: brad@yahoo.com',
        'Subject: Your CareCredit statement is ready',
        'Date: Mon, 21 Dec 2026 14:00:00 -0800',
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        '',
        'It looks like your email client might not support HTML formatted email. Please view this email in a browser.',
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        '',
        '<html><head><title>Statement Ready</title><style>.hidden{display:none} body{font-family:Arial}</style></head>',
        '<body>',
        '<script>alert("ignore me")</script>',
        '<span>&zwnj;&zwnj;&nbsp;</span>',
        '<table role="presentation"><tr><td>&nbsp;</td><td><h2>Your Monthly Statement Is Ready</h2></td><td></td></tr></table>',
        '<table>',
        '  <tr><td><strong>Account Ending In</strong></td><td>4821</td></tr>',
        '  <tr><td>Current Balance</td><td>$1,248.75</td></tr>',
        '  <tr><td>Minimum Payment Due</td><td>$45.00</td></tr>',
        '  <tr><td>Payment Due Date</td><td>01/18/2027</td></tr>',
        '</table>',
        '<p><a href="https://carecredit.syf.com/pay?acct=4821&amp;utm_source=email&amp;utm_campaign=stmt">Pay Now</a></p>',
        '</body></html>',
        `--${boundary}--`,
        ''
    ].join('\r\n');

    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => createMockImap({
        messages: [{
            uid: 7001,
            raw: rawEmail,
            size: Buffer.byteLength(rawEmail)
        }]
    });

    const res = await server.readEmails([7001], 'INBOX');
    const text = res.content[0].text;

    assert.doesNotMatch(text, /might not support HTML/i, 'Should replace HTML-only plain-text stub');
    assert.doesNotMatch(text, /display:none|alert\(/i, 'Should strip style and script blocks');
    assert.match(text, /Your Monthly Statement Is Ready/);
    assert.match(text, /Account Ending In \| 4821/);
    assert.match(text, /Current Balance \| \$1,248\.75/);
    assert.match(text, /Minimum Payment Due \| \$45\.00/);
    assert.match(text, /Payment Due Date \| 01\/18\/2027/);
    assert.match(text, /Pay Now \(https:\/\/carecredit\.syf\.com\/pay\?acct=4821\)/);
});

test('normal text/plain emails remain unchanged by default, while preferHtml: true extracts text/html', async () => {
    const boundary = '----=_NormalPart_002';
    const rawEmail = [
        'From: Billing <billing@example.com>',
        'To: brad@yahoo.com',
        'Subject: Invoice #9912',
        'Date: Mon, 21 Dec 2026 15:00:00 -0800',
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        '',
        'View this email in your browser: https://example.com/view/9912',
        '',
        'Hi Brad,',
        'Your invoice #9912 for $89.00 is attached and ready for review.',
        'Thank you for being a valued customer! Please reach out if you have any questions about your recent order or billing cycle.',
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        '',
        '<html><body><p>HTML ONLY EXTRA BANNER</p><table><tr><td>Invoice</td><td>#9912</td></tr><tr><td>Total</td><td>$89.00</td></tr></table></body></html>',
        `--${boundary}--`,
        ''
    ].join('\r\n');

    const server = new YahooMailMCPServer();
    server.createImapConnection = async () => createMockImap({
        messages: [{
            uid: 7002,
            raw: rawEmail,
            size: Buffer.byteLength(rawEmail)
        }]
    });

    // Default behavior keeps real text/plain unchanged
    const defaultRes = await server.readEmails([7002], 'INBOX');
    assert.match(defaultRes.content[0].text, /Your invoice #9912 for \$89\.00 is attached/);
    assert.doesNotMatch(defaultRes.content[0].text, /HTML ONLY EXTRA BANNER/);

    // Explicit preferHtml: true converts text/html instead
    const htmlRes = await server.readEmails([7002], 'INBOX', { preferHtml: true });
    assert.match(htmlRes.content[0].text, /HTML ONLY EXTRA BANNER/);
    assert.match(htmlRes.content[0].text, /Invoice \| #9912/);
    assert.match(htmlRes.content[0].text, /Total \| \$89\.00/);

    // Direct helper check: content-disparity stub detection without magic keywords
    const tinyStub = 'Open this message to view details.';
    const richHtml = `<p>${'Account activity summary row. '.repeat(20)}</p>`;
    assert.equal(isHtmlOnlyPlainStub(tinyStub, htmlToText(richHtml)), true);
    assert.match(selectEmailBody(tinyStub, richHtml), /Account activity summary row\./);
});