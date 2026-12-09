import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import {
    YahooMailMCPServer,
    htmlToText,
    parseEmailContent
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

test('Case 2: Gmail forward with PDF attachment lists metadata in read_email and downloads via get_attachment', async () => {
    const { raw, pdfBytes, struct } = buildGmailForwardWithPdf(256 * 1024); // 256 KB PDF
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
    assert.match(text, /\[Part 2\] amazon-ups-return-codes\.pdf \(application\/pdf, 262144 bytes\)/);

    // 2b. get_attachment by partId returns exact base64 PDF bytes
    const attResult = await server.getAttachment({ uid: 718243, folder: 'INBOX', partId: '2' });
    const attJson = JSON.parse(attResult.content[0].text);
    assert.equal(attJson.uid, 718243);
    assert.equal(attJson.partId, '2');
    assert.equal(attJson.filename, 'amazon-ups-return-codes.pdf');
    assert.equal(attJson.contentType, 'application/pdf');
    assert.equal(attJson.size, pdfBytes.length);
    assert.equal(Buffer.from(attJson.contentBase64, 'base64').equals(pdfBytes), true);

    // 2c. get_attachment by filename (case-insensitive) also works
    const attByName = await server.getAttachment({ uid: 718243, filename: 'AMAZON-UPS-RETURN-CODES.PDF' });
    const attByNameJson = JSON.parse(attByName.content[0].text);
    assert.equal(attByNameJson.partId, '2');

    // 2d. get_attachment enforces size cap with explicit error
    await assert.rejects(
        () => server.getAttachment({ uid: 718243, partId: '2', maxSizeBytes: 1024 }),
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