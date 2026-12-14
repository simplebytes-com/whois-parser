import { describe, it, expect } from 'vitest';
import { parseWhoisData, isDomainAvailable, isRateLimited, normalizeDateString } from '../whois-parser.js';

// A WHOIS server controls every byte of its reply. Before 1.3.0, long runs of
// spaces, dots or digits made several patterns backtrack quadratically: one
// 60 KB line took minutes. These inputs must now parse in linear time.
const n = 200_000;
const hostile = {
    'bracket key followed by spaces': '[k]' + ' '.repeat(n) + 'a',
    'bracket value with mixed blanks': '[k] x' + ' \t'.repeat(n / 2) + 'a',
    'dot leaders without a colon': 'key' + '.'.repeat(n) + 'x',
    'spaces without a colon': 'key' + ' '.repeat(n) + 'x',
    'leading spaces': ' '.repeat(n) + 'x',
    'JPRS prefix followed by spaces': 'a.' + ' '.repeat(n) + 'x',
    'colons only': ':'.repeat(n),
    'open brackets only': '['.repeat(n),
    'blank lines': ' '.repeat(n) + '\n' + '\t'.repeat(n),
    'newlines only': '\n'.repeat(n),
    'digits in a date field': 'Creation Date: ' + '1'.repeat(n),
    'ordinal date words': 'Creation Date: ' + '1st Jan '.repeat(n / 8),
    'registrar with trailing spaces': 'Registrar: x' + ' '.repeat(n) + '[Tag = x',
    'status followed by spaces': 'Status:' + ' '.repeat(n) + 'x',
    'quotes only': '"'.repeat(n),
};

describe('hostile input stays linear', () => {
    for (const [name, text] of Object.entries(hostile)) {
        it(name, { timeout: 20_000 }, () => {
            const started = performance.now();
            for (const domain of ['example.com', 'example.jp', 'example.co.uk']) {
                const parsed = parseWhoisData(text + '\nDomain Name: example.com', domain);
                expect(parsed).toBeTypeOf('object');
            }
            isDomainAvailable(text);
            isRateLimited(text);
            // Generous for slow CI. The quadratic versions needed minutes.
            expect(performance.now() - started).toBeLessThan(5_000);
        });
    }

    it('returns oversized date values unchanged without scanning them', () => {
        const long = '2024-01-01 ' + '1'.repeat(n);
        expect(normalizeDateString(long)).toBe(long);
        expect(normalizeDateString('2025/06/01 01:05:04 (JST)')).toBe('2025-06-01T01:05:04+09:00');
    });
});

describe('line matching keeps its documented shapes', () => {
    const parse = (text, domain = 'example.com') => parseWhoisData(text, domain);

    it('reads dot leaders, indentation and bracket keys', () => {
        expect(parse('domain.........: example.com\n   Registrar ....: Example Registrar').registrar).toBe('Example Registrar');
        expect(parse('a. [Domain Name]   EXAMPLE.JP\n[Registrant]\t Example KK  ', 'example.jp').registrant).toBe('Example KK');
        expect(parse('Registrar: Example Ltd [Tag = EXAMPLE]').registrar).toBe('Example Ltd');
    });

    it('ignores keys longer than 64 characters and lines that start with a colon', () => {
        expect(parse('x'.repeat(65) + ': value\n: orphan\nRegistrar: Kept').registrar).toBe('Kept');
        expect(parse('Registrar' + ' '.repeat(80) + ': Spaced').registrar).toBe('Spaced');
    });

    it('does not treat a URL colon as a key separator', () => {
        expect(parse('See (http://example.com) for terms\nRegistrar: Kept').registrar).toBe('Kept');
    });

    it('recognises a wrapped access-denial message', () => {
        const wrapped = 'access will only be enabled for\r\n        IP addresses authorised by the registry';
        expect(isRateLimited(wrapped)).toBe(true);
        expect(parse(wrapped, 'example.es').isRateLimited).toBe(true);
    });

    it('keeps disclosed JPRS names and addresses that contain the word Privacy', () => {
        const text = 'Contact Information:\n[Name]  Privacy Services Inc.\n[Email]  REDACTED\n[Postal Address] 1 Example Street\n    Privacy Tower\n    Tokyo\n    GDPR Masked\n    Hidden Line';
        const contact = parse(text, 'example.jp').jprs.publicContact;
        expect(contact.name).toBe('Privacy Services Inc.');
        expect(contact.email).toBeUndefined();
        expect(contact.address).toBe('1 Example Street\nPrivacy Tower\nTokyo');
    });

    it('detects availability with optional comment markers and CRLF line ends', () => {
        expect(isDomainAvailable('%  Domain not found')).toBe(true);
        expect(isDomainAvailable('   % nothing found')).toBe(true);
        expect(isDomainAvailable('Domain: example.de\r\nStatus: free\r\n')).toBe(true);
        expect(isDomainAvailable('Status: free to transfer')).toBe(false);
    });
});
