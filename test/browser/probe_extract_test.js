// Feeds the page's own decoders real evidence. The two helpers are taken out of the probe page
// itself, so this tests the code that will run in the browser, not a copy of it.
//
// The primary case is the attestationObject Edge/Windows actually returned on 2026-11-17, pasted
// verbatim. It is worth keeping byte-exact because it is what falsified the first version of the
// page: the keys are the text strings "fmt"/"attStmt"/"authData" (WebAuthn L3 6.5.4), not the
// integer keys 1/2/3 of a CTAP2 authenticatorMakeCredential response.
const fs = require('fs');
const html = fs.readFileSync('webauthn_probe.html', 'utf8');
const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
// The page's first lines are DOM wiring, so slicing at the first document.* would take nothing.
// Take the helpers by their own bounds and give them a log() to write into.
const start = script.indexOf('// Decodes the 37-byte');
const end = script.indexOf("document.getElementById('get')");
if (start < 0 || end < 0) throw new Error('helpers not found in the page');
const lines = [];
global.log = (s) => lines.push(s);
eval(script.slice(start, end));

// Measured 2026-11-17 14:41, Edge over Windows WebAuthN, attestation: 'none' (the default).
const MEASURED =
  'a363666d74646e6f6e656761747453746d74a068617574684461746158e4' +
  '49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763' +
  '41' + '00000000' + '00000000000000000000000000000000' + '0060' +
  '34a746d3cd3d745c3eff070e2bfcea4f1c5fc1148f09334afededb0d320c3ed9' +
  'e0c0f4ade1957e32756b6e68636340c3c7f50bd96806856d7419d3d9d4d33ab2' +
  '7131cfc9395b4550c7c3bd1265fc69c5a67bc90a28cf0b2287566913d3e9c878' +
  'a50102032620012158208d4cc021d90cccd027c11694feba03b74688e99ffdacf1' +
  'b3dca78fc0d08e0965225820961afd65baa51565794ab307dd9646347c51545888' +
  '48d71cb5804e68e6799e80';

const raw = Buffer.from(MEASURED, 'hex');
if (raw.length !== 258) throw new Error('measured length ' + raw.length + ', want 258');
const ab = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);
const dec = decodeAttestationObject(ab);

if (dec.fmt !== 'none') throw new Error('fmt ' + JSON.stringify(dec.fmt));
if (dec.attStmtMembers !== 0) throw new Error('attStmt members ' + dec.attStmtMembers);
if (dec.attStmtKeys.length !== 0) throw new Error('attStmt keys ' + dec.attStmtKeys);
if (!dec.authData) throw new Error('no authData member');

const ad = Buffer.from(dec.authData);
if (ad.length !== 228) throw new Error('authData length ' + ad.length);
if (ad.slice(0, 32).toString('hex')
    !== '49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763') {
  throw new Error('rpIdHash ' + ad.slice(0, 32).toString('hex'));
}
if (ad[32] !== 0x41) throw new Error('registration flags 0x' + ad[32].toString(16));
if (ad.readUInt32BE(33) !== 0) throw new Error('signCount ' + ad.readUInt32BE(33));
// Windows zeroes the AAGUID when it answers for 'none'; our own AAGUID is 6f98433e-...
if (ad.slice(37, 53).toString('hex') !== '0'.repeat(32)) {
  throw new Error('AAGUID ' + ad.slice(37, 53).toString('hex'));
}
if (ad.readUInt16BE(53) !== 96) throw new Error('credentialIdLen ' + ad.readUInt16BE(53));
if (ad.slice(55, 55 + 96).toString('hex')
    !== '34a746d3cd3d745c3eff070e2bfcea4f1c5fc1148f09334afededb0d320c3ed9e0c'
     + '0f4ade1957e32756b6e68636340c3c7f50bd96806856d7419d3d9d4d33ab27131cfc'
     + '9395b4550c7c3bd1265fc69c5a67bc90a28cf0b2287566913d3e9c878') {
  throw new Error('credentialId differs from the one create() returned');
}
if (ad.slice(55 + 96).toString('hex')
    !== 'a50102032620012158208d4cc021d90cccd027c11694feba03b74688e99ffdacf1b3dca78f'
     + 'c0d08e0965225820961afd65baa51565794ab307dd9646347c5154588848d71cb5804e68e6'
     + '799e80') {
  throw new Error('COSE_Key is not the canonical EC2 map');
}

// And the shape a 'direct' registration must produce: fmt "fido-u2f" with a non-empty attStmt whose
// x5c is an array holding a byte string - a nested container between the top level and a byte
// string, which is what a walker taking a container's head argument as a byte length gets wrong.
function head(major, arg) {
  if (arg < 24) return Buffer.from([(major << 5) | arg]);
  if (arg <= 0xff) return Buffer.from([(major << 5) | 24, arg]);
  return Buffer.from([(major << 5) | 25, arg >> 8, arg & 0xff]);
}
function text(s) { return Buffer.concat([head(3, s.length), Buffer.from(s, 'latin1')]); }
const cert = Buffer.alloc(300, 0xAA);
const directParts = [
  head(5, 3),
  text('fmt'), text('fido-u2f'),
  text('attStmt'), head(5, 2),
    text('x5c'), head(4, 1), head(2, cert.length), cert,
    text('sig'), head(2, 4), Buffer.from('sig!'),
  text('authData'), head(2, ad.length), ad,
];
const direct = Buffer.concat(directParts);
const dab = direct.buffer.slice(direct.byteOffset, direct.byteOffset + direct.byteLength);
const ddec = decodeAttestationObject(dab);
if (ddec.fmt !== 'fido-u2f') throw new Error('direct fmt ' + JSON.stringify(ddec.fmt));
if (ddec.attStmtMembers !== 2) throw new Error('direct attStmt members ' + ddec.attStmtMembers);
// A fido-u2f attStmt is {sig, x5c} per WebAuthn 8.6. x5c is an array, so what it shows is how many
// certificates it carries; the sig shows its byte length.
if (ddec.attStmtKeys.join(',') !== 'x5c=[1],sig=4B') {
  throw new Error('direct attStmt keys ' + ddec.attStmtKeys.join(','));
}
if (!Buffer.from(ddec.authData).equals(ad)) throw new Error('direct authData bytes differ');

// And the assertion decoder on a 37-byte authData with a known counter.
const asrt = Buffer.alloc(37);
asrt[32] = 0x01;
asrt.writeUInt32BE(1002, 33);
lines.length = 0;
describeAuthData(asrt.buffer.slice(asrt.byteOffset, asrt.byteOffset + asrt.byteLength), 'ad');
const joined = lines.join('\n');
if (!joined.includes('signCount 1002')) throw new Error('counter wrong: ' + joined);
if (!joined.includes('UP')) throw new Error('flags wrong: ' + joined);

console.log('extractor ok: measured 258 B decoded (fmt "none", empty attStmt, 228 B authData,'
            + ' zeroed AAGUID, 96 B credential id); direct-shaped object with nested x5c decoded;'
            + ' describeAuthData read signCount 1002 and UP');
