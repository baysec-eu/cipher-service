// Authenticode + .NET metadata test. Run: node tests/peSignDotnet.test.mjs
// Fixtures (gzip+base64):
//  - SIGNED_FULL: tiny MinGW PE signed with a self-made test PKI: SHA-256 Authenticode
//    signature (RSA, self-signed leaf valid 2020-2023), SpcSpOpusInfo, RFC 3161 token
//    signed with ECDSA P-256 (2022-06-01T12:00:00Z), nested SHA-1 signature with a
//    PKCS#9 counter-signature (RSA TSA).
//  - SIGNED_NOTS: same file and leaf, no timestamp / no nested signature.
//  - TINY: the unsigned original.
//  - T1: C# assembly built with Roslyn (P/Invoke, user strings, two manifest
//    resources, ConfusedByAttribute marker, short type/method names).
// Expected values come from reference libraries (LIEF authentihash / signature
// parsing, openssl, System.Reflection.Metadata), not from this implementation.
import { gunzipSync } from 'zlib';
import { webcrypto } from 'crypto';
if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
if (!globalThis.btoa) globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
if (!globalThis.atob) globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');
const A = await import('../src/lib/binary/authenticode.js');
const D = await import('../src/lib/binary/dotnetMeta.js');
const R = await import('../src/lib/binary/derReader.js');

const SIGNED_FULL_GZ_B64 = `
H4sICEiMGWsCA3NpZ25lZF9mdWxsLmV4ZQDtWAdcU9nSvzcJEEIILWAAgdA73lAUUSF0VEqoamQfkCU0kZKEtopCxAAKLuIKApYAgiyIgKCgoiKKsCLoKkV3
sSsgTRR5FAvvUlwi69vd7z1/3+9732Pyu7l35k7OOTNn5j9z4kBNA5AAAKDga2oKAGqAWSIDf05x8IVTOI8DqgRbFGtA+xZFt4BAJjGMEerP8NlK/NYnJCSU
RaTRiYyIEGJgCNHKyZW4NdSXricsjFGZG4NiDQC+HD5AKUV6y6dxhwE9hBACoQMgYAY9JxSdu+ClgZ94xOy6p4lvRhkm71ljjsJ3JOANqxLnf8/7IDpvhyiv
URQACOblIQDATt9xAHAID/zLZExZMM8C0mPRo1mz0/1m22/GzRFsibcew9eH5TO3P8Q5Pf7P9eB3ZL2wWT3snA2f+ZJXL3pWD/1p06f1MF/QC5zVC57z0Ywe
9vd6wCL9R5HdrgFCo5UKVgt+3muvgrXbdY1gN6UqB29k2jRNqYrPPIooJCw66/8h2VpamhA1bB3dNYkkIz2SHrTg/dQc/TN+kf7DCa41sqLAInL/lxKIAgGU
0qIf/ltJgzL/7EmZ7VO/2CdQ/piPAa2jA1kURui3dCZzrkdcb+3iaG1voK/nGxy86On/mzRzpkEgAIiN5/ALanHsOGPCoACCy8ZHwSImAgRJIpAwv6A3xw6k
I1EIkA+Aovkx2vwwcLBXIEAUNwgKgAx4JCKQKhIEuMQ8+bilwOqZjxNAA5hAKHx4oAMs+DKd/kCkBeOiiCEy/XrKKb+uSrhTcDPzCP7HKgFUwIfHTsJeZS32
34wSmFw2chnERmpDbIQEF4kAEQiEKDg9yty6QSF4ddYkIUiQH+mO4pdAUOxJeEh8msFghSx8Ypj0b4ludCaLRITkp6VI7BIeKdESPpwSXQP9Q+gMSH6JsD4E
r5EEzRAVZg142K81DRtU4jUAdgOSDYrA2wFiEGwQBC7ul9zT+uZFypOO5ijfG4d7EzRBkfznCFwFx4bSNXzsJO5aquoL54ehSIm7+q6DO7fppmsarrRc/e5x
0RBe903Lu/G4WuUPxDp6kbpCUPnWiF65JT4fVpa13i44kFGv2CIZpULZWGKHNsC935zCvLthSFZzC9fuypMLeMUev1PB2E6t5DqxN/kXWIkHy+/fbryNzmYI
5XRbmXmlbChGWuo1DY5NPunz4pw/UHLGhF1ZjRdi1rOP7HPdI25clzj8RqGOs0Q3YHzDK5RnQ7lNWtuBoOb0NWB3QSX1xLmujjXbxEs11dCP8hsEs56DzopH
JpoHq9oMu9LNiBvFzZXLu/P7TYEYBBxLYL4qpAxhYU/KSYDgFAoBAZDENKeKwkIYfjQcenx8AkjkgkhATvvPHrO5lnzL76cOiiHtoQXuKu7EaNDd1bqtpy8V
OGLr83DBLpb5UkIZ3/3sn7T8h6x9jfisjJIqx0mDyG+uW7Y0aSe6ydc4Hrt7//GxMx3nCtEKF7EPK95v26TsMqlVKLkmM3lTOOtdNpOmRl7rK9RGG3sbdGNb
LFkySWVbNGvqQGRPUm3o/t0SpSnoa2ZbGvzXhRyxuZS7D8ld861UcEWeOAe/21yIWJCBRpbL9+rG3nFS7G63pWXgPfXOuQ54xOPKazO3h+VXpu2xstWALORG
kUZGD99eSG2Pihu0bhONfVbTCGHCiZu38Ac+jY+ncEPVHn1cqdqvONTllEO+ZUX7RlYvzIrEFj0FsUWL4USG1n+loP2UdTy5y40vgqR/874gkoTlxQho2fwr
FEkJRQRes7zcvz8RnFa5qSG3xNO9rdcrB0rvff7+zEniox+OaUNUnp9jSfbQOq5GnBpgCQQCYUAAjCAMgAi4wXcmjCdEuNYwYHTxh799gK25MO4EsFhhTJNl
y+jRPlvDgul6gSGRPsGBvssCQ/xCF6Qbig0CsRGxmVe3Xw0S3R66HZ3jOb4T2yFxz+f9axnDrNIzodEqvt6tuFI7Q9fdUuqnHz1RufVTL1UocgknE0XpScdo
cS7fPy9tL22hmOTXCcrlaaww2YMJasnr7EG3vu8m+fd4MnXIAk1v5YLWWE00E4P7lc6Wu0ey0oDiEYJmmwsxcJK4DuVacJ62mq9a0eGpoGJlnGm9zgrvK1Kl
2ODEEPKDl+bhyxx2HuQ+cVp6huHZbRssduoUi+6SLSefnlR7B+lPIjdW6lXR76ZW1b5zJGse6ln78FYxxqYfpRpVeSpgBLpOlcGV2HgoaW71v4JleDxRE9iP
MdA+NfrQw1WAcFMxKDI+l41LhnE19TenI5EgiY2MhWUxnxUFZBAs8kOAyN8XhfiT/EKf9lgULgvxh1HxWVB8Bhx4/CgtJAr8At7X1W0Gv9NYl52SOVF44ZDY
PWVSy7GuF2399xhnKcqn04URoBZBRB/S14eWQySS/gzwcq2OW0DkvxLHsnBEzsSxOG8cu7maE60tuWwwC8bYg/C1aq6SEBHTWAKb0LoGhUT8+1N8oYIY8LJf
YYZNMAwKzKwYAc4tHQkKIC0AVGyW6Ao+KUK4oU+QlBrD0cSjfO8OCYNKydikojqOUZLtjvJna4qpl5hLrUh3gfiQmwMlQqe91CQ9BtSEqTVaAyf+GuKieT2G
tINrL4LIqqPiL0b84iQ8kmwemexX4S05tt3ub7ofyKnFU5kdvk4IRWB0ElP3qmhnuferi5Rs/u6m8z+Iiw1Lx/6oFDi2LtGtpYrEBhFQ/NQ0ZNn8+16a2dkF
aOUAyfCClfBnofs7tMqVMiwIiHpTYpssaiaI3kDY+2LPeeG8JEdO/Q7jKCOxSl4voOwgG9jE+8vt+duFwtwnxnaUfbxne/IXT8KSsym1EzWd32XQ87rKYJU9
pvoJOT/hCI81OhnxIqZHzX29yF37C8kiattkwriNIxAb83YeBVFwQmKew7LHnyUk5mdY1DLdpU17iU8bh0TIwMkY8FmHRoU2/msdmiLPmCg8SppaHdfXuNd9
ssR4XJ1zO5r63oHL5vdY7MgWO7LFjuwvd2RwuijD6SI0ly7QQidB5n8ljpfCCDYTxxILEc/F1fxPS89XmOLP0uQO48A5Y6LPDhfLojP9Gkyvl/smxBh8Zaud
8jYTiuuzGT43N7h+bBB0tx0uy6s+42yrXRsuqy2fbtlUnTaCX5+03tF6Q6zx2ev5J/voqazlmlUu1a76zjuHK2Ja3DdqVCiX/0K1KBCTjpVre7Py9rCh+2Ha
RrXDLY0qa5SPi6vreNgrkEP4AJunhwquhA8Yv97l6Gwx/vPlc1llD9LbHVQgpwRDdPPxnVrR+Ivd6cMYyUcpqqFbLIgVxSMrbgw+I2iX4RPcvSTWv98JRbUm
5Fx+eenv1U+chy07T9xKvyyvfu6J0/OjgQ90bkvr7+1rMHMvcvU+66PK7RPQAt0idF96D1uL9oD/gzRBfylNfMMiwrebvpDb09decVq5PtzeoQbBv8olzO1O
SlyuU611d6wtX4i1PyhHkC6RSum/SzCRHi+KvEkdklcfb7drechMzuZQONYVH8MdmhDHLH+tpMdw0uJfnLbLgjrMnUFPyc1Ox620wkVbDq0PW1UrWkpdopCY
qVg9EttkUtIRkCicc7N0oEAEN/xQLL8wHxL0WdvVodMbR2oQQFRK9SYejrtxKQY9qLvq7b6qZpb6iq0ORdqNWbI7KdV9x3cnOy5TeGybT3hZOmVQMey756qM
/uvquCKy3xDtcdit1iT3DOwKi+sGQw9w0rR2h1N8Z61Bx9KVveKD987JlWKA8d4M6ngk3H+Owqny+qsfXOZLGtyj/tGhRZm3DZBC4bvvXaw4iV3l3yq4ulQ3
K21MRzPX9X/5oGLNVtV/40R85pYcMhkssCO70OjyjqdD13rKKnNGUztfKSSkVAw3BiU9azj/VC3ejI5a0VXPdr+1UeuV0iNh8oEb0YTjbgfBt9cTC9Exee6H
reOl84zevH56wTXd2kr1cuGk6XeDzpUxNMPOfSbpG5yaaSb9XKOxzeHJe/McVjmOOueU2k6WnDwq1/395EdipLj6RPxeC+mGnyWqFUXM4pWbXLe5gqPbt5ij
CVsPtshsi+oCu66VapbVRDBfed9sadrArpFY3m/YdF3hb+/klgWslCryJ8ldbdRrf83Xd14jc6Rnk6A+roZDDZNB3KfuGkvpaHtlmrJPbWnr8tpQP9uRSaPc
v3Nz2eBjGGG65neGH24WW2DRT9NxYvsVgG0GkXli5BuIwBsiQvPtFwgtnX/DRxKBMZf3oPK7+BmgXZIw7TjUsWtt6aPB55SCVbqQ9Bf2+Hud8SsRB28lHE7o
43a6S6ROVOz+0Su1LBvlWyjEkD2OxvzY7NkhG8FFn+rVOqEvFkQbkW97XrNOC3fuGhqfT9DGaFrU0syWRlEH0z4eBUIZR6hLz6qHXkcrBDwf/kWgbS0NNfjx
rdxLmvmBSUe1dTWqSho+Zsb2+pWHus8Cxda/9ia8HHoRM4WWBN4SO0rQCsayB9rHN9oy6PfeDyWYxIV9IEgVTq2U0jDevWXjA10fpI0s2Z7SJMkMvFpesD9X
vznmij3XqSVg72R4oW+/1Quve37mmf29I0Ue6q2S/TkMFWc+885DqVfGVLovHOw9GfrOOGtCZ1d5PaCTu7pd0fzEgMzs/5L/AOfyYoKYIgAA`;
const SIGNED_NOTS_GZ_B64 = `
H4sICEiMGWsCA3NpZ25lZF9ub3RzLmV4ZQDtV3lQU0cY33cQQvIICCh4AC9cckh4EaxHRaOcKkIE8UAcCBIhMSSYRMQiI0SNaNEiKhSpNcKgVgRRoF5ovfEC
rSDWqUWxClTUeo4Xlm4gSkptO9Pxj1r5vdm3++3+3r7v+3b3293JEVkAAwDgMHV0ALAPdIEH/hlpMLFsD7BAhVENex8SVMOeGi9SkIlyWZxckEDOEUilMiUZ
IyTlC6SkSEr6hoSRCbJYIcfYmOGg64PvB0Cs2gDYZfaf96bfB4CDMlF0CEChQNdVmuoSVA15I6Ndemth0EmGiO4y5muYYyAaUsnu7/ULpt12mOobxQdAoi9T
ABDanAVVoYF/jRH8Hv/pAY5SmKzs+t1b294apwO0JJojjxUoBbrxIXW8HnrBNh4nsYtH6Gz4gy/1ecldPPqbQdfyGO/gibp4Ep2POnnEn3mgFx8UApfetar2
dSBcYfnzIAcicOkJq8AOR2s4kFladDiadRZNbJf1Out/iAAfn1Gkc0BwuAvJHcbhcqge7R06/JXciw8ccK8ZaAp6I/dHCgRHAG7X64ePFc787nIkv+uc+s5z
Av/v5UWIX7JIyZfL5ggVCt0ZcZJfaLBfkOdQTqxE0uvp/yY67zQoCiiVwQuakas6UP3MGDFENSqDO7CqGUUQrgllTDOKVgciQgxHEQNAJdMYbjQYOFTDUQTX
iKl4ylOvxoRyxBCgIQts0gaB0Z1PCIgBCiCDlwchUMI0RvtQ3B794qR0QBvHPvPHT5ddKjqfu8nimwpDPP71jRDjqF01QbOfWik0KsyDUmFulAo112AogqKo
KaLtRac3woTa+XGZlBENC8dp5ig/iGtBmWkFBsEcL1ikEM4hpwoVSi5J2WhrMcJSr5b0gZdTMkwUJxXKKRtL46EU1JFLdSICip564vv6jQqx0zcAugFTISZw
OBAGqkIQcGht31W1j25nNjWcWxh79qvWZS6ISeEtlLVb7c+/9mDzTtaJ1Y63pzTKMPO6oWH3lqS4Z7t4jfQZ/erG9vsW7o9qXj1Pq7J/TR4Rbh9sKy5LWNBq
bSl4PXJX7cWidTnH2DV9FzrwZxQH0j1Z7bMyFXXT7w90macJPNp00ILdMrdUQlxxXXmkz6PCg8oVG8quXqy+SN8oZ+Y3+46Nypy+A/PhnL737GXTnSj1gXXF
laNU5XstmIpjqk1rwlaZjTiy4sEj2yNqS/f459N/xSNPlvln1a8Tn8v2RpqLyiO27b/W4J1iVuLiRL9eeNIo7xYyhb3pxbl7FfVe17LHkjPMxtmXNRe2jQGL
UDiXkEJHyp4ioCetzRGkA0cpQJlrJUecoBg0Opx6BgaGGNZjJmBa/wUxZlXxLsw908D3imkczzrO2vZUXDfavXbP4aJg4lgBSxLqU9iPmfPZ93EZn6zPW1Nt
kZdTXBH80jNp9imfmtNuK6ba7AveXHf1xubKhv1b6baHiMbd7Skz7UNfum7t6527cuZ85auNihgn3oRYZn3MsyfisympvL4ZDinJyo51SS0ZVbK1y81LMukn
xs47GTdRusn/8JY1mMZ7Tj/J7gIztcXycUyyKIeOldm0uqdeCmE3Xw6IybGI5OwPuzstnVVWlbs4sbA8a5VvgDM13vopNmxY45ODqy8vTLvnV2+a+vO+aoox
n5w1jya6mZ7O18icrv820rGNff9aSD7vgm/M7IGcRF+uCmXD5WINFzI16T1N2jerTm/tatK3U/3fet8I4xL6MYLy6G7CuXY4CR4qo8K/2CbJKp95cktxZHh9
a1Q+ld16q71yJ3l9/WY3KkLvc4IbRE3UOKc5AR8gAokgHkYQOSDBVJgrYDwh4V4jh9ElDr4FIGELjDvxSmWiYpSHhzBZkJAoEXJE0iSBRBTrIZLOlfVYbrgK
AakLUnOPLz4uNl0sW0zPj3y+hGgw/0HQ/nCAV15JpSzZITa6llUS6BW2vN/gPdebHC6caY1gJlmqc3F+SzbDVf3d1QP9g/qPZ2fMvYJYFzgPH7WKIa4puNJC
r21v5sa1RCqG8AxPP7EWe/u+OEdK2uy+LQtPUmaBHY+tXOpDSdFLciIeVnQgZrTBXvbkm0bs8rQxx4YMjz7ar4SQrJDyfvpl3HyPyUs2aJpCBlXKI5sDJH1K
S5XC0I3WNtkZVZewOC6vupxTIaxbXVH1Kpjn8mXLhMYLOxj+bbjjwvLS+MfUqYgBrGL/aXYuCXFHCfm0JifDtQxPt9KnjdPCDK3Os8VJ6XAL+B3/a/ytCBQA
AA==`;
const TINY_GZ_B64 = `
H4sICCKMGWsCA3RpbnkuZXhlAPONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKL
f7BCbn5Kqh4vL5cK1IwAVwaGlDZWBqUeyWyYuR8Y9Ji4mZh0GJiAHA6ooAAUA53GCOMzQdwNAqxgxUCQAPHMPCDNzJAAVKqA0I/MEED4QwDZUwEMDDnIfAMG
Bh4GyoFFAJo9aECvJLWiBGId3G9wz0EB0CcJekUpiSWJ0PhRgKpjQ1UHlHPQK4Co44H6ASUskdVVQNRxwCIdpI4Li7pMiLocaBiB1fFgqmMYBUMKeDS/kTju
osKjBWR3+6jweDQfkfD4ryoLjMgJIPBfVQjM5JdvGQ2sYQjcnZ2tFDTc/UI1FQxN9Qz1DNDk/0MBLv4oGOIAWNdICzCMltwjFDCyMDKwKI2Gw0gFGgEIdkwA
pJ2KtZ0QgJ9fyehakVkSUJSfnFpcDG0jersG+bn6GBvppeTkjIb04AQAbhDqXgAOAAA=`;
const T1_GZ_B64 = `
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`;

const un = (b64) => new Uint8Array(gunzipSync(Buffer.from(b64.replace(/\s+/g, ''), 'base64')));
const SIGNED_FULL = un(SIGNED_FULL_GZ_B64), SIGNED_NOTS = un(SIGNED_NOTS_GZ_B64), TINY = un(TINY_GZ_B64), T1 = un(T1_GZ_B64);
const b64 = (u) => Buffer.from(u).toString('base64');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w}\n   got =${String(g).slice(0, 300)}`);
}
const NOW = '2026-01-01T00:00:00Z';

// ---------------------------------------------------------------------------
// DER reader
// ---------------------------------------------------------------------------
{
  eq('der: OID decode', R.decodeOID(Uint8Array.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02])), '1.2.840.113549.1.7.2');
  eq('der: OID name', R.oidName('1.3.6.1.4.1.311.2.1.4'), 'SpcIndirectDataContent');
  // indefinite-length BER: 30 80 02 01 05 04 02 aa bb 00 00
  const ber = Uint8Array.from([0x30, 0x80, 0x02, 0x01, 0x05, 0x04, 0x02, 0xaa, 0xbb, 0x00, 0x00]);
  const p = R.parseDER(ber);
  ok('der: indefinite length parsed', p.root && p.root.indefinite && p.root.end === 11 && R.childrenOf(p.root).length === 2);
  eq('der: integer', R.decodeInteger(R.content(ber, R.childrenOf(p.root)[0])).value, 5);
  const ut = Uint8Array.from([0x17, 0x0d, ...Buffer.from('220601120000Z')]);
  eq('der: UTCTime', R.decodeTime(R.parseDER(ut).root, ut).iso, '2022-06-01T12:00:00Z');
  const gt = Uint8Array.from([0x18, 0x13, ...Buffer.from('20220601120000.135Z')]);
  eq('der: GeneralizedTime with fraction', R.decodeTime(R.parseDER(gt).root, gt).iso, '2022-06-01T12:00:00.135Z');
  const bmp = Uint8Array.from([0x1e, 0x04, 0x00, 0x41, 0x4e, 0x2d]);
  eq('der: BMPString', R.decodeString(R.parseDER(bmp).root, bmp), 'A中');
  ok('der: truncated input returns null root, no throw', R.parseDER(Uint8Array.from([0x30, 0x82, 0x10])).root === null);
  const deep = new Uint8Array(400); for (let i = 0; i < 200; i++) { deep[2 * i] = 0x30; deep[2 * i + 1] = 0x80; }
  let threw = false; try { R.parseDER(deep); } catch { threw = true; }
  ok('der: deeply nested garbage does not throw', !threw);
}

// ---------------------------------------------------------------------------
// Authentihash (reference: LIEF authentihash)
// ---------------------------------------------------------------------------
{
  const h = A.computeAuthentihash(TINY);
  eq('authentihash unsigned md5', h.md5, 'e47ebf8c6f4448510086018e98ca60a8');
  eq('authentihash unsigned sha1', h.sha1, '04195ab780eac78b55faab38f82786d0785afc4d');
  eq('authentihash unsigned sha256', h.sha256, '6e1aeb2e238cdb3b84d2a5cc979d14a9b4070468fde04f0d5fafcd4c5df51873');
  eq('authentihash signed == unsigned original', A.computeAuthentihash(SIGNED_FULL).sha256, h.sha256);
  const tampered = SIGNED_FULL.slice(); tampered[1040] ^= 0xff;
  eq('authentihash tampered .text (LIEF)', A.computeAuthentihash(tampered).sha256, 'b6806fc717efb148993682472cb592343957df2cda47846c6c63aebb316cdba3');
  const appended = new Uint8Array(SIGNED_FULL.length + 8); appended.set(SIGNED_FULL); appended.set(Buffer.from('APPENDED'), SIGNED_FULL.length);
  eq('authentihash appended after cert table (LIEF)', A.computeAuthentihash(appended).sha256, 'dbcd58fa8b46266ce4d85166cd8ffc2ba163f956b4c10e8cd179594f11ac0b00');
}

// ---------------------------------------------------------------------------
// Authenticode structure
// ---------------------------------------------------------------------------
{
  const r = await A.parseAuthenticode(SIGNED_FULL, { now: NOW });
  const all = A.allSignatures(r);
  ok('signed: signed=true', r.signed === true);
  eq('signed: one WIN_CERTIFICATE', r.entries.map(e => [e.revision, e.type]), [[0x200, 2]]);
  eq('signed: signatures incl nested', all.length, 2);
  eq('signed: digest algorithms', all.map(x => x.sig.fileDigestAlgorithm), ['sha256', 'sha1']);
  eq('signed: embedded digests (LIEF)', all.map(x => x.sig.fileDigest), ['6e1aeb2e238cdb3b84d2a5cc979d14a9b4070468fde04f0d5fafcd4c5df51873', '04195ab780eac78b55faab38f82786d0785afc4d']);
  eq('signed: digests match', all.map(x => x.sig.fileDigestMatches), [true, true]);
  const s = all[0].sig.signers[0];
  eq('signed: signer', s.signerSubject, 'C=PL, O=Baysec Test, CN=Baysec Test Code Signer');
  eq('signed: signer serial', s.sid.serial, '1001');
  eq('signed: opus', [s.opus.programName, s.opus.moreInfo], ['Cipher Test Program', 'https://example.invalid/info']);
  ok('signed: messageDigest attribute matches', s.messageDigestMatches === true);
  ok('signed: RSA signature mathematically valid', s.signatureCheck.valid === true, JSON.stringify(s.signatureCheck));
  const ts = s.counterSignatures[0];
  eq('signed: RFC 3161 timestamp', [ts.kind, ts.time, ts.signerName], ['RFC 3161 timestamp', '2022-06-01T12:00:00Z', 'Baysec Test TSA EC']);
  ok('signed: timestamp imprint + token digest match', ts.imprintMatches === true && ts.tokenDigestMatches === true);
  ok('signed: ECDSA P-256 timestamp signature valid', ts.signatureCheck.valid === true, JSON.stringify(ts.signatureCheck));
  const ns = all[1].sig.signers[0];
  eq('nested: PKCS#9 counter-signature', [ns.counterSignatures[0].kind, ns.counterSignatures[0].time, ns.counterSignatures[0].signerName], ['PKCS#9 counter-signature', '2022-06-01T12:00:00Z', 'Baysec Test TSA RSA']);
  ok('nested: counter-signature covers signer + valid', ns.counterSignatures[0].imprintMatches === true && ns.counterSignatures[0].signatureCheck.valid === true);
  const c = all[0].sig.certificates[0];
  eq('cert: fields (openssl)', [c.serial, c.notBefore, c.notAfter, c.publicKeyType, c.publicKeySize, c.signatureAlgorithm, c.selfSigned, c.isCA, c.extKeyUsage],
    ['1001', '2020-01-01T00:00:00Z', '2023-01-01T00:00:00Z', 'RSA', 2048, 'sha256WithRSAEncryption', true, false, ['codeSigning']]);
  ok('cert: thumbprints are hex', /^[0-9a-f]{40}$/.test(c.sha1) && /^[0-9a-f]{64}$/.test(c.sha256));
  eq('checks', [r.checks.fileDigest, r.checks.signatureMath, r.checks.trust, r.checks.revocation], ['match', 'valid', 'not verified', 'not verified']);
  ok('finding: self-signed leaf', r.findings.some(f => f.severity === 'medium' && /self-signed/.test(f.message)));
  ok('finding: expired but timestamped', r.findings.some(f => f.severity === 'info' && /expired.*timestamp/.test(f.message)));
  ok('finding: nested signature', r.findings.some(f => /nested signature/.test(f.message)));
  ok('finding: signer names', r.findings.some(f => /Signer\(s\): Baysec Test Code Signer/.test(f.message)));
  ok('result is JSON-serialisable', (() => { try { JSON.stringify(r); return true; } catch { return false; } })());
}
{
  const r = await A.parseAuthenticode(SIGNED_NOTS, { now: NOW });
  ok('no timestamp: expired and no timestamp finding', r.findings.some(f => f.severity === 'medium' && /no timestamp/.test(f.message)));
  const r2 = await A.parseAuthenticode(SIGNED_NOTS, { now: '2021-06-01T00:00:00Z' });
  ok('no timestamp, still valid: low finding', r2.findings.some(f => f.severity === 'low' && /no timestamp/.test(f.message)));
}
{
  const tampered = SIGNED_FULL.slice(); tampered[1040] ^= 0xff;
  const r = await A.parseAuthenticode(tampered, { now: NOW });
  eq('tampered: fileDigest check', r.checks.fileDigest, 'MISMATCH');
  ok('tampered: high finding', r.findings.some(f => f.severity === 'high' && /does NOT match/.test(f.message)));
  ok('tampered: signature itself still valid', r.checks.signatureMath === 'valid');
}
{
  const appended = new Uint8Array(SIGNED_FULL.length + 8); appended.set(SIGNED_FULL); appended.set(Buffer.from('APPENDED'), SIGNED_FULL.length);
  const r = await A.parseAuthenticode(appended, { now: NOW });
  ok('appended: reported', r.appendedAfterCertTable && r.appendedAfterCertTable.size === 8);
  ok('appended: high finding + mismatch', r.findings.some(f => f.severity === 'high' && /appended after the certificate table/.test(f.message)) && r.checks.fileDigest === 'MISMATCH');
}
{
  // corrupt one byte of the outer signer's encrypted digest
  const r0 = await A.parseAuthenticode(SIGNED_NOTS, { now: NOW });
  const certOff = r0.certTable.offset;
  const bad = SIGNED_NOTS.slice();
  // locate the 256-byte RSA signature: last OCTET STRING 04 82 01 00 in the blob
  let pos = -1;
  for (let i = certOff; i + 4 < bad.length; i++) if (bad[i] === 0x04 && bad[i + 1] === 0x82 && bad[i + 2] === 0x01 && bad[i + 3] === 0x00) pos = i + 4;
  bad[pos + 100] ^= 0x01;
  const r = await A.parseAuthenticode(bad, { now: NOW });
  eq('corrupted signature: math INVALID', r.checks.signatureMath, 'INVALID');
  eq('corrupted signature: digest still matches', r.checks.fileDigest, 'match');
}
{
  // duplicate the WIN_CERTIFICATE entry and grow the security directory
  const r0 = await A.parseAuthenticode(SIGNED_NOTS, { now: NOW });
  const { offset, size } = r0.certTable;
  const two = new Uint8Array(SIGNED_NOTS.length + size);
  two.set(SIGNED_NOTS); two.set(SIGNED_NOTS.subarray(offset, offset + size), SIGNED_NOTS.length);
  const dv = new DataView(two.buffer);
  const lfa = dv.getUint32(0x3c, true), opt = lfa + 24, ds = opt + (dv.getUint16(opt, true) === 0x20b ? 112 : 96);
  dv.setUint32(ds + 36, size * 2, true);
  const r = await A.parseAuthenticode(two, { now: NOW });
  eq('two certs: entries + signatures', [r.entries.length, r.signatures.length], [2, 2]);
  ok('two certs: medium finding', r.findings.some(f => f.severity === 'medium' && /2 separate WIN_CERTIFICATE/.test(f.message)));
}
{
  const r = await A.parseAuthenticode(TINY);
  ok('unsigned: signed=false, authentihash present', r.signed === false && r.authentihash.sha256.length === 64);
  // robustness: truncations of the signed file never throw
  let threw = 0;
  for (const cut of [100, 400, 1024, 3584, 3600, 4000, 6000, 8000, SIGNED_FULL.length - 1]) {
    try { const x = await A.parseAuthenticode(SIGNED_FULL.subarray(0, cut)); if (!x) threw++; } catch { threw++; }
  }
  ok('robust: truncated signed files never throw', threw === 0);
  // random corruption inside the PKCS#7 blob
  let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
  threw = 0;
  for (let k = 0; k < 60; k++) {
    const m = SIGNED_FULL.slice();
    for (let j = 0; j < 8; j++) m[3584 + (rnd() % (SIGNED_FULL.length - 3584))] = rnd() & 0xff;
    try { await A.parseAuthenticode(m); } catch { threw++; }
  }
  ok('robust: 60 randomly corrupted signatures never throw', threw === 0);
}
{
  const rep = await A.peAuthenticode(b64(SIGNED_FULL));
  ok('report: title + scope lines', rep.startsWith('PE Authenticode signature\n====') && rep.includes('Trust (root store / policy):      NOT verified') && rep.includes('Revocation (CRL / OCSP):          NOT verified'));
  ok('report: timestamp + nested', rep.includes('RFC 3161 timestamp:') && rep.includes('WIN_CERTIFICATE #0 > nested #0'));
  const rh = await A.peAuthentihash(b64(TINY));
  ok('report: authentihash', rh.startsWith('PE Authentihash') && rh.includes('6e1aeb2e238cdb3b84d2a5cc979d14a9b4070468fde04f0d5fafcd4c5df51873') && rh.includes('(file is not signed)'));
  ok('report: error on non-PE', (await A.peAuthenticode('68656c6c6f20776f726c64')).startsWith('Error: '));
  ok('report: error on empty', (await A.peAuthentihash('')).startsWith('Error: '));
}

// ---------------------------------------------------------------------------
// .NET metadata (reference: System.Reflection.Metadata dump of T1)
// ---------------------------------------------------------------------------
{
  const r = D.parseDotnet(T1);
  ok('dotnet: detected', r.isDotNet === true && !r.warnings.length, JSON.stringify(r.warnings));
  eq('dotnet: CLR header', [r.clrHeader.runtimeVersion, r.clrHeader.flags, r.clrHeader.flagNames, r.clrHeader.entryPointToken], ['2.5', 1, ['ILONLY'], 100663304]);
  eq('dotnet: entry point name', r.clrHeader.entryPoint.name, 'Baysec.Test.Injector::Main');
  eq('dotnet: metadata version + streams', [r.metadata.version, r.metadata.streams.map(s => s.name)], ['v4.0.30319', ['#~', '#Strings', '#US', '#GUID', '#Blob']]);
  eq('dotnet: table row counts', Object.fromEntries(r.tables.map(t => [t.name, t.rows])),
    { Module: 1, TypeRef: 11, TypeDef: 5, Field: 2, MethodDef: 14, Param: 24, MemberRef: 8, CustomAttribute: 6, StandAloneSig: 3, ModuleRef: 2, ImplMap: 4, Assembly: 1, AssemblyRef: 2, ManifestResource: 2 });
  eq('dotnet: module', [r.module.name, r.module.mvid], ['t1.exe', '73b696ba-f299-4981-99fb-1409993aedb9']);
  eq('dotnet: assembly', [r.assembly.name, r.assembly.version, r.assembly.culture, r.assembly.hashAlgorithm, r.assembly.publicKeyLength], ['t1', '1.2.3.4', 'neutral', 'SHA1', 0]);
  eq('dotnet: assembly refs', r.assemblyRefs.map(a => [a.name, a.version, a.publicKeyToken]), [['System.Private.CoreLib', '6.0.0.0', '7cec85d7bea7798e'], ['System.Console', '6.0.0.0', 'b03f5f7f11d50a3a']]);
  eq('dotnet: implmap', r.implMap.map(m => [m.function, m.dll, m.member.split('::').pop(), m.flags]),
    [['VirtualAllocEx', 'kernel32.dll', 'VirtualAllocEx', 320], ['WriteProcessMemory', 'kernel32.dll', 'WriteProcessMemory', 256], ['CreateRemoteThread', 'kernel32.dll', 'CRT', 256], ['NtUnmapViewOfSection', 'ntdll.dll', 'NtUnmapViewOfSection', 256]]);
  eq('dotnet: user strings', r.userStrings.map(s => [s.offset, s.value]), [[1, 'Hello from Baysec é中'], [43, 'adding']]);
  eq('dotnet: typedefs', r.typeDefs.map(t => t.name), ['<Module>', 'ConfusedByAttribute', 'Baysec.Test.Injector', 'Baysec.Test.Point', 'Baysec.Test.а']);
  eq('dotnet: method count + names', r.methods.map(m => m.name), ['.ctor', 'VirtualAllocEx', 'WriteProcessMemory', 'CRT', 'NtUnmapViewOfSection', 'Hello', 'Add', 'Main', '.ctor', '.ctor', 'Sum', 'a', 'b', '.ctor']);
  eq('dotnet: resources', r.resources.map(x => [x.name, x.size, x.visibility, x.location]), [['Payload.bin', 304, 'public', 'embedded'], ['notes.txt', 19, 'private', 'embedded']]);
  ok('dotnet: resource sniff', /MZ header/.test(r.resources[0].magic) && r.resources[1].magic === 'text');
  eq('dotnet: typeref nested name', r.typeRefs[3].name, 'System.Diagnostics.DebuggableAttribute/DebuggingModes');
  const title = r.customAttributes.find(c => c.type === 'System.Reflection.AssemblyTitleAttribute');
  eq('dotnet: custom attribute args', title.args, ['Cipher Test Assembly']);
  ok('dotnet: obfuscator marker', r.heuristics.obfuscatorMarkers.some(m => m.marker === 'ConfusedByAttribute'));
  eq('dotnet: suspicious P/Invoke', r.heuristics.suspiciousPinvoke.length, 4);
  ok('dotnet: high injection finding', r.findings.some(f => f.severity === 'high' && /process-injection/.test(f.message)));
  ok('dotnet: JSON-serialisable', (() => { try { JSON.stringify(r); return true; } catch { return false; } })());
}
{
  // .resources (ResourceManager) parser on a hand-built v2 stream with one string and one byte array
  const enc7 = (n) => { const o = []; while (n >= 0x80) { o.push((n & 0x7f) | 0x80); n >>>= 7; } o.push(n); return o; };
  const u32 = (n) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
  const reader = Buffer.from('System.Resources.ResourceReader, mscorlib'), set = Buffer.from('System.Resources.RuntimeResourceSet');
  const hdrSkip = [...enc7(reader.length), ...reader, ...enc7(set.length), ...set];
  let b = [...u32(0xBEEFCACE), ...u32(1), ...u32(hdrSkip.length), ...hdrSkip, ...u32(2), ...u32(2), ...u32(0)];
  while (b.length % 8) b.push(0x50);
  const names = [['greeting', 0], ['blob', 0]];
  const nameBytes = names.map(([n]) => { const u = Buffer.from(n, 'utf16le'); return [...enc7(u.length), ...u]; });
  const strVal = Buffer.from('a'.repeat(200)); // 200 bytes: 2-byte 7-bit length, the case one reference library gets wrong
  const data0 = [1, ...enc7(strVal.length), ...strVal];
  const blob = [0x4d, 0x5a, 1, 2, 3];
  const data1 = [0x20, ...u32(blob.length), ...blob];
  const namesSection = []; const positions = []; const dataOffs = [0, data0.length];
  nameBytes.forEach((nb, i) => { positions.push(namesSection.length); namesSection.push(...nb, ...u32(dataOffs[i])); });
  b.push(...u32(0), ...u32(0)); // hashes
  positions.forEach(p => b.push(...u32(p)));
  const dataSectionOffset = b.length + 4 + namesSection.length;
  b.push(...u32(dataSectionOffset), ...namesSection, ...data0, ...data1);
  const rs = D.parseResourceSet(Uint8Array.from(b));
  eq('resources: entries', rs.entries.map(e => [e.name, e.type, e.size]), [['greeting', 'String', 200], ['blob', 'ByteArray', 5]]);
  eq('resources: long string value', rs.entries[0].value.length, 200);
  ok('resources: byte array sniffed', /MZ/.test(rs.entries[1].magic));
}
{
  // single-file bundle marker: plain host (offset 0) and a minimal synthetic manifest
  const sig = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];
  const host = new Uint8Array(200); host.set(sig, 40);
  const b0 = D.findBundle(host);
  ok('bundle: plain host detected, not bundled', b0 && b0.signatureOffset === 40 && b0.isBundle === false);
  const i64 = (n) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255, 0, 0, 0, 0];
  const id = Buffer.from('abc'), path = Buffer.from('app.dll');
  const man = [6, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, id.length, ...id, ...i64(0), ...i64(0), ...i64(0), ...i64(0), ...i64(0), ...i64(100), ...i64(50), ...i64(0), 1, path.length, ...path];
  const file = new Uint8Array(300 + man.length); file.set(sig, 40); file.set(i64(300), 32); file.set(man, 300);
  const b1 = D.findBundle(file);
  eq('bundle: manifest parsed', [b1.isBundle, b1.majorVersion, b1.fileCount, b1.bundleId, b1.files.map(f => [f.offset, f.size, f.type, f.path])], [true, 6, 1, 'abc', [[100, 50, 'Assembly', 'app.dll']]]);
}
{
  const nonNet = D.parseDotnet(TINY);
  ok('dotnet: native PE -> not .NET error', nonNet.isDotNet === false && /CLR runtime header/.test(nonNet.error));
  let threw = 0;
  for (let cut = 64; cut < T1.length; cut += 97) { try { D.parseDotnet(T1.subarray(0, cut)); } catch { threw++; } }
  let seed = 11; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
  for (let k = 0; k < 100; k++) {
    const m = T1.slice();
    for (let j = 0; j < 10; j++) m[0x200 + (rnd() % (T1.length - 0x200))] = rnd() & 0xff;
    try { D.parseDotnet(m); D.dotnetMetadata(b64(m)); } catch { threw++; }
  }
  ok('dotnet: truncated / corrupted assemblies never throw', threw === 0);
}
{
  const full = D.dotnetMetadata(b64(T1));
  ok('report: dotnet_metadata', full.startsWith('.NET metadata\n====') && full.includes('MVID 73b696ba-f299-4981-99fb-1409993aedb9') && full.includes('Baysec.Test.Injector::Main'));
  const pinv = D.dotnetPinvoke(b64(T1));
  ok('report: dotnet_pinvoke', pinv.includes('kernel32.dll (3)') && pinv.includes('! CreateRemoteThread   <- Baysec.Test.Injector::CRT'));
  ok('report: dotnet_user_strings', D.dotnetUserStrings(b64(T1)).includes('0x70000001  "Hello from Baysec é中"'));
  ok('report: dotnet_resources', D.dotnetResources(b64(T1)).includes('Payload.bin  [public, embedded]'));
  ok('report: error on native PE', D.dotnetMetadata(b64(TINY)).startsWith('Error: '));
  ok('report: error on empty', D.dotnetResources('').startsWith('Error: '));
}
{
  const ids = [...A.OPS, ...D.OPS].map(o => o.id);
  eq('OPS ids', ids, ['pe_authenticode', 'pe_authentihash', 'dotnet_metadata', 'dotnet_pinvoke', 'dotnet_user_strings', 'dotnet_resources']);
  ok('OPS shape', [...A.OPS, ...D.OPS].every(o => o.name && o.category === 'binary_analysis' && typeof o.func === 'function' && Array.isArray(o.params)));
}

// Robustness (review M6): truncation at every 8-byte boundary of the .NET
// fixture plus byte flips; the report functions are called directly so a
// throw is not hidden by the op guard.
{
  const fns = [D.dotnetMetadata, D.dotnetPinvoke, D.dotnetUserStrings, D.dotnetResources];
  const muts = [];
  for (let c = 8; c < T1.length; c += 8) muts.push(T1.slice(0, c));
  let rs = 7;
  const rnd = () => { rs = (rs * 1103515245 + 12345) & 0x7fffffff; return rs / 0x7fffffff; };
  for (let k = 0; k < 60; k++) { const m = T1.slice(); for (let j = 0, n = 1 + Math.floor(rnd() * 10); j < n; j++) m[Math.floor(rnd() * m.length)] = Math.floor(rnd() * 256); muts.push(m); }
  const bad = [];
  for (const m of muts) { const h = Buffer.from(m).toString('hex'); for (const f of fns) { try { const r = f(h); if (typeof r !== 'string') bad.push(f.name + ' returned ' + typeof r); } catch (e) { bad.push(f.name + ' @' + m.length + ': ' + e.message); } } }
  ok(`dotnet fuzz: ${muts.length} mutations x 4 reports without a throw`, !bad.length, bad.slice(0, 4).join(' | '));
}

console.log(`\npeSignDotnet.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
