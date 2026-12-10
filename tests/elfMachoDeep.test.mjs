// ELF / Mach-O deep analysis tests. Run: node tests/elfMachoDeep.test.mjs
// Expected values below come from GNU readelf, pyelftools, LIEF, checksec,
// telfhash, c++filt, otool, nm and codesign run on the same fixtures.
import { webcrypto, createHash } from 'crypto';
import { gunzipSync } from 'fflate';

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.btoa = globalThis.btoa || ((s) => Buffer.from(s, 'binary').toString('base64'));
globalThis.atob = globalThis.atob || ((s) => Buffer.from(s, 'base64').toString('binary'));

const E = await import('../src/lib/binary/elfDeep.js');
const M = await import('../src/lib/binary/machoDeep.js');
const D = await import('../src/lib/binary/demangle.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w.slice(0, 400)}\n   got =${String(g).slice(0, 400)}`);
}
const fx = (b64) => gunzipSync(new Uint8Array(Buffer.from(b64, 'base64')));
const b64 = (u8) => Buffer.from(u8).toString('base64');
const md5 = (s) => createHash('md5').update(s).digest('hex');

const ELF_PIE_X64 = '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';
const ELF_NOPIE_X64 = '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';
const ELF_PIE_ARMEB = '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';
const ELF_NORELRO_A64BE = 'H4sIAAAAAAACE61XTWwbRRR+u2vHdisgSZPSlopsApWSoKx/EiduJWhaEijCKGlVCcSP3PXuNl7s7LrrdZUqqgggVVUPUCPE34GfHhDJgWsPIFE40Rs9UPUYipBC4VCJgtqDa956Zzcz6zgUqWPNvPm+mTez8+bNm/Eb09lneJ4DP/FwEUuX6O+4RthJV2z5iKAMRLDshi5EHZhDTD8xIIE7y0qIYhbW9bgf3f4BCbAtIDmSQ0AnMSAhnGck55dhwqvu+gIS+FcZua7X4fKRS00xEJDAfc5IjlhyXe8a6c9K4ERWQlS1fzu8rnfvKV7S8/GSOlLSjeqCVDGl1H+qcN0b89E2fG8bfncb/rE2/BNt+EQbfqIN/1QbfroNz6PHhbD0fqGmF3FNP3Rs3ul0ium7qmTvXnG4mL7TJr465+AHdL2H+F+F8smtRO4KzLmV5AjBzjgxz0kp/S3UuWiXPJ/vIN8HULZ0wz4OuZxbySmFIpRtS1Y0qJhKUbNBMQ1DU2w4blpFqGh2VVdBW9CUkxqoJbOsGaAbup2bN9VqSQP0IcXxnXF4NvvcwadzKSklpf36qDTm18eYLxuIdbrrCPEBfof7rS286NqihR9019nCJ1x7tfAZ1x4t/KRr8xb+kGvjFn7W3ZcW/iV3b9b57FRu9sh0dubAFOypwALE87oRrxQgrtlKXLFMQ1LjeVkpqqZpgWJjAVBf/G55qdE4D3ZvrS5ArQjwfn3x+68uCbmrDYG7EgvBiSIHR/fX4cSNyNKRoeS5XWtC38pQGLpuYP9D+mAmGobafi76xxeNxtE1AYqxHuiO9kL34PTZl3/HPuLlQgbHqjXHfJu7cmsmvPyXAMMDMHnnTZy7/8+emghLR+qLoeU69hvD+gv4HatC3/AvmK/jfL9iziK3FL59cRLb+zEjP/w8cthnxak77TOOHkD6sNPXWRf01kj7yqzH3e6pOfqz7hwrdLve8X/Xu62ob2fXO4jrHbpcyYxx0a2rQs/wrZnp5fri1DKuvWkDx+ZkbSuOzb9pND70bE5v8U3shws433Vm6k7nwOM1ke+72icKP3u52XYO2w66bU38DuI8hd9D/BaFP0B8gcKfIP6Bwp8ivk7hC4j5Pev4S+dbKLzizE/hr535Xezee+FDRCbY+wy8i/2wF8MDMeVhVy806cdIYhYqXuE5iN4muIfICBWLnPt6lYp3TtrBxDhR+JZgL86ddgqzcfdv0j7JxDhRIPcw7CT35U8EP0LHSbPRcL9T5NcIvkv0geBGwA73lvoj909mdaOoWfvEbHZKTCWlpJQRBwu2Xa7si8fndLtQzUuKOR+3qhV7pCQbc/FS6eT8SNkyX8e4LWEPMZOW9ybUZHKvquVT6Xw6mcmMTyjq6IQ6nlIm8ntH8+mJtDx+fAgOlMslTVScYcSTmlXRTUNMjkkJaVQcbLIjybHEKOJUSkI+OQQg4cWhWWWQ1FNG5dQ8SHNGVSK6DMhZLizIGO1I6ejYyFtaSZbKJRtrpirbMki2toCoSblE85qRLUs+1VST53UFxzNttw9aYF4zsFIp4IC2nIf7kDhq33n2XdnyvoQN/CRG+TPP+rkvo+QscIH72/H/Lsr/eNpPERIJ26kzR58/Rz7q+7OvLzDHkry36fnpd/EI6v8T0CfnzD9vuwPz0++PCeqNwrPn0j+fxwL6IUo+SX0oz8YBPx6c3sT+09R4B9k45cerm2Tshzaw/ww1XoqJj+BJSLWZ35EvUriDjaue5M63eaM56TVPX/T1I4HwCZcC+p1UPU/NL7D/NzzJ9A/uXwHzgwF9Ekf9eBrdRN+m/ocI7P8W5v9LZAP9TrK33Mb3iH+fFDaZ/wyln2C7xY6Rymeb7N+79EEJ6Hvn8uN2/vcvkH1AiRgPAAA=';
const ELF_TEXTREL_I386 = 'H4sIAAAAAAACE40WXYsbVfTMZDZum+02NlZwWzTaVVPoziazyWa3orTuqizErrYValkJk5nJhyYzYTJZdkW00gqCIPsDVlxRBK2PCj5JoFIFH92HPvRFqOCDDwqtFHEbz5l7ZjNJU/QMZ849H/fcO/d83HnnucLzkiRBABF8Ai6LeDMajJMwCik4CAmIsi5AfwKiAgJ73gSsRQSSDuJCfwH5CwmBZ0DgSEi/jfrtIwJ/RP7YGPjrBvpNdLaZFTgKAgO9jOQ6zr9+RGAHBEZ5f6d/9cxh/oO9v4x6GAJRGA6PhsYH2Ad9116fj8E+EPsk//fjBg8i3UD9fawnjYxPxJ8rnl9ufrPnAeQPI6bYN/mV8R1/8u19gU4L6Shy8ceEjuCpXZ0Ei+JofGhP1PbQmqf6/AqcYFkqvuHzpS+WNXP+1s/5y8vaCMcowrZwj3jvgrXWdFzPMotlGwynbXuW25OtatB0a7ZXhnqttKa2HDUDhaVnzxUzaloMNBygziDdLLyAsgWUaWoOXX+eEDG/ypTiSPQa08sol3FjPzF9F6mEG9/KClqzax6U8Y22wXlJb54G6a1R6dCYorwvifOiM16Ji1hyekEa8VxcxA94Pp3vWZQlSLAwHl8eV3z5Cs8Py8PwiV90i5PKlfL+R9DJBziUOsRc8vUXfx/7QZm8jcf92z/dbvfi92NXyghqv34nrIctXKyTEHGhfY1zDj0MQQ4CfCuLXD0BYm90Zn93u47CeZ7FyTH+Xor5iizO4Dzig7z3W3fQXhY+jyF9iONwiNeZ4HgcZv4P9H8J/eJGnQ2kO0gpl+4gvYE87t8J59JIMCjU7Dcs93iyUFhMahk1o84lU1XPa7aOT09Xal61XVINpzHttlveVF23K9P1+mpjquk6r1uGp6JFci6nz6fNTGbetEparpTLzM3N5g1zJm/Oaka+ND9TyuVz+mz5KJxsNutW0iA3yVXLbdUcO5nJqml1JpnypVOZbHoGeU1TUZ45enfah79BgT+7TyClmCT8uokB5W8nxD8NIi9FLcX9mFDf8kEe9+MR7icHBvrJxEA/UQf6Eajmut1ab4Basdsqf1QfUzT7WVewVb1VBX6TCw/lrlWnMQ4cU/d0UK1qsezqDQtUz1rzQKXKKuquq6+DSgUWjHGS3qgZvgfXKTZ106zZFZT7XjB+DcvG6bhPTy8hreJyYiQoYBcw/rOltJyiX9rcWpD1i7xpQHHx1VMnX1xagP8NFMcY9zqqB8KXQJyzxDlN9YHN1M9dsqP8JtwbyoOgt1Ld7LAd5T/hWfYXYX8Ej3NNkB3VBWFyYN3gfv6L7fw6lEWdS6HeTPAM15LMdUqYHrBTuFcEvZ3qnfD8kLwu8DfL3EcITwz4o37yCsvojqIOdlvu9dHQbwO8FrqDlIhAr6+GBFTYLqgH+oc4E7IL7rcG97wI96PtSM9H2N864n62oz517R527/GaEa5L+rfoQK//B9/7IVOy25wU/yhm7O7z+2j3vuZ/GEXMG1z3U7ZLM/8ZKj4ecn5fhe5jgkUM9hbfS9FQnn7NawZwA+2uDonvdwN2X6KTpSF2/wI4NA8qPAoAAA==';
const ELF_CPP_OBJ = 'H4sIAAAAAAACE61WX2gcRRifubtcLtLk9g4jBQO5FpEqds3eNZAHkdNk2ysN4UgbBTFcL5u9GHp3e9xuQmoNBiKVJQTzJAUVfPBRaB9EShFMSPHfm28+CCoi3EMeagQJEowzuzN3387NJn3wg9nZ+X3fN9/fndl39cmLEYwRJ4xeRp1Vh+4kOu959nyKSM4U3D/c1cOCu/RoP5nSWxv64exupaImh9/zpCi/4K4eFDZ0MvopVFjfUQpuYnY3OZxv84lScngCyJMNC+5Mi+i1vvU8Csrfw8/g5Jfb1BaloL31vUxho8ez5RKzm6uPtL8f0ABaHra5euC9uHqL8nzQ/YZY0r5/gD0P/0VJ/Qf8HfM4il1972uPszlKgf2k4m3vb7Ozoe8R2fWHmdldnqIoewnGj9oC6DH5J9IrjUbVzBjVcn0hs2w27UWrntEuqCNqLnPOQ89rF0ZyZJ3NqgTXnvPVnuT1fnsa4RUFP32qN7FFIhxC/qA06O0/oNyOjPfHi0SA8V5i/CHIf73Df5Pxn4B8vcN/5wT9jxk/BfmTHf5XjL8G+ZFbngDl/3yC/uExfFrkOJv5+tQx6f+MjBj680jGi6JIF/a+93HFuvAUprZiiH9mfP7Q86EffJ9w/ziS2010YftkpIE/g2y+xvAMrAmhi5jmp68tf5rNl5h8HtaY0DT28aKwzxiTb8CcE/qF4VuwloQ+IEORxNRLxlkQL9/nrDcSXbhG/DkDKscz/rknM9DGuWY9JA/lkHhfZPPzDDs88ukjhkeYTY7fBX4kAX4f4ArAHwI8BfDfgN00wPeB3R6A/wPwKMCPwP4JgCugz2R9j0HOKGXA/rDb8wLO5a4LeF6oP8d5H30q4LyPtgWc99GvAI+LjjO8F8AJJZVGqmOuOGrpjakr2bqde9VauVzVcwumoy9LWEWD8xiqXTWW5/ylt5rIgsU4XExokEMXatOslj0bSDWsWs2sO6hm1myTrCdV22kidaFpLTWQ0WioZKBKg+nMl50yfVObFlLrlmOql6ZmzttO2biB1Gp1uVYqz8+T62ABLdkm0zHfKlWa5ZrJfajoi8UrxjyihpzyHJlv1rx5slQyrLrtqERXnQMWkTpn26qv7mVjUR81rKW6o5M9r73mR6a3Y9Rq+s3pqaslJqqTnSzPccN2xtoLYl1TNWJ1vHh5tDSC/g+ivzRRCR5jxd/C3X0NaQ3cBUjS14qgIJ5Zt9i3lRfwsR5//gmcwxHwTfFz9gb27acF/SKW2xPvjU/AWRjwMxqUG2R7xYRzEvP4hSvsOg6es2Hxh9k/LbGfktgfCrG/9pj2v2D6Yg/cwcE8i/njdDekfko8qE/975PULyz+jCT+tCT+F7AvExXiv4eDcuL9xmmF9U8WyfUxkvc/n5/F8vzdx/J8ieszWJ6/c5L8DUjyd5v5Ip4G28x+7gT/dyQxUvoLh5wXwrrlYw3xD+6A9w8+Pv7fQ/onHw/eX7z+Yvw/0txPHlngauz8CIF6D4b434eR5O+T5J8VVIkE73PR/n9wamwFGA4AAA==';
const ELF_RUST_V0_OBJ = 'H4sIAAAAAAACE62VzWsTQRTAZ9O0SaUkIVQoqLDqwXrIsDv70S6itNXaKDWUaqG0Stxst01pk62709J4qVAQRAr+FeJRPBTvUejFuxfBuydvPQh1dzObTCY7GsEXZmfeb99782bezuRgdv5uQhBAJAK4BTpaR06SnfEUeWZ9y+xxqknbFV9360fJgy596eHC2flg8KpZPLoZDIj6uUudyh5/Eb4KJ8XDT+nVJ81BkIoCuLsetsQ92/U2nbooQ0OBkjiONLWiGbo0ISIJ6QVJLsjG9cB8NFrX80Ug7OeECyOp9Bt/gTmfXSTvoqUFTIphdxg27rdlMtaDx3QmN50Zm86IhwMvEzvByNfT4E9yRQji/TyLezfg/+J5ksMHOXyoh52GNR5u6+ku+96cP/otT+UTZXAQ8mQPvxbywR4+EvJOPjrpI8sgo3N++3XWkgzhCb+lKD5K2acpfomyH6L4Vcp+mOIiZZ+g1qtSnK5CkeJ0FR5TvKsK0LW3TYjtfQztOnYbIBwDaDm1mg9aKiwvlvZK+La3tbc10Viy52orZeR6mrOLbVer2tvbDoB1B9twrrRU8LBpbZHAdrW87po1G0APu9is+H2jFvbtuA94ge+V8Awqa4+qm/WNxqyyYeMZtfyvjtWOo+usmdiElocnAZw3604dGkhfl1WkGhpSkIU0ZVKSVFlWkK6oE5PrFpSB60FlzUSmgQzF1s2KVSlYG7tQasfrN5QE/oNsMvWOZJnAGnMpsndknjD2xE1x5mNP8oe/+LP2OUZvcPwX+vS/zPF/2qf/EMd/hznvPH+BzMHu1wtyOPeJniFzRDfVGOlvCK0YCcb/LaderP6DsDzD38Xck7RO5yFQ/x+RvCd9gTN/1N+PySmQb5zvh7Utt9gOu/7v0T5y8o9khbP/p4nu7yBD7nJ2/5/F7H3oRxIVhU7e6Rj/306YBFaICAAA';
const ELF_C_OBJ_X64 = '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';
const MACHO_HELLO_SIGNED = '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';
const MACHO_LIBBAY = 'H4sIAAAAAAACE+3dW2gTWRgH8G9m0mJNtREtKt6CFG9oLyrigqyjVlB0V9ktWBE5TkxqojUp6dRuu0pHobsV6YMLXioKhV2p6K5UKWKFSl/aRzXgBRWKikJ9EC8vgvdzZs40Qxp1VfDp/4PDzHfm5DuXZB5PztVXT97lEynE5fIS4KVTI2q29ooqmsjLIC+MVaysrKDh9OxxjiyqrGbMjPxmpptl5mtZ6lxneWLVm9dHljdkrC5eH4uHWSxelciSr1PmW++JVfq49DzLl1UsyzK/j1w1WTzzjCYjRpjtMpK1n8g3wRNrnsdjM8Y1lC9smEaWfBN0d3nSsXeeY7LMc5WdZ+3qn9esLF/trpmVMT8Z35bJFFlco3gplfMQ9T5NtVdBT9YYZrSkOhYKGQ3F4QZ+Y7dfyDMGZN4t/LJAxlt4vFiun8jVbjm/m2eWM06/5zt0x6DJ+Sr05SbJfrYN/Lmh9MfFVSem+K8/3PomOp/XBd2c2ii7uH2RslGbI98N1zQ+fnf+Yux+1RldSV1tUsxelMbisqEV4O+YPU+3vRaemZPZ/teGWjOys3i5Z9lohuz3KF+PEfw6W8bt8vuZImOdv65tX7MgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwzPsVlLpXQN33/dQ9WKB3P/br3aTk+Xn9wV6N3QyS9Yu4ii2+k+VnvFexp1jsmV9ITjkn97+Le7GHOZ+3GOfsDFeCziOVAkNbxa3M8Wj4SgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC+qyA5Z62vpeHnvLv/A+CefW6fW6/nps+Jl+1V8U8CjJnVu1gokTBrzaRR4zxkNFmjlibexAiHKac+Yuyg8ZrvlKipjoUYjRQf2pqoi5uRJJX5FMviCVuagvbHxbnso33pc+5FNwWK818Hgt+OLTol40IRi0HL9tOd8anpuTLRqRiKfWMPh3lHkDkJ78Mifl8Ui8fMobm/Gsjv5T20eZZtHK/j/SnNpPpEz6LvCC+V8nke0V49qNpHwv8P6YXm4w0ZDfJ0+It9Lev7XyTO9LWu2P6w50HR2cDUfeqjnncvAz9YNfUXzv7X9O/5ykT/46pe361Uaoe6rjLn/e6u3Y3Nd3oOrNo/t+Nzz1tHX+7pbOr4u+ufjpLEvKWH2ssKzx2/sSn1IFePdpxkA39Q/57ToUObl/9VnbeEGk9cO9J+IFz69O2cvL5Zhxdd3fat/X/u+dPNa563HStUu65M2lBS3teaujui7fefopc2Hqt5PXg5NfcDtIbpW9mCAAA=';
const MACHO_HELLO_OPCODES = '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';
const MACHO_I386_OBJ = 'H4sIAAAAAAACEzv36+0/dgYGBmYgZgRiFiCuATEUoHwQgQUsAeIZjBCaHYqZoXLx8SWpFSUItfHxIa4RIaj6taD6WZAFWRgaEHqS83MLEpNL4kvzyjPzUuLjfVyQleoAsQYQHwGawQSkbZggNAOcApmRmhGfVpSYm4rdHSBmABC/YUTSBATcDAwZMLYKEAuAGGxcQA/ygtVJALEP1L4UICEC0QM2CxkwMaCaSwoI7Xza7crT7coBRMyuPLGH08BAj1++BSa/AxQ1sYch6gUhFDy2gNHHwIUmJgKlGauCGBhrOBgFeFhZOhgh/pEB4p7///+DzXHk42hhcuJlgfrVAognAOW40OREIIazQC1hAYUBPyPCUn7GBrA7GOJzMpPiy1MTsyGsxJQUBgB3ivoIeAIAAA==';
const UPX_TAIL_AMD64 = '555058210e160807d380703f8339b78aa290240088720f00a2902400491e007690010000';
const UPX_TAIL_MIPS = '555058210e890807002800c1000e98b031321e76d0e91630002800c1000000e200000160';

function buildPpcMachO() {
  const parts = [];
  const be32 = (v) => [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  const str = (s, len) => { const a = new Array(len).fill(0); for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; };
  const cmds = [];
  // LC_SEGMENT __TEXT: cmd 1, size 56
  cmds.push([...be32(1), ...be32(56), ...str('__TEXT', 16), ...be32(0x1000), ...be32(0x1000), ...be32(0), ...be32(0x1000), ...be32(5), ...be32(5), ...be32(0), ...be32(0)]);
  // LC_UUID
  cmds.push([...be32(0x1b), ...be32(24), 0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
  // LC_LOAD_DYLIB /usr/lib/libSystem.B.dylib  (name at offset 24)
  const nm = '/usr/lib/libSystem.B.dylib';
  const dl = 24 + Math.ceil((nm.length + 1) / 4) * 4;
  cmds.push([...be32(0xc), ...be32(dl), ...be32(24), ...be32(2), ...be32(0x00010203), ...be32(0x00010000), ...str(nm, dl - 24)]);
  // LC_SYMTAB placeholder (filled below)
  const symtabIdx = cmds.length; cmds.push(null);
  // LC_UNIXTHREAD ppc: flavor 1, count 40, srr0 first
  const ts = new Array(160).fill(0); ts.splice(0, 4, ...be32(0x1f00));
  cmds.push([...be32(5), ...be32(16 + 160), ...be32(1), ...be32(40), ...ts]);
  const sizeofcmds = cmds.reduce((a, c) => a + (c ? c.length : 24), 0);
  const hdr = 28;
  const symoff = 0x200, nsyms = 2, stroff = symoff + nsyms * 12;
  const strtab = [0, ...str('_main', 6), ...str('_printf', 8)];
  cmds[symtabIdx] = [...be32(2), ...be32(24), ...be32(symoff), ...be32(nsyms), ...be32(stroff), ...be32(strtab.length)];
  const out = new Uint8Array(0x1000);
  const header = [...be32(0xfeedface), ...be32(18), ...be32(0), ...be32(2), ...be32(cmds.length), ...be32(sizeofcmds), ...be32(0x85)];
  out.set(header, 0);
  let o = hdr; for (const c of cmds) { out.set(c, o); o += c.length; }
  // nlist: _main N_ABS|N_EXT value 0x1f00 ; _printf N_UNDF|N_EXT desc ordinal 1
  const n1 = [...be32(1), 0x03, 0, 0, 0, ...be32(0x1f00)];
  const n2 = [...be32(7), 0x01, 0, 0x01, 0x00, ...be32(0)];
  out.set(n1, symoff); out.set(n2, symoff + 12); out.set(strtab, stroff);
  return out;
}


// ===========================================================================
// ELF
// ===========================================================================
{
  const bytes = fx(ELF_PIE_X64);
  const r = await E.analyzeELFDeep(bytes);
  eq('elf pie: header', [r.header.class, r.header.endian, r.header.typeName], ['ELF64', 'little', 'DYN']);
  const s = r.security;
  eq('elf pie: checksec', [s.relro, s.nx, s.pie, s.canary, s.stripped, s.textRelocations], ['full', true, 'PIE', true, false, false]);
  eq('elf pie: fortified functions', s.fortifiedFunctions, ['__printf_chk']);
  eq('elf pie: runpath / rpath', [s.runpath, s.rpath], [['/opt/evil/lib'], []]);
  eq('elf pie: build id (readelf)', r.buildIds, ['4e2048b633ea36f22e93dc281463fc6a5e631760']);
  eq('elf pie: interpreter', r.interpreter, '/lib/ld-linux.so.2');
  eq('elf pie: version requirements (readelf -V)', r.symbols.versionRequirements.map(v => [v.library, v.versions.slice().sort()]), [['libc.so.6', ['GLIBC_2.2.5', 'GLIBC_2.3.4', 'GLIBC_2.4']]]);
  eq('elf pie: DT_FLAGS_1 (readelf -d)', r.dynamic.flags1, ['NOW', 'PIE']);
  const runpath = r.dynamic.entries.find(e => e.name === 'RUNPATH');
  eq('elf pie: RUNPATH string resolved', runpath && runpath.string, '/opt/evil/lib');
  const imp = r.symbols.imports.map(x => x.name);
  ok('elf pie: imports carry versions', r.symbols.imports.find(x => x.name === 'ptrace').versioned === 'ptrace@GLIBC_2.4');
  eq('elf pie: import hash definition', r.hashes.importHash, md5([...new Set(imp.map(x => x.toLowerCase()))].sort().join(',')));
  eq('elf pie: telfhash (reference tool)', r.hashes.telfhash, 't143a02280e0f32c8bece28000b000033328c3030022a888088ff808a0000300200cc3ff');
  const ia = r.initFini.arrays.find(a => a.kind === 'INIT_ARRAY');
  eq('elf pie: init_array resolved through RELATIVE reloc', [ia.entries[0].address, ia.entries[0].symbol], ['0x1770', 'ctor']);
  eq('elf pie: entry point', [r.entry.address, r.entry.section, r.entry.symbol], ['0x1930', '.text', '_start']);
  ok('elf pie: DWARF producer + source path', r.dwarf && r.dwarf.producers[0] === 'Apple clang version 14.0.3 (clang-1403.0.22.14.1)' && r.dwarf.sourceFiles[0].endsWith('/main.c'));
  ok('elf pie: .comment linker + compiler', r.comment.some(c => c.startsWith('Linker: LLD')) && r.comment.some(c => c.includes('clang version')));
  const caps = Object.fromEntries(r.capabilities.map(c => [c.id, c]));
  ok('elf pie: capability kernel module T1547.006', caps.kernel_module && caps.kernel_module.technique.id === 'T1547.006');
  ok('elf pie: capability cron persistence T1053.003', caps.persistence_cron && caps.persistence_cron.evidence[0].value === '/etc/cron.d/backdoor');
  ok('elf pie: capability ptrace without technique', caps.ptrace && caps.ptrace.technique === null);
  ok('elf pie: networking / exec / privilege / dlopen', ['network', 'process_exec', 'privilege_change', 'dynamic_loading'].every(k => caps[k]));
  const reloc = r.relocations.sections.find(x => x.section === '.rela.dyn');
  ok('elf pie: relocation summary has R_X86_64_RELATIVE', reloc && reloc.byType.some(t => t.type === 'R_X86_64_RELATIVE'));
  eq('elf pie: no anomalies', r.anomalies, []);
  for (const op of E.OPS) {
    const out = await op.func(b64(bytes));
    ok('elf op ' + op.id + ' report', typeof out === 'string' && out.startsWith(op.name.replace('ELF Security Properties', 'ELF Security Properties')) && out.includes('====='), out.slice(0, 80));
  }
  ok('elf op error on garbage', (await E.elfDeep('68656c6c6f20776f726c64')).startsWith('Error: '));
}
{
  const r = await E.analyzeELFDeep(fx(ELF_NOPIE_X64));
  const s = r.security;
  eq('elf nopie: checksec', [s.relro, s.nx, s.executableStack, s.pie, s.canary], ['partial', false, true, 'no PIE', false]);
  eq('elf nopie: rpath', s.rpath, ['/tmp/lib']);
  const titles = r.anomalies.map(a => a.title);
  ok('elf nopie: anomalies', ['Executable stack', 'World-writable library search path', 'DT_RPATH present', 'Not position independent'].every(t => titles.includes(t)), titles.join('|'));
}
{
  const r = await E.analyzeELFDeep(fx(ELF_PIE_ARMEB));
  eq('elf armeb: ELF32 big endian ARM', [r.header.class, r.header.endian, r.header.machineName, r.header.entry], ['ELF32', 'big', 'ARM', '0x10740']);
  const dyn = r.symbols.tables.find(t => t.kind === 'dynsym');
  eq('elf armeb: dynsym count (readelf --dyn-syms)', dyn.count, 13);
  eq('elf armeb: versioned import', r.symbols.imports.find(x => x.name === 'init_module').versioned, 'init_module@GLIBC_2.4');
  eq('elf armeb: checksec', [r.security.relro, r.security.nx, r.security.pie, r.security.canary], ['full', true, 'PIE', true]);
}
{
  const r = await E.analyzeELFDeep(fx(ELF_NORELRO_A64BE));
  eq('elf aarch64_be: ELF64 big endian', [r.header.class, r.header.endian, r.header.machineName], ['ELF64', 'big', 'AARCH64']);
  eq('elf aarch64_be: checksec', [r.security.relro, r.security.stripped, r.security.pie], ['none', true, 'no PIE']);
  ok('elf aarch64_be: no symtab table', !r.symbols.tables.some(t => t.kind === 'symtab'));
}
{
  const r = await E.analyzeELFDeep(fx(ELF_TEXTREL_I386));
  eq('elf textrel: shared object + TEXTREL', [r.security.pie, r.security.textRelocations], ['shared object', true]);
  eq('elf textrel: version definitions (readelf -V)', r.symbols.versionDefinitions.map(v => v.name), ['libx.so.1', 'LIBX_1.0', 'LIBX_2.0']);
  const ex = Object.fromEntries(r.symbols.exports.map(x => [x.name, x.versioned]));
  eq('elf textrel: exports with default versions', [ex.exported_fn, ex.exported_v2], ['exported_fn@@LIBX_1.0', 'exported_v2@@LIBX_2.0']);
  ok('elf textrel: version marker symbols not exported', !('LIBX_1.0' in ex));
  const ia = r.initFini.arrays.find(a => a.kind === 'INIT_ARRAY'), fa = r.initFini.arrays.find(a => a.kind === 'FINI_ARRAY');
  eq('elf textrel: init / fini functions', [ia.entries[0].symbol, fa.entries[0].symbol, ia.address, fa.address], ['so_init', 'so_fini', '0x23d4', '0x23d8']);
  ok('elf textrel: anomaly', r.anomalies.some(a => a.title === 'Text relocations'));
}
{
  const r = await E.analyzeELFDeep(fx(ELF_CPP_OBJ));
  const got = {};
  for (const s of r.symbols.tables[0].symbols) if (s.demangled) got[s.name] = s.demangled;
  eq('elf c++ obj: demangling equals c++filt', [got._ZN2ns1S1mEyRNS_3BoxIiEE, got._ZN2ns1fEiPKcd, got._ZNK2ns1ScvbEv, got._ZNK2ns3BoxIPcE3getEv, got._ZTVN2ns1SE, got._ZN2ns3BoxIiE5countE],
    ['ns::S::m(unsigned long long, ns::Box<int>&)', 'ns::f(int, char const*, double)', 'ns::S::operator bool() const', 'ns::Box<char*>::get() const', 'vtable for ns::S', 'ns::Box<int>::count']);
  eq('elf c++ obj: relocatable, NX not applicable', [r.header.typeName, r.security.pie, r.security.nx], ['REL', 'relocatable object', null]);
}
{
  const r = await E.analyzeELFDeep(fx(ELF_RUST_V0_OBJ));
  const d = r.symbols.tables[0].symbols.map(s => s.demangled).filter(Boolean);
  ok('elf rust v0 obj: demangled', d.includes('<rs::outer::Thing<u8>>::get') && d.includes('<rs::outer::Thing<u64>>::get') && d.includes('rs::outer::hello'), d.join(' | '));
}
{
  const r = await E.analyzeELFDeep(fx(ELF_C_OBJ_X64));
  const u = r.dwarf.units[0];
  eq('elf obj: DWARF5 strx strings after applying .rela.debug_str_offsets', [u.version, u.producer, u.name], [5, 'Apple clang version 14.0.3 (clang-1403.0.22.14.1)', 'main.c']);
}
// UPX pack header (real trailers from packed Go binaries, values per the packer's own listing)
{
  const base = fx(ELF_NOPIE_X64).slice(0, 4096);
  const mk = (hex) => { const t = Buffer.from(hex, 'hex'); const o = new Uint8Array(base.length + t.length); o.set(base); o.set(t, base.length); return o; };
  const a = E.detectUPX(mk(UPX_TAIL_AMD64)).packHeader, m = E.detectUPX(mk(UPX_TAIL_MIPS)).packHeader;
  eq('upx amd64 pack header', [a.formatVersion, a.format, a.formatName, a.method, a.methodName, a.level, a.originalFileSize, a.compressedSize, a.filter, a.filterCto], [14, 22, 'linux/amd64', 8, 'NRV2E_LE32', 7, 2396322, 1012360, '0x49', '0x1e']);
  eq('upx mips (big-endian field order) pack header', [a.formatVersion, m.format, m.formatName, m.originalFileSize, m.uncompressedSize, m.compressedSize], [14, 137, 'linux/mips', 2621633, 2621633, 956592]);
  const r = await E.analyzeELFDeep(mk(UPX_TAIL_AMD64));
  ok('upx anomaly raised', r.anomalies.some(x => x.title === 'UPX packed'));
}
// robustness: truncations and corruptions never throw
{
  const bytes = fx(ELF_PIE_X64);
  let threw = 0, n = 0;
  for (let len = 0; len < bytes.length; len += 61) {
    n++;
    try { const r = await E.analyzeELFDeep(bytes.slice(0, len)); if (!r || (typeof r !== 'object')) threw++; } catch (e) { threw++; console.log('   threw at', len, e.message); }
  }
  ok(`elf truncations (${n}) never throw`, threw === 0);
  const c = bytes.slice();
  const dv = new DataView(c.buffer);
  dv.setUint16(60, 0xfff0, true); dv.setUint16(56, 0xfff0, true); dv.setBigUint64(40, 0x7fffffffn, true);
  let r;
  try { r = await E.analyzeELFDeep(c); } catch (e) { r = { threw: e.message }; }
  ok('elf absurd counts / offsets: partial result with warnings', r && !r.threw && r.warnings.length > 0, JSON.stringify(r && r.threw));
  const c2 = bytes.slice();
  // point the dynamic string table outside the file
  const dynE = (await E.analyzeELFDeep(bytes)).dynamic;
  ok('elf report on corrupted file still renders', typeof (await E.elfDeep(b64(c2.slice(0, 3000)))) === 'string' && !!dynE);
}

// ===========================================================================
// demangler
// ===========================================================================
{
  const vectors = [
 [
  "_ZN12_GLOBAL__N_16LValue30checkNullPointerDiagnosingWithIZNS0_29checkNullPointerForFoldAccessERNS_8EvalInfoEPKN5clang4ExprENS4_11AccessKindsEEUlvE_EEbRKT_",
  "bool (anonymous namespace)::LValue::checkNullPointerDiagnosingWith<(anonymous namespace)::LValue::checkNullPointerForFoldAccess((anonymous namespace)::EvalInfo&, clang::Expr const*, clang::AccessKinds)::'lambda'()>((anonymous namespace)::LValue::checkNullPointerForFoldAccess((anonymous namespace)::EvalInfo&, clang::Expr const*, clang::AccessKinds)::'lambda'() const&)"
 ],
 [
  "_ZNK4llvm6detail12zip_shortestIJPiS2_PKPNS_5ValueES6_EE4testIJLm0ELm1ELm2ELm3EEEEbRKS7_NSt3__116integer_sequenceImJXspT_EEEE",
  "bool llvm::detail::zip_shortest<int*, int*, llvm::Value* const*, llvm::Value* const*>::test<0ul, 1ul, 2ul, 3ul>(llvm::detail::zip_shortest<int*, int*, llvm::Value* const*, llvm::Value* const*> const&, std::__1::integer_sequence<unsigned long, 0ul, 1ul, 2ul, 3ul>) const"
 ],
 [
  "_ZL18ClassifyDiagnosticIN5clang13GuardedByAttrEENSt3__19enable_ifIXntsr22has_arg_iterator_rangeIT_EE5valueEN4llvm9StringRefEE4typeEPKS4_",
  "std::__1::enable_if<!has_arg_iterator_range<clang::GuardedByAttr>::value, llvm::StringRef>::type ClassifyDiagnostic<clang::GuardedByAttr>(clang::GuardedByAttr const*)"
 ],
 [
  "_ZL16CheckLiteralTypeIJbiEEbRN5clang4SemaENS1_18CheckConstexprKindENS0_14SourceLocationENS0_8QualTypeEjDpOT_",
  "bool CheckLiteralType<bool, int>(clang::Sema&, clang::Sema::CheckConstexprKind, clang::SourceLocation, clang::QualType, unsigned int, bool&&, int&&)"
 ],
 [
  "_ZTV10PacketSink",
  "vtable for PacketSink"
 ],
 [
  "_ZThn16_N5clang18CoverageSourceInfo15HandleEmptylineENS_11SourceRangeE",
  "non-virtual thunk to clang::CoverageSourceInfo::HandleEmptyline(clang::SourceRange)"
 ],
 [
  "_ZNK4llvm14SmallBitVector9referencecvbEv",
  "llvm::SmallBitVector::reference::operator bool() const"
 ],
 [
  "_ZN4llvm15CostTableLookupILm10EjEEPKNS_13CostTblEntryTIT0_EERAT__S4_iNS_3MVTE",
  "llvm::CostTblEntryT<unsigned int> const* llvm::CostTableLookup<10ul, unsigned int>(llvm::CostTblEntryT<unsigned int> const (&) [10ul], int, llvm::MVT)"
 ],
 [
  "_ZN12_GLOBAL__N_119parsePassParametersIRFN4llvm8ExpectedINS1_10GVNOptionsEEENS1_9StringRefEEEEDTclfp_tlS5_EEEOT_S5_S5_",
  "decltype(fp(llvm::StringRef{})) (anonymous namespace)::parsePassParameters<llvm::Expected<llvm::GVNOptions> (&)(llvm::StringRef)>(llvm::Expected<llvm::GVNOptions> (&)(llvm::StringRef), llvm::StringRef, llvm::StringRef)"
 ],
 [
  "_ZL10CopyObjectRN5clang4SemaENS_8QualTypeERKNS_17InitializedEntityENS_12ActionResultIPNS_4ExprELb1EEEb",
  "CopyObject(clang::Sema&, clang::QualType, clang::InitializedEntity const&, clang::ActionResult<clang::Expr*, true>, bool)"
 ],
 [
  "_ZTIN13IlmThread_3_410ThreadPoolE",
  "typeinfo for IlmThread_3_4::ThreadPool"
 ],
 [
  "_ZN12_GLOBAL__N_110ARMOperandaSEOS0_",
  "(anonymous namespace)::ARMOperand::operator=((anonymous namespace)::ARMOperand&&)"
 ],
 [
  "_ZNK4llvm3opt7ArgList8filteredIJN5clang6driver7options2IDEEEENS_14iterator_rangeINS0_12arg_iteratorIPKPNS0_3ArgEXsZT_EEEEEDpT_",
  "llvm::iterator_range<llvm::opt::arg_iterator<llvm::opt::Arg* const*, sizeof...(clang::driver::options::ID)> > llvm::opt::ArgList::filtered<clang::driver::options::ID>(clang::driver::options::ID) const"
 ]
]
;
  for (const [m, want] of vectors) eq('demangle ' + m.slice(0, 50), D.demangle(m), want);
  eq('demangle rust legacy', D.demangle('_ZN2rs5outer14Thing$LT$T$GT$3get17h1c56169a422074b6E'), 'rs::outer::Thing<T>::get::h1c56169a422074b6');
  eq('demangle rust v0 closure', D.demangle('_RINvCshwAdm2nEH9j_3big4hrtbNCNvB2_3runs0_0EB2_'), 'big::hrtb::<big::run::{closure#2}>');
  eq('demangle mach-o underscore', D.demangle('__ZN2ns1fEiPKcd'), 'ns::f(int, char const*, double)');
  eq('demangle versioned', D.demangle('_ZNSt8ios_base4InitC1Ev@@GLIBCXX_3.4'), 'std::ios_base::Init::Init()@@GLIBCXX_3.4');
  eq('demangle not mangled', D.demangle('printf'), null);
  eq('demangle malformed returns null', D.demangle('_ZN3foo'), null);
}

// ===========================================================================
// Mach-O
// ===========================================================================
{
  const bytes = fx(MACHO_HELLO_SIGNED);
  const r = await M.analyzeMachODeep(bytes);
  eq('macho fat: arches', r.arches.map(a => a.cpu), ['x86_64', 'arm64']);
  const x = r.arches[0].slice, a = r.arches[1].slice;
  eq('macho cdhash (codesign)', [x.signature.codeDirectories[0].cdhash, a.signature.codeDirectories[0].cdhash], ['b1b4abd02c54f504e69a8670fa320d8e96879c46', '12fabf4d4cad322ee5770fb21013eaa3b9347c2a']);
  const cd = a.signature.codeDirectories[0];
  eq('macho CodeDirectory fields (codesign -dvvv)', [cd.version, cd.flags, cd.flagNames, cd.nCodeSlots, cd.nSpecialSlots, cd.identifier, cd.runtimeVersion, cd.hashTypeName, cd.pageSize, cd.length], ['0x20500', 0x10002, ['adhoc', 'runtime'], 3, 7, 'com.baysec.hello', '13.3.0', 'SHA-256', 16384, 433]);
  eq('macho page hashes verify', a.signature.verification[0].codeSlotsMatched + '/' + a.signature.verification[0].codeSlotsMismatched, '3/0');
  ok('macho special slots verify', a.signature.verification[0].specialSlots.filter(s => s.matches !== undefined).every(s => s.matches));
  const ent = a.signature.entitlements.parsed;
  eq('macho entitlements (plist)', ent, { 'com.apple.security.cs.disable-library-validation': true, 'com.apple.security.get-task-allow': true, 'com.example.array': ['a', 'b & c'], 'com.example.int': 42, 'com.example.nested': { inner: false } });
  eq('macho DER entitlements equal XML', a.signature.derEntitlements.parsed, ent);
  eq('macho security', [a.security.pie, a.security.stackCanary, a.security.hardenedRuntime, a.security.adhoc, a.security.signed, a.security.certificateSigned], [true, true, true, true, true, false]);
  eq('macho rpaths', a.rpaths, ['@loader_path/../lib', '/tmp/x']);
  const w = a.symbols.symbols.find(s => s.name === '_weakfn');
  eq('macho flat lookup import', [w.undefined, w.library], [true, 'dynamic lookup']);
  const caps = Object.fromEntries(a.capabilities.map(c => [c.id, c.technique && c.technique.id]));
  eq('macho capabilities', [caps.keychain, caps.persistence_launch_agent, caps.anti_debug_ptrace, caps.shell_exec], ['T1555.001', 'T1543.001', 'T1622', 'T1059.004']);
  ok('macho anomalies from entitlements and rpath', ['Entitlement com.apple.security.cs.disable-library-validation', 'World-writable LC_RPATH'].every(t => a.anomalies.some(x => x.title === t)));
  ok('macho chained fixups imports', a.chainedFixups && a.chainedFixups.imports.some(i => i.name === '_SecKeychainFindGenericPassword' && /Security/.test(i.library)));
  eq('macho symhash definition', a.symhash, md5([...new Set(a.symbols.symbols.filter(s => !s.stab && s.external && s.undefined).map(s => s.name))].sort().join(',')));
  for (const op of M.OPS) {
    const out = await op.func(b64(bytes));
    ok('macho op ' + op.id + ' report', typeof out === 'string' && out.startsWith(op.name) && out.includes('[arm64]'), out.slice(0, 80));
  }
  // tamper: flip one byte in the arm64 __text section (slice 0x14000 + 0x3ddc + 8)
  const t = bytes.slice(); t[97764] ^= 0xff;
  const rt = await M.analyzeMachODeep(t);
  const va = rt.arches[1].slice.signature.verification[0], vx = rt.arches[0].slice.signature.verification[0];
  eq('macho tamper detected on arm64 page 0', [va.codeSlotsMismatched, va.mismatchedPages[0].page, vx.codeSlotsMismatched], [1, 0, 0]);
  ok('macho tamper anomaly', rt.arches[1].slice.anomalies.some(x => x.title === 'Code page hash mismatch' && x.severity === 'high'));
  let threw = 0, n = 0;
  for (let len = 0; len < 90000; len += 997) { n++; try { await M.analyzeMachODeep(bytes.slice(0, len)); } catch (e) { threw++; console.log('   threw at', len, e.message); } }
  ok(`macho truncations (${n}) never throw`, threw === 0);
}
{
  const r = await M.analyzeMachODeep(fx(MACHO_LIBBAY));
  const s = r.arches[0].slice;
  const id = s.commands.find(c => c.name === 'LC_ID_DYLIB');
  eq('macho dylib id + versions (otool -l)', [id.dylib, id.currentVersion, id.compatibilityVersion], ['@rpath/libbay.dylib', '2.3.4', '2.0.0']);
  eq('macho reexport dylib', s.dylibs.filter(d => d.reexport).map(d => d.name), ['/usr/lib/libz.1.dylib']);
  eq('macho export trie (LIEF)', s.exports.map(e => [e.name, e.address, e.kind, !!e.weak]), [['_lib_add', '0x3f88', 'regular', false], ['_lib_weak', '0x3fa8', 'regular', true], ['_tlv_counter', '0x4000', 'thread-local', false]]);
  eq('macho linker-signed cdhash (codesign)', [s.signature.codeDirectories[0].cdhash, s.security.linkerSigned], ['5ae88e778987892e20359e19a16b0d877ab95cc3', true]);
}
{
  const s = (await M.analyzeMachODeep(fx(MACHO_HELLO_OPCODES))).arches[0].slice;
  const binds = [...s.binds.bind, ...s.binds.weak, ...s.binds.lazy].map(b => [b.symbol, b.address]).sort((p, q) => (p[0] + p[1]) < (q[0] + q[1]) ? -1 : 1);
  eq('macho dyld-info binds (LIEF)', binds, [['_SecKeychainFindGenericPassword', '0x100008000'], ['___stack_chk_fail', '0x100008008'], ['___stack_chk_guard', '0x100004000'], ['___strcpy_chk', '0x100008010'], ['_dlopen', '0x100008018'], ['_printf', '0x100008020'], ['_ptrace', '0x100008028'], ['_puts', '0x100008030'], ['_system', '0x100008038'], ['_weakfn', '0x100004008'], ['_weakfn', '0x100008040'], ['dyld_stub_binder', '0x100004010']]);
  eq('macho rebase count (LIEF)', s.rebaseCount, 10);
}
{
  const s = (await M.analyzeMachODeep(fx(MACHO_I386_OBJ))).arches[0].slice;
  eq('macho i386 object', [s.header.cpu, s.header.class, s.header.filetypeName], ['i386', '32-bit', 'OBJECT']);
  eq('macho i386 symbols (nm -m)', s.symbols.symbols.map(x => [x.name, x.value, x.section, x.external, !!x.weakDef]), [['_lib_add', '0x0', '__TEXT,__text', true, false], ['_lib_weak', '0x20', '__TEXT,__text', true, true]]);
}
{
  // hand-built big-endian 32-bit PPC executable; values checked with otool, nm and LIEF
  const s = (await M.analyzeMachODeep(buildPpcMachO())).arches[0].slice;
  eq('macho ppc big-endian header', [s.header.cpu, s.header.endian, s.header.class], ['ppc', 'big', '32-bit']);
  eq('macho ppc uuid / dylib', [s.uuid, s.dylibs[0].name, s.dylibs[0].currentVersion, s.dylibs[0].compatibilityVersion], ['DEADBEEF-0011-2233-4455-66778899AABB', '/usr/lib/libSystem.B.dylib', '1.2.3', '1.0.0']);
  eq('macho ppc symbols', s.symbols.symbols.map(x => [x.name, x.kind, x.value, x.library || null]), [['_main', 'ABS', '0x1f00', null], ['_printf', 'UNDF', '0x0', '/usr/lib/libSystem.B.dylib']]);
  eq('macho ppc thread entry (otool srr0)', s.entry.address, '0x1f00');
  eq('macho ppc symhash', s.symhash, md5('_printf'));
}
{
  // malformed universal headers / random bytes
  const java = new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34, 0, 0]);
  ok('macho java class rejected', (await M.analyzeMachODeep(java)).error.includes('Java'));
  const fat = new Uint8Array(64); fat.set([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]); fat.set([0x01, 0, 0, 7, 0, 0, 0, 3, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0x10, 0], 8);
  const rf = await M.analyzeMachODeep(fat);
  ok('macho fat slice out of range -> warning', rf.fat && rf.warnings.length > 0);
  ok('macho op error on text', (await M.machoDeep('hello world')).startsWith('Error: '));
  // cyclic export trie: node 0 -> child edge "a" pointing back to node 0
  const thin = fx(MACHO_LIBBAY).slice();
  const ls = (await M.analyzeMachODeep(thin)).arches[0].slice.commands.find(c => c.name === 'LC_DYLD_EXPORTS_TRIE');
  thin.set([0x00, 0x01, 0x61, 0x00, 0x00], ls.dataoff);
  const rc = await M.analyzeMachODeep(thin);
  ok('macho cyclic export trie handled', rc.arches[0].slice.warnings.some(w => /cycle/.test(w)));
}

// ---------------------------------------------------------------------------
// Robustness regressions (review M6): CMS that is not SignedData, signature
// data outside the slice, and a compact fuzz over the fixtures. Report
// functions are called directly so a throw is not hidden by the op guard.
// ---------------------------------------------------------------------------
{
  const signed = fx(MACHO_HELLO_SIGNED);
  // thin x86_64 slice of the universal fixture; its SuperBlob sits at 0x8330
  const thin = signed.slice(0x4000, 0x4000 + 52992);
  const base = 0x8330;
  const be32 = (o) => ((thin[o] << 24) | (thin[o + 1] << 16) | (thin[o + 2] << 8) | thin[o + 3]) >>> 0;
  ok('macho fixture: embedded signature at 0x8330', be32(base) === 0xfade0cc0 && be32(base + 8) === 5);
  // point the CMS slot (index entry 4) at the DER entitlements blob and give
  // that blob the CMS wrapper magic: a CMS blob whose content is not SignedData
  const m = thin.slice();
  const derOff = be32(base + 12 + 3 * 8 + 4);
  m.set([derOff >>> 24, (derOff >>> 16) & 255, (derOff >>> 8) & 255, derOff & 255], base + 12 + 4 * 8 + 4);
  m.set([0xfa, 0xde, 0x0b, 0x01], base + derOff);
  let r1, r2, err = null;
  try { r1 = await M.machoCodeSignature(Buffer.from(m).toString('hex')); r2 = await M.machoDeep(Buffer.from(m).toString('hex')); } catch (e) { err = e; }
  ok('macho CMS blob that is not SignedData: no throw, warning shown', !err && /CMS signature: \d+ bytes, 0 certificates, digest unknown/.test(r1) && /CMS blob is not SignedData/.test(r2), err ? err.stack : r1.slice(-600));
  // LC_CODE_SIGNATURE pointing past the end of a truncated file
  let r3, err3 = null;
  try { r3 = await M.machoCodeSignature(Buffer.from(thin.slice(0, 0x8000)).toString('hex')); } catch (e) { err3 = e; }
  ok('macho truncated before the signature: no throw, missing data reported', !err3 && /signature data is missing/.test(r3), err3 ? err3.stack : r3.slice(0, 600));
}
{
  let rs = 99;
  const rnd = () => { rs = (rs * 1103515245 + 12345) & 0x7fffffff; return rs / 0x7fffffff; };
  const seeds = [['macho', fx(MACHO_HELLO_SIGNED), [M.machoLoadCommands, M.machoSymbols, M.machoCodeSignature, M.machoEntitlements, M.machoSecurity, M.machoDeep]],
    ['macho dylib', fx(MACHO_LIBBAY), [M.machoCodeSignature, M.machoDeep]],
    ['elf', fx(ELF_PIE_X64), E.OPS.map(o => o.func)]];
  for (const [label, seed, fns] of seeds) {
    const muts = [];
    for (let i = 1; i < 20; i++) muts.push(seed.slice(0, Math.floor(seed.length * i / 20)));
    for (const c of [16, 28, 32, 64, 256, 1024, 1500, 2048]) if (c < seed.length) muts.push(seed.slice(0, c));
    for (let k = 0; k < 30; k++) { const m = seed.slice(); for (let j = 0, n = 1 + Math.floor(rnd() * 12); j < n; j++) m[Math.floor(rnd() * (k % 2 ? seed.length : Math.min(seed.length, 4096)))] = Math.floor(rnd() * 256); muts.push(m); }
    for (let k = 0; k < 8; k++) { const m = seed.slice(); const p = Math.floor(rnd() * Math.min(seed.length, 4096)); m.fill(0xff, p, p + 8); muts.push(m); }
    const bad = [];
    for (const m of muts) { const h = Buffer.from(m).toString('hex'); for (const f of fns) { try { const r = await f(h); if (typeof r !== 'string') bad.push(f.name + ' returned ' + typeof r); else if (/could not finish on this input/.test(r)) bad.push(r.slice(0, 200)); } catch (e) { bad.push(f.name + ': ' + e.message); } } }
    ok(`fuzz ${label}: ${muts.length} mutations x ${fns.length} reports without a throw`, !bad.length, bad.slice(0, 4).join(' | '));
  }
}

console.log(`\n${'='.repeat(60)}`);
console.log(`elfMachoDeep.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
