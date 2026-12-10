// Windows capability tagging test. Run: node tests/winCapabilities.test.mjs
// Oracles: the WinAPI export dataset (every rule API name must exist there or
// be listed in NOT_IN_DATASET with a reason), MinGW x64 fixtures that import
// exactly the members of several injection sequences (functions referenced only
// in dead code, never executed), an ordinal / delay-load fixture checked against
// the reference Python PE library (imphash values below were produced by it,
// not by this implementation), and the import-by-ordinal names produced by
// peDeep.js. Small ELF / Mach-O fixtures are copied from elfMachoDeep.test.mjs.
import { gunzipSync } from 'zlib';
import { createHash } from 'crypto';
const W = await import('../src/lib/binary/winCapabilities.js');
const D = await import('../src/lib/winapi/winapiData.js');
const P = await import('../src/lib/binary/peParser.js');
const PD = await import('../src/lib/binary/peDeep.js');
const BA = await import('../src/lib/binary/binaryAnalysis.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w}\n   got =${g}`);
}
const fx = (b64) => new Uint8Array(gunzipSync(Buffer.from(b64, 'base64')));
const md5 = (s) => createHash('md5').update(s).digest('hex');

// MinGW fixtures (gzip + base64). Sources: harmless C files whose only purpose
// is to reference the listed functions in code that never runs.
const FX_HOLLOW = 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWFHM/MOgxcTMx6TAwQR0GogWgGOg0RgYomwkiDQKsYEUgAyF62OIYgP5KACpVgIgLwEwXQOOjMMEez2FkoDpocMAfpnolqRUlIAYjwm8MqMEC8kmCXlFKYkki1CwFqDo2VHUgq/SSiovhfjPAGX8H9DIh5oH97AA1jwPTPIZRMCxBN+sveQaG1gP8LQuAvFDDS66GJ10NDxie9Oh86tH85INH45sFrAwMHr0uKgGdISoKhpc8Ol1UPED8DBDLwfAAiLIAEQbHXVQ0wAWJqCowyRleMjz5ogfIBZkIMrTTB6Tf8OR/UTmgNFAAKGx4yQeoUwEs/1+UzwBk1RSVC2Bd/0Xf6UPoeyD6wMnDhgcOT0AF/1VvAeVA9CkovQtKr4LSs8A0v3wL2L8weRh/pAN3Z2crBQ13v1BNBUNTPUM99KLiPxTg4o+CoQ0ckEp2H0dIPVWAJJYAFNuAp/Q/AJW7BKUfQelvUJrDEVW9nCN19X9hcC5KTSxJDSjKT04tLgbKPmAJSi0uzU0NyQBKpDAwVLIGp5ZAOM75eZBq9iNrWGZRSWlijmNOTn6yawUDgxdbeFEm3Bjf1Nz8okoGhs1MfiWhebmJBWGZqeX+acGpySWZ+XnwBhIa9nYN8nP1MTbSS8nJASkRAYrllQA5MIFBCAAuVdlKAAoAAA==';
const FX_APC = 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWFHM/MOgxcTMx6TAwQR0GogWgGOg0RgYomwkiDQKsYEUgAyF6LvcyAP2VAFSqABEXgJkugMZHYYI9/oCB+iAAaK4GHnm9ktSKEmiYwvzGgBosIJ8k6BWlJJYkQuNHAaqODVUdUM5BL6m4GO43A5zxd0AvE2LeA1ikg8zjwDSPYRQMS9DN+kuegaH1QEmQR/MbC1fDA4aXDE/+FzUFJhnDA66GJ4EinS4qChBRfZDoJYioR2cIUPik4aX/ogpAYbhOZrBOj+YjFocNDxye8F+VCSgwAUh/0ofQj6D0JTA9GgMDC9ydna0UNNz9QjUVDE31DPXQi4r/UICLPwqGNtBAKtkvOEDqKWygAireBqWnQekVDuSp82LxL0jNC8koSk1MYWDoYwksTS1NDS1OLXIMcGZg+MgalllUUpqY45iTk5/sWgFUzxZelFmSGlCUn5xaXOybmptfVAlvqCBhb9cgP1cfYyO9lJyc0dglDACQ0pmOAAoAAA==';
const FX_HIJACK = 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWFHM/MOgxcTMx6TAwQR0GogWgGOg0RgYomwkiDQKsYEUgAyF6Dn9gAPorAahUASIuADNdAI2PwgR7XIeRgeogAWiuBR55vZLUihIgvQHJbwyowQLySYJeUUpiSSI0fhSg6thQ1QHlHPSSiovhfjPAGX8H9DIh5oH97AA1jwPTPIZRMCxBN+sveQaG1gMlaaGuhgcMLxme9Oh8GuzR/OSDR+MbYK5i+C/qCEw+hif/iwYCaY/eEBUDEEcFJHjA1fAkUJdHp4uKAkjrf1FTZDUSUI0cIMHu2B+GB04eNjxweAIy+K/KBJQF0Z/0IfQjKH0JSh+C0pvA9GiMURe4OztbKWi4+4VqKhia6hnqoRcV/6EAF38UDG2ggVSyyzhC6ilsYAZUfA2U3gWlT0Hpe1D6nQN19Ckxu6eWhGQUpSamOOfnQSpHLxb/gtQ8iCADwwOWoNTi0txUGL+SNRhDxxrW4NJioJ4UqCIvtvCizJLUgKL85NTiYt/U3PyiSmi9hwV7uwb5ufoYG+ml5OQM1/gHAKI4FaoACgAA';
const FX_SECTION = 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWFHM/MOgxcTMx6TAwQR0GogWgGOg0RgYomwkiDQKsYEUgAyF6ZhxhAPorAahUASIuADNdAI2PwgR7/AED9UEA0FwNPPJ6JakVJQxQu6F+Y0ANFpBPEvSKUhJLEqHxowBVx4aqDijnoJdUXAz3mwHO+Duglwkx7wEs0kHmcWCaxzAKhiXoZv0lz8DQeoC/ZQmQ59H8JsPV8KSr4QHDS4YnXywHCgEZB4BCnSEqGiBhEEPB8JJHp4uKwYvpIHmQapACHxUPw0tA0gGILQxP+oBUgAgNEKEAVPQClDXBpt92NbzkA1QWALUIxPYAEQ4gwgKoxgVoDVB3DEh3jIrCC1WQTQc8mo9kHDY8cHgCAvxXXaTPwACiJ0HpJihdBKZHYxg/cHd2tlLQcPcL1VQwNNUz1EMvKv5DAS7+KBjaQAOpZL/iAKmnsIEKqHgXlJ4Hpdc5kKculNGvxLkoNbEkNTg1uSQzP48hCi4SkgGkUlwrGBiuAcX8C1LzAoryk1OBFZoIR1S5b2JBWGZquX8aTCOkdkLCeSUpOTl6QDwavQQBAPgwYHAACgAA';
const FX_PARTIAL = 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWFHM/MOgxcTMx6TAwQR0GogWgGOg0RgYomwkiDQKsYEUgAyF6/t1mAPorAahUASIuADNdAI2PwgR7/AgD9YGHA9wlWIFeSWpFCZBegOQ3BtRgAelP0CtKSSxJhMaPAlQdG6o6oJyDXlJxMdxvBjjj74BeJsS8I7BIB5nHgWkewygYlqCb9Zc8A0PrgZIUj+Y3HoYHXA1Puhoe6HRRUTC8ZHjyv6gOMO0YXoKIenSGAIVPGl76LyoLEgaJAWU8On1ULAwvgSgDw5MuQL0aQAkfIFfBFWTEQ32g2gMezUc8DhseODwBFfxXvQSUBtGHoPQmMM0v3zIaOXQA7s7OVgoa7n6hmgqGpnqGeuhFxX8owMUfBUMbaCCV7FscIPUUNpABFW+A0pMcSJP/xeBclJpYkhqUmptfkhqSAeSkuFYwMHxkDcssKilNzHHMyclPBol4sYUXZZakBhTlJ6cWF/sC1RdVQusmKPZ2DfJz9TE20kvJyRmNQcoAANMB1p0ACgAA';
const FX_ATOM = 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWFHM/MOgxcTMx6TAwQR0GogWgGOg0RgYomwkiDQKsYEUgAyF6/k5iAPorAahUASIuADNdAI2PwgR7XIKRgeqgAGiuAR55vZLUihIgPQHJbwyowQLySYJeUUpiSSLEm2CvgdSxoaoDWuWgl1RcDPebAc74O6CXCTEP7GcHqHkcmOYxjIJhCbpZf8kzMLQeKPHzaH7j4dHL+5ofWBCIhgKTjEdviIqF4w5QYjA8+V/UCyjkanjA8BKI4wrkGB5wNTwJFPHodFFRAAm/0AcpPeDRfMTjsOGBwxNA4L+qFFApiOaC0r/0QTS/fAvYfpg4jD8K6Asq0Pjuzs5WChrufqGaCoameoZ66EXHfyjAxR8FQws4IJXsPxwg9VQCkhiPIzB34in9F0DlNkHpE2hqrzlQpj6C2T0nPykxxzElxbEkPxfomhSoiHtqCUjELzE3FSjqxeJfkJoXklGUmpgCrE2Z/EoCS1NLUx0LkmFi0PoNir1dg/xcfYyN9FJyckBSIkCxvBIgByYwQgAAC6FbPwAKAAA=';
const FX_DOPPEL = 'H4sIAAAAAAACE+1VPWzTQBR+SX/EX9sMMDHkihzJSMjkqEAVk6PE1BIhjdpUSBVDnNgioYmNbCMiJqQWpIiBiAkhBkbEzFB1sihLhi5ZuzBmQIgRsZj7c0lSBRZAKuqT7t69733v8z2f5bu13oEJAJgkIwwBtoGbCr+3x2TMJndm4f3JvfntWH5vvlSre+i+69x1jSaqGrbt+KhiIfeBjeo2yi2voqZjWsrMzClJaBQ1APPp5JDuV1Dip+PxSxAXG6M+IQbZWgzEOs7T1KYYiQrymg8kPwFlQkUcT0TqiZF4aMkafx2DP24via7+i7ziWy0/ak70BsOvhXZSVlzT8A1xPkjwpod5JKcqFc876C099vwCpc71WM+q0DtxWA+O7b+0Z1PfkwBPgrmtLyTSNz/XcA8HGu62S5Ks4YAtEO7p7ZyU7k+TrwR3NUbQ23lJp4m8pNJpkU5p3M0RpkwnRHjhuQXy8Wm4p7GyHFUlD+jSBcrTApLoPwcq239DHZHeZ+o5aZE+v8fXaTrJVOGOpFLxfkWwqS5NFiOqTieVCeCAlvK8rLOy86xM3/xY28XBbidMvbgM0OnMJbfY+whTOywOU++EfzWSfyTwe8wf9fNfymavI3mpsHYR4asKVkZ/FaGwcfGxHW0rDvzZyxl+T5UHsBbB3pK4NYB1CBaMuRE+jeDfRHwmM4xfEPE14fXM39HZh6xrGb51o96wSq5he0bVt8zb5MrkeITVHRtSsOI0GhWjujGILscKPucWXadqeZ7WgrUDbNXirPUDpFQjziQkdmve1FYKWn7himI2GnQ/Z1U+NvzmwwiV1Z/D9gkUkf+B/QDYF60aAAoAAA==';
const FX_ORDINALS_D = 'H4sIAAAAAAACE+1XT0zTUBh/q/JHHHQYE7lRTEm6xDQUY4J6Qf5IY4ZMhahE48Y2ZFLWso1API2AxjkwPXjwiIkHjx48EONhKgc5cPHA2eNMOHD2Ur/X93V0c4Ro8GDoL335vfe9337vfd1r2m943CTHCCHHoVkWIeuEoZccjBy0lvYPLeT9ia2OdV9oq2N0KpkRjLT+MB2dEWLRVErPChMJIT2XEpIpYWDkljCjxxNyc3OTiB7hQULiTxsrfHeJzJ3kuHOEowtAoxzABlvzEexzbN8UdbYIYLJkhl8QyCsCUoHFA457oGpc0SXEIOSdzzWGG+GvStpP/hxfwXeBbq+19r2Vs4mFLMG1MbdycogIXHI8mo06exZQV1+pA/+inGZCe60u1DX+puuVDabzO3861TXV0C0wnW0RRp2/hm4ikynf08i+56YoJ5mfna+Bfi01/NIJTY/hUjnXWajU9REPf4VC3c8RQp4Us4a6tNOjfFM2S4sQHlSKdv++q38X+kDjjKZdM7dZaApIzX8q3QEuxWisOKhsgkjND4hC2Q/GSxs9X5QivazOx3BKTNPqfIQ8jnwN+TmyozuLfAqZs5lvX7bzsTr7YKyu1l0G+sEO1KTszE6a6uLOM3ubK6Jp80vxFXAovyyu2bwivgXmg7BjPhgSu/jgqNjLB++JYT4YFyN8UBMNNf9ZXW2+QdO8aFmWWkCzApoV0KyAZhI1k6iZRM0kaiZRM4maLW7QHVnfTQr6OJiz7NluA14zvDPq4d9hqL//kiANXR8LCsoFWZG7quYtxH5jD/83duFdWmjFd7qHIwdfA0cafK3ejTiiCLu+L+KzrE4xXLFliJVoTeSKvYGYNFvb7yOrnXJYjeXq90pFGxkctyFjiZM7U6Urf9tXrYOlSc5fpT/sdbcDWGcesC4hYzdDA/p8StOj8VH9alJLXHHqSKfpWiI6lz3fLcc1jU6dNirbfKb7gTM7l9Zm9BTrSwZr8xk9Nr3388OFwWqrttfes3AU8QsBQa/cABIAAA==';
const FX_STRS = 'H4sIAAAAAAACE+1WzWsTQRR/TazUamsVCr2IU2ihgmySiiAeNDENjZi0semXmkO2u2OzspmNM7M2PSlUhVKEIsXzgkevCsVTpYIH6dGLf4MHUfDgJb7NTitNP9RLUclvefzee/N4M+/N7uxkby5DGAAOodRqAKsQIA6/xgOUztOvO+HlkY3e1ZbMRu94yRKkwp1ZrpeJoTPmSDJDCXcZsRgZGs2TsmNSraOjvU/lyKUAzMeHt+X9DFroaCh0FkJotKH43KUEl9YCSg8F6/bRWg9CVIJinj0BrKuIoSTwd21m72qwt6m4IICV/YouAvTBnyOOeXv2Gdckrcpg+q3atopTwEqKmqlLHXVPOepxhxvmAljTeBC47DcrquLadsTFtRkhtnoQ33Of1zQryLeielTP175LPk5tx1A9Kqq4YzvirkATfwWWWr9HAB6tyVg+vfCJpJdOncRXIb3UEUaqdffjXqUX36QXP9a6T6Aebn1/HD0Lb8mt9fVlRK0/hG6fv1z2udnRfwzR4DztUdyIS8qfVVxULBTfV/xU8XPFLxS/UvxO8TfFA7Hd52viYJGHGbCAwhDY+Ghg1hngKgj0URx1YRYfChyPfY4sUBhImMaoSYtLV7cTNp75qSpMcUvSHHcMKkSWlh0+D0lOdUnH0JB0vISGCaMVylQQTOepDNxJh/m/wBuQnb/uUpdOCMoTueRgFQyHMWpIsIUuhEarFLIWs4bccqU+n6+AUTb9ERIxyD0hdLOM1w2T2lRSIkq66cwJEtFtm0TuuhaVkHduyzmd00LWMrgj0CpMWcwPKyRdzimTk5QLy2GFMZeNMgMrduTOEUZ5Yz+Hk8mLZGB4ZOIMiZ3XYlq0YbymsJd90BjI/dQf5oJ7ym6YVv47ud/zfwgNU+nvcsI0ub/T8DWccXQzY81wnc8nNu9avlxLjY2kMucGNdO2m1/kAYOou5rX5hFvwIt6F7y4l/Zy3rRX9Epexat6zSb9v/gBek7m4QAOAAA=';
const ELF_NORELRO_A64BE = 'H4sIAAAAAAACE61XTWwbRRR+u2vHdisgSZPSlopsApWSoKx/EiduJWhaEijCKGlVCcSP3PXuNl7s7LrrdZUqqgggVVUPUCPE34GfHhDJgWsPIFE40Rs9UPUYipBC4VCJgtqDa956Zzcz6zgUqWPNvPm+mTez8+bNm/Eb09lneJ4DP/FwEUuX6O+4RthJV2z5iKAMRLDshi5EHZhDTD8xIIE7y0qIYhbW9bgf3f4BCbAtIDmSQ0AnMSAhnGck55dhwqvu+gIS+FcZua7X4fKRS00xEJDAfc5IjlhyXe8a6c9K4ERWQlS1fzu8rnfvKV7S8/GSOlLSjeqCVDGl1H+qcN0b89E2fG8bfncb/rE2/BNt+EQbfqIN/1QbfroNz6PHhbD0fqGmF3FNP3Rs3ul0ium7qmTvXnG4mL7TJr465+AHdL2H+F+F8smtRO4KzLmV5AjBzjgxz0kp/S3UuWiXPJ/vIN8HULZ0wz4OuZxbySmFIpRtS1Y0qJhKUbNBMQ1DU2w4blpFqGh2VVdBW9CUkxqoJbOsGaAbup2bN9VqSQP0IcXxnXF4NvvcwadzKSklpf36qDTm18eYLxuIdbrrCPEBfof7rS286NqihR9019nCJ1x7tfAZ1x4t/KRr8xb+kGvjFn7W3ZcW/iV3b9b57FRu9sh0dubAFOypwALE87oRrxQgrtlKXLFMQ1LjeVkpqqZpgWJjAVBf/G55qdE4D3ZvrS5ArQjwfn3x+68uCbmrDYG7EgvBiSIHR/fX4cSNyNKRoeS5XWtC38pQGLpuYP9D+mAmGobafi76xxeNxtE1AYqxHuiO9kL34PTZl3/HPuLlQgbHqjXHfJu7cmsmvPyXAMMDMHnnTZy7/8+emghLR+qLoeU69hvD+gv4HatC3/AvmK/jfL9iziK3FL59cRLb+zEjP/w8cthnxak77TOOHkD6sNPXWRf01kj7yqzH3e6pOfqz7hwrdLve8X/Xu62ob2fXO4jrHbpcyYxx0a2rQs/wrZnp5fri1DKuvWkDx+ZkbSuOzb9pND70bE5v8U3shws433Vm6k7nwOM1ke+72icKP3u52XYO2w66bU38DuI8hd9D/BaFP0B8gcKfIP6Bwp8ivk7hC4j5Pev4S+dbKLzizE/hr535Xezee+FDRCbY+wy8i/2wF8MDMeVhVy806cdIYhYqXuE5iN4muIfICBWLnPt6lYp3TtrBxDhR+JZgL86ddgqzcfdv0j7JxDhRIPcw7CT35U8EP0LHSbPRcL9T5NcIvkv0geBGwA73lvoj909mdaOoWfvEbHZKTCWlpJQRBwu2Xa7si8fndLtQzUuKOR+3qhV7pCQbc/FS6eT8SNkyX8e4LWEPMZOW9ybUZHKvquVT6Xw6mcmMTyjq6IQ6nlIm8ntH8+mJtDx+fAgOlMslTVScYcSTmlXRTUNMjkkJaVQcbLIjybHEKOJUSkI+OQQg4cWhWWWQ1FNG5dQ8SHNGVSK6DMhZLizIGO1I6ejYyFtaSZbKJRtrpirbMki2toCoSblE85qRLUs+1VST53UFxzNttw9aYF4zsFIp4IC2nIf7kDhq33n2XdnyvoQN/CRG+TPP+rkvo+QscIH72/H/Lsr/eNpPERIJ26kzR58/Rz7q+7OvLzDHkry36fnpd/EI6v8T0CfnzD9vuwPz0++PCeqNwrPn0j+fxwL6IUo+SX0oz8YBPx6c3sT+09R4B9k45cerm2Tshzaw/ww1XoqJj+BJSLWZ35EvUriDjaue5M63eaM56TVPX/T1I4HwCZcC+p1UPU/NL7D/NzzJ9A/uXwHzgwF9Ekf9eBrdRN+m/ocI7P8W5v9LZAP9TrK33Mb3iH+fFDaZ/wyln2C7xY6Rymeb7N+79EEJ6Hvn8uN2/vcvkH1AiRgPAAA=';
const MACHO_I386_OBJ = 'H4sIAAAAAAACEzv36+0/dgYGBmYgZgRiFiCuATEUoHwQgQUsAeIZjBCaHYqZoXLx8SWpFSUItfHxIa4RIaj6taD6WZAFWRgaEHqS83MLEpNL4kvzyjPzUuLjfVyQleoAsQYQHwGawQSkbZggNAOcApmRmhGfVpSYm4rdHSBmABC/YUTSBATcDAwZMLYKEAuAGGxcQA/ygtVJALEP1L4UICEC0QM2CxkwMaCaSwoI7Xza7crT7coBRMyuPLGH08BAj1++BSa/AxQ1sYch6gUhFDy2gNHHwIUmJgKlGauCGBhrOBgFeFhZOhgh/pEB4p7///+DzXHk42hhcuJlgfrVAognAOW40OREIIazQC1hAYUBPyPCUn7GBrA7GOJzMpPiy1MTsyGsxJQUBgB3ivoIeAIAAA==';

// Imphash of the fixtures from the reference Python PE library (get_imphash).
const PEFILE_IMPHASH = {
  hollow: '54e9ebcf5cf2e4ac5f1727e1b8d769cf', apc: '512faac3a2df88491306e60c600d3478', hijack: '828e1095b3c20ab60c1302f7ad382f7b',
  section: '0d25f158e38aea575889c41adf85efc4', partial: '043911b9651376fe5baefb8512df78f9', atom: '44a9308d497c9a50d7ee6a3d99a69cb1',
  doppel: 'b43a28f5778f4390b53cdf81c29b0567', ordinals_d: '21de9af4d9a2bcc1078a79ad99bedf64', strs: 'bd51a645a9c68bd03b2e51586e5cbdcb'
};
const FIX = {
  hollow: FX_HOLLOW, apc: FX_APC, hijack: FX_HIJACK, section: FX_SECTION, partial: FX_PARTIAL, atom: FX_ATOM,
  doppel: FX_DOPPEL, ordinals_d: FX_ORDINALS_D, strs: FX_STRS
};

// ---------------------------------------------------------------------------
// 1) every rule API exists in the WinAPI export dataset
// ---------------------------------------------------------------------------
{
  const db = await D.loadExports();
  const names = W.allRuleApiNames();
  const exists = (n) => {
    const c = [n, n + 'A', n + 'W'];
    if (n.startsWith('Nt')) c.push('Zw' + n.slice(2));
    return c.some((x) => db.modulesOf(x).length > 0);
  };
  const missing = names.filter((n) => !exists(n));
  ok('rule API names: ' + names.length + ' distinct', names.length > 400);
  const justified = Object.keys(W.NOT_IN_DATASET);
  eq('every rule API name missing from the dataset is justified', missing.filter((n) => !justified.includes(n)), []);
  const nowPresent = justified.filter((n) => exists(n));
  if (nowPresent.length) console.log('INFO  justified names that the dataset now contains (can be removed from NOT_IN_DATASET): ' + nowPresent.join(', '));
  for (const [n, why] of Object.entries(W.NOT_IN_DATASET)) ok('justification for ' + n, typeof why === 'string' && why.length > 20);
}

// ---------------------------------------------------------------------------
// 2) rule table shape
// ---------------------------------------------------------------------------
{
  const ids = W.WINDOWS_RULES.map((r) => r.id);
  eq('rule ids unique', new Set(ids).size, ids.length);
  let shapeOk = true, techOk = true, dashOk = true, seqOk = true, refOk = true;
  const pages = new Set(W.MALAPI_PAGES);
  for (const r of W.WINDOWS_RULES) {
    if (!['group', 'sequence', 'native'].includes(r.kind) || !['high', 'medium', 'low'].includes(r.signal) || !r.capability || !r.category) { shapeOk = false; console.log('   shape', r.id); }
    if (r.technique !== null && !(r.technique && /^T\d{4}(\.\d{3})?$/.test(r.technique.id) && r.technique.name)) { techOk = false; console.log('   technique', r.id); }
    if (r.technique === null && !r.note) { techOk = false; console.log('   null technique without note', r.id); }
    if (/[\u2013\u2014]/.test(JSON.stringify(r))) { dashOk = false; console.log('   dash', r.id); }
    if (r.kind === 'sequence' && (!r.steps || r.steps.length < 2 || r.steps.some((s) => !s.role || (!s.any.length && !(s.strings || []).length)))) { seqOk = false; console.log('   seq', r.id); }
    for (const ref of r.refs) if (!pages.has(ref.url.replace('https://malapi.io/winapi/', ''))) { refOk = false; console.log('   ref', r.id, ref.url); }
  }
  ok('rules have kind / signal / capability / category', shapeOk);
  ok('every rule has a measured benignRate', W.WINDOWS_RULES.every((r) => typeof r.benignRate === 'number' && r.benignRate >= 0 && r.benignRate <= 100));
  const RK = { high: 0, medium: 1, low: 2 };
  ok('rateSignal derived from benignRate (<2 high, <15 medium, else low)', W.WINDOWS_RULES.every((r) => r.rateSignal === (r.benignRate < 2 ? 'high' : r.benignRate < 15 ? 'medium' : 'low')));
  ok('rule signal = weaker of rateSignal and maxSignal', W.WINDOWS_RULES.every((r) => r.signal === (r.maxSignal && RK[r.maxSignal] > RK[r.rateSignal] ? r.maxSignal : r.rateSignal)));
  ok('maxSignal values valid', W.WINDOWS_RULES.every((r) => r.maxSignal === undefined || ['medium', 'low'].includes(r.maxSignal)));
  eq('low ceilings', W.WINDOWS_RULES.filter((r) => r.maxSignal === 'low').map((r) => r.id).sort(), ['cmd_command', 'credential_prompt', 'crypto_encoding', 'device_enumeration', 'process_mitigation']);
  eq('ceiling examples', ['dpapi', 'net_wininet', 'ppid_spoofing', 'crypto_encoding'].map((id) => W.WINDOWS_RULES.find((r) => r.id === id).signal), ['medium', 'medium', 'medium', 'low']);
  eq('signalForRate thresholds', [0, 1.9, 2, 14.9, 15, 90].map(W.signalForRate), ['high', 'high', 'medium', 'medium', 'low', 'low']);
  eq('measured examples', ['native_api', 'smb_admin_shares', 'dynamic_api_resolution', 'net_download'].map((id) => W.WINDOWS_RULES.find((r) => r.id === id).signal), ['medium', 'medium', 'low', 'high']);
  // the ceiling also applies after a complete sequence is raised to high
  const pp = W.matchWindowsRules({ imports: ['OpenProcess', 'InitializeProcThreadAttributeList', 'UpdateProcThreadAttribute', 'CreateProcessW'].map((name) => ({ kind: 'import', module: 'KERNEL32.dll', name })), strings: [] });
  const pps = pp.sequences.find((x) => x.id === 'ppid_spoofing');
  ok('complete ppid_spoofing sequence held at medium by its ceiling', pps && pps.completeness === '4/4' && pps.signal === 'medium' && pps.ceilingApplied === true);
  const wi = W.matchWindowsRules({ imports: [{ kind: 'import', module: 'WININET.dll', name: 'InternetOpenA' }], strings: [] }).capabilities.find((c) => c.id === 'net_wininet');
  ok('WinINet import: rate says high, ceiling says medium', wi && wi.rateSignal === 'high' && wi.signal === 'medium' && wi.ceilingApplied);
  ok('techniques are ATT&CK ids or null with a note', techOk);
  ok('no em / en dashes in rule texts', dashOk);
  ok('sequences have at least two described steps', seqOk);
  ok('every ref points at a verified MalAPI page', refOk);
  ok('MalAPI page list is non-empty', W.MALAPI_PAGES.length >= 250);
  const seqIds = W.WINDOWS_RULES.filter((r) => r.kind === 'sequence').map((r) => r.id);
  for (const id of ['inject_remote_thread', 'inject_apc', 'inject_thread_hijack', 'inject_process_hollowing', 'inject_section_mapping', 'inject_atom_bombing', 'inject_doppelganging'])
    ok('sequence rule present: ' + id, seqIds.includes(id));
  ok('OPS: pe_capabilities and suspicious_apis', W.OPS.length === 2 && W.OPS[0].id === 'pe_capabilities' && W.OPS[0].name === 'PE Capabilities (Windows API behaviour)'
    && W.OPS[1].id === 'suspicious_apis' && W.OPS.every((o) => o.category === 'binary_analysis' && typeof o.func === 'function' && Array.isArray(o.params)));
}

// ---------------------------------------------------------------------------
// 3) name normalisation and phrase matching
// ---------------------------------------------------------------------------
{
  ok('A/W suffix removed', W.importKeys('CreateProcessW').includes('createprocess') && W.importKeys('InternetOpenA').includes('internetopen'));
  ok('Ex suffix removed', W.importKeys('CreateRemoteThreadEx').includes('createremotethread'));
  ok('Ex kept for VirtualAllocEx (remote vs own process)', !W.importKeys('VirtualAllocEx').includes('virtualalloc'));
  ok('Zw is the twin of Nt', W.importKeys('ZwMapViewOfSection').includes('ntmapviewofsection'));
  ok('_A / _W suffix removed', W.importKeys('DnsQuery_W').includes('dnsquery'));
  eq('canonical key of rule name', W.canonicalApiKey('RegSetValueExW'), 'regsetvalueex');
  const strs = ['HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'xCurrentVersion\\RunOnceZ', 'run: vssadmin.exe Delete Shadows /all'];
  const f = W.findPhrases(strs, ['CurrentVersion\\Run', 'CurrentVersion\\RunOnce', 'delete shadows', 'lsass.exe']);
  ok('phrase: whole match found', f.has('CurrentVersion\\Run'));
  ok('phrase: no match inside a longer identifier', !f.has('CurrentVersion\\RunOnce'));
  ok('phrase: case-insensitive', f.has('delete shadows'));
  ok('phrase: absent phrase not found', !f.has('lsass.exe'));
  // module constraint and generic names
  const m = W.matchWindowsRules({ imports: [{ kind: 'import', module: 'mylib.dll', name: 'connect' }, { kind: 'import', module: 'WS2_32.dll', name: 'socket' }], strings: ['connect', 'send recv'] });
  const sock = m.capabilities.find((c) => c.id === 'net_sockets');
  eq('module-constrained name matched only from ws2_32', sock && sock.evidence.map((e) => e.module + '!' + e.name), ['WS2_32.dll!socket']);
  const m2 = W.matchWindowsRules({ imports: [], strings: ['connect send recv socket'] });
  ok('generic short names never match as strings', !m2.capabilities.some((c) => c.id === 'net_sockets'));
}

// ---------------------------------------------------------------------------
// 4) sequence fixtures
// ---------------------------------------------------------------------------
const results = {};
for (const [k, v] of Object.entries(FIX)) results[k] = await W.analyzeWinCapabilities(fx(v));
const seq = (k, id) => results[k].sequences.find((s) => s.id === id);
const cap = (k, id) => results[k].capabilities.find((s) => s.id === id);
{
  for (const [k, id, comp] of [['hollow', 'inject_process_hollowing', '6/6'], ['apc', 'inject_apc', '4/4'], ['hijack', 'inject_thread_hijack', '6/6'],
    ['section', 'inject_section_mapping', '4/4'], ['atom', 'inject_atom_bombing', '4/4'], ['doppel', 'inject_doppelganging', '6/6']]) {
    const s = seq(k, id);
    ok(k + ': ' + id + ' found', !!s);
    if (!s) continue;
    eq(k + ': ' + id + ' completeness', s.completeness, comp);
    eq(k + ': ' + id + ' confidence', s.confidence, 'high');
    eq(k + ': ' + id + ' nothing missing', s.missing, []);
    ok(k + ': ' + id + ' all evidence from imports', s.evidence.every((e) => e.kind === 'import'));
    ok(k + ': ' + id + ' reported once', results[k].sequences.filter((x) => x.id === id).length === 1);
  }
  eq('hollow: complete import-backed sequence is high signal', seq('hollow', 'inject_process_hollowing').signal, 'high');
  eq('partial: incomplete sequence capped at medium', seq('partial', 'inject_remote_thread').signal, 'medium');
  eq('hollow: remote_memory_access group keeps its measured medium signal', cap('hollow', 'remote_memory_access').signal, 'medium');
  eq('hollow: rule-level signal and rate carried on the finding', [cap('hollow', 'remote_memory_access').ruleSignal, cap('hollow', 'remote_memory_access').benignRate], ['medium', 8.2]);
  eq('hollow: technique', seq('hollow', 'inject_process_hollowing').technique.id, 'T1055.012');
  eq('hijack: technique', seq('hijack', 'inject_thread_hijack').technique.id, 'T1055.003');
  eq('doppel: technique', seq('doppel', 'inject_doppelganging').technique.id, 'T1055.013');
  ok('hollow: thread hijack not reported (no SuspendThread)', !seq('hollow', 'inject_thread_hijack'));
  ok('apc: remote thread not reported (no thread creation)', !seq('apc', 'inject_remote_thread'));
  ok('doppel: section family below threshold (3/5) not reported', !seq('doppel', 'inject_process_from_section'));
  const sec = seq('section', 'inject_section_mapping');
  ok('section: ZwMapViewOfSection matched through the Nt twin', sec && sec.evidence.some((e) => e.name === 'ZwMapViewOfSection'));
  eq('section: native API finding lists all Nt / Zw imports', cap('section', 'native_api').evidence.map((e) => e.name).sort(), ['NtCreateSection', 'NtCreateThreadEx', 'NtOpenProcess', 'ZwMapViewOfSection']);
  const part = seq('partial', 'inject_remote_thread');
  ok('partial: remote thread found with 3/4', part && part.completeness === '3/4');
  eq('partial: confidence medium', part && part.confidence, 'medium');
  ok('partial: missing lists the open step', part && part.missing.length === 1 && /OpenProcess/.test(part.missing[0]));
  ok('partial: CreateRemoteThreadEx matched by Ex normalisation', part && part.evidence.some((e) => e.name === 'CreateRemoteThreadEx'));
  ok('partial: refs only for matched APIs', part && part.refs.every((r) => ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'].includes(r.api)) && part.refs.length === 3);
}

// ---------------------------------------------------------------------------
// 5) strings: weaker evidence, whole tokens only
// ---------------------------------------------------------------------------
{
  const r = results.strs;
  const s = r.sequences.find((x) => x.id === 'inject_remote_thread');
  ok('strs: injection sequence from run-time names', !!s);
  ok('strs: evidence kind string', s && s.evidence.every((e) => e.kind === 'string'));
  eq('strs: string-only sequence capped at medium confidence', s && s.confidence, 'medium');
  eq('strs: string-only sequence capped at medium signal', s && s.signal, 'medium');
  eq('strs: string-only rare indicator capped at medium signal (anti_vm rate under 2%)', cap('strs', 'anti_vm').signal, 'medium');
  ok('strs: module guessed from the dataset', s && s.evidence.some((e) => e.name === 'VirtualAllocEx' && e.module === 'kernel32.dll'));
  const all = r.capabilities.flatMap((c) => c.evidence.map((e) => e.name));
  ok('strs: XSetThreadContextY not matched', !all.includes('SetThreadContext') && !all.some((n) => /XSetThreadContextY/.test(n)));
  ok('strs: MyQueueUserAPC2x not matched', !all.some((n) => /QueueUserAPC/.test(n)));
  ok('strs: IsDebuggerPresentX (UTF-16) not matched', !all.includes('IsDebuggerPresent'));
  ok('strs: UTF-16 indicator SbieDll.dll found', cap('strs', 'anti_vm') && cap('strs', 'anti_vm').evidence[0].name === 'SbieDll.dll');
  ok('strs: recovery inhibition phrase', cap('strs', 'recovery_inhibit') && cap('strs', 'recovery_inhibit').technique.id === 'T1490');
  ok('strs: RunOnce key found, notCurrentVersion\\Runner ignored', cap('strs', 'persistence_run_key') && cap('strs', 'persistence_run_key').evidence.map((e) => e.name).join() === 'CurrentVersion\\RunOnce');
  ok('strs: lsass dump sequence partial (3/4)', r.sequences.some((x) => x.id === 'lsass_dump' && x.completeness === '3/4'));
  eq('strs: dynamic resolution from imports', cap('strs', 'dynamic_api_resolution').evidence.map((e) => e.kind + ':' + e.name), ['import:GetProcAddress', 'import:LoadLibraryA']);
  eq('strs: dynamic resolution is low-signal', cap('strs', 'dynamic_api_resolution').signal, 'low');
}

// ---------------------------------------------------------------------------
// 6) ordinals and delay-load imports
// ---------------------------------------------------------------------------
{
  const b = fx(FX_ORDINALS_D);
  const r = results.ordinals_d;
  const ev = W.collectPEEvidence(b);
  const deep = PD.analyzePEDeep(b);
  eq('ordinal names identical to analyzePEDeep().ordinalImports', ev.ordinals.map((o) => [o.source, o.dll, o.ordinal, o.name]), deep.ordinalImports.map((o) => [o.source, o.dll, o.ordinal, o.name]));
  const byOrd = Object.fromEntries(ev.imports.filter((i) => i.kind === 'ordinal').map((i) => [i.module.toLowerCase() + '#' + i.ordinal, i.name]));
  eq('ws2_32 #23 -> socket', byOrd['ws2_32.dll#23'], 'socket');
  eq('wsock32 #10 -> inet_addr (ws2_32 #10 is ioctlsocket)', byOrd['wsock32.dll#10'], 'inet_addr');
  eq('wsock32 #12 -> ioctlsocket', byOrd['wsock32.dll#12'], 'ioctlsocket');
  eq('oleaut32 #2 -> SysAllocString', byOrd['oleaut32.dll#2'], 'SysAllocString');
  ok('ws2_32 #24 has no cross-checked name (not matched, warned)', !byOrd['ws2_32.dll#24'] && r.warnings.some((w) => /ws2_32\.dll #24/.test(w)));
  const sock = cap('ordinals_d', 'net_sockets');
  eq('Winsock found through ordinal imports', sock && sock.evidence.map((e) => e.kind + ':' + e.name + '#' + e.ordinal), ['ordinal:WSAStartup#115', 'ordinal:socket#23', 'ordinal:connect#4']);
  const dl = cap('ordinals_d', 'net_download');
  eq('delay-load import counts as import evidence', dl && dl.evidence.map((e) => e.kind + ':' + e.module + '!' + e.name), ['delay-import:urlmon.dll!URLDownloadToFileA']);
  eq('delay-load finding confidence', dl && dl.confidence, 'high');
  ok('oleaut32 #444 not resolved for display (only the imphash table names it)', !byOrd['oleaut32.dll#444']);
  eq('summary counts (7 of 9 ordinals have cross-checked names)', [r.summary.delayImportsExamined, r.summary.ordinalImportsResolved], [1, 7]);
}

// ---------------------------------------------------------------------------
// 7) imphash (peParser fix) against the reference library
// ---------------------------------------------------------------------------
{
  for (const [k, v] of Object.entries(FIX)) {
    const b = fx(v);
    const pe = P.parsePE(b);
    eq('imphash ' + k + ' = reference', P.computeImphash(pe.imports), PEFILE_IMPHASH[k]);
    const rep = BA.imphash(Buffer.from(b).toString('hex'));
    const h = (rep.match(/Imphash \(pefile algorithm\): ([0-9a-f]{32})/) || [])[1];
    const str = (rep.match(/Import string: (.*)$/s) || [])[1] || '';
    ok('imphash op ' + k + ': hash and shown string agree with the reference', h === PEFILE_IMPHASH[k] && md5(str) === PEFILE_IMPHASH[k]);
  }
  const s = P.importHashString(P.parsePE(fx(FX_ORDINALS_D)).imports).parts;
  ok('import string: wsock32 #10 hashed as inet_addr', s.includes('wsock32.inet_addr'));
  ok('import string: ws2_32 #24 hashed with the reference name', s.includes('ws2_32.wsapsetpostroutine'));
  ok('import string: oleaut32 #444 hashed with the reference name', s.includes('oleaut32.oaenableperusertlibregistration'));
  ok('import string: delay-load imports are not part of the imphash', !s.some((x) => x.startsWith('urlmon.')));
}

// ---------------------------------------------------------------------------
// 8) flat suspicious API list (PE / ELF / Mach-O) and reports
// ---------------------------------------------------------------------------
{
  const l = await W.listSuspiciousApis(fx(FX_HOLLOW));
  eq('PE list format', l.format, 'pe');
  const wpm = l.apis.find((a) => a.name === 'WriteProcessMemory');
  ok('PE list: one row per function with all capabilities', wpm && l.apis.filter((a) => a.name === 'WriteProcessMemory').length === 1 && wpm.capabilities.length >= 2);
  ok('PE list row shape', wpm && wpm.module === 'KERNEL32.dll' && wpm.kind === 'import' && wpm.signal === 'high' && typeof wpm.capability === 'string' && wpm.capabilityId);
  const rank = { high: 0, medium: 1, low: 2 };
  ok('PE list ordered high, medium, low', l.apis.every((a, i) => i === 0 || rank[l.apis[i - 1].signal] <= rank[a.signal]));
  ok('PE list for hollow: every import belongs to the complete hollowing chain, so all rows are high', l.apis.length > 0 && l.apis.every((a) => a.signal === 'high'));
  const cp = l.apis.find((a) => a.name === 'CreateProcessA');
  ok('PE list: row takes the strongest signal of its capabilities (CreateProcessA high via the sequence, low via process_creation)', cp && cp.signal === 'high' && cp.capabilities.some((c) => c.id === 'process_creation' && c.signal === 'low'));
  const ls = await W.listSuspiciousApis(fx(FX_STRS));
  ok('PE list: string-evidence rows never high', ls.apis.filter((a) => a.kind === 'string').every((a) => a.signal !== 'high'));
  ok('PE list for strs has medium (string) and low (GetProcAddress) rows, ordered', ls.apis.some((a) => a.signal === 'medium') && ls.apis.some((a) => a.signal === 'low' && a.name === 'GetProcAddress') && ls.apis.every((a, i) => i === 0 || rank[ls.apis[i - 1].signal] <= rank[a.signal]));
  const e = await W.listSuspiciousApis(fx(ELF_NORELRO_A64BE));
  eq('ELF list format', e.format, 'elf');
  ok('ELF list: ptrace high-signal, socket low-signal', e.apis.some((a) => a.name === 'ptrace' && a.signal === 'high') && e.apis.some((a) => a.name === 'socket' && a.signal === 'low'));
  ok('ELF list: same row keys as PE', e.apis.length > 0 && JSON.stringify(Object.keys(e.apis[0]).sort()) === JSON.stringify(Object.keys(wpm).sort()));
  const m = await W.listSuspiciousApis(fx(MACHO_I386_OBJ));
  ok('Mach-O list format', m.format === 'macho' && Array.isArray(m.apis));
  const bad = await W.listSuspiciousApis(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
  ok('unknown format gives an error object', !!bad.error);
  const rep = await W.winCapabilitiesReport(Buffer.from(fx(FX_HOLLOW)).toString('base64'));
  ok('report title', rep.startsWith('PE Capabilities (Windows API behaviour)\n====='));
  ok('report lists steps', /\+ Unmap the original image \(required\): ntdll\.dll!NtUnmapViewOfSection \[import\]/.test(rep));
  ok('report has three signal sections', rep.includes('High-signal (rare in ordinary software) capabilities') && rep.includes('Medium-signal (seen in 2% to 15% of ordinary software, or string evidence only) capabilities') && rep.includes('Low-signal (common in ordinary software) capabilities'));
  ok('report shows the benign rate', /seen in 8\.2% of ordinary software/.test(rep));
  const rs = await W.winCapabilitiesReport(Buffer.from(fx(FX_STRS)).toString('base64'));
  ok('report explains the ceiling (cmd_command)', /seen in 1\.5% of ordinary software \(342 clean native PE files\); signal low: common functionality; meaningful only in combination/.test(rs));
  ok('report has MalAPI link', rep.includes('https://malapi.io/winapi/NtUnmapViewOfSection'));
  const srep = await W.suspiciousApisReport(Buffer.from(fx(FX_HOLLOW)).toString('base64'));
  ok('suspicious report title', srep.startsWith('Suspicious API Functions\n====='));
  ok('suspicious report row', /KERNEL32\.dll!WriteProcessMemory  \[import\]/.test(srep));
  ok('report on non-PE input is an Error string', (await W.winCapabilitiesReport('00112233')).startsWith('Error: '));
  ok('report on empty input is an Error string', (await W.winCapabilitiesReport('')).startsWith('Error: '));
  ok('no em / en dashes in reports', !/[\u2013\u2014]/.test(rep + srep));
  // malformed PE: truncated copy must not throw
  const t = fx(FX_HOLLOW).slice(0, 700);
  let threw = false, res;
  try { res = await W.analyzeWinCapabilities(t); } catch { threw = true; }
  ok('truncated PE does not throw', !threw && res && (res.error || Array.isArray(res.capabilities)));
}

console.log(`\nwinCapabilities.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
