// The self-contained analysis modules, loaded eagerly. Used only by
// scripts/gen-op-catalog.mjs (and tests) to generate extensionParamsCatalog.js:
// the catalogue itself (extensionOps.js) loads each module on first use.
//
// Each module exports `OPS` ({ id, name, category, func, params }) and, when an
// operation takes parameters, `PARAMS` (same shape as parameterDefinitions
// entries). Add a module here and re-run the generator.

import { OPS as PE_DEEP_OPS } from './binary/peDeep.js';
import { OPS as AUTHENTICODE_OPS } from './binary/authenticode.js';
import { OPS as DOTNET_OPS } from './binary/dotnetMeta.js';
import { OPS as PDF_OPS, PARAMS as PDF_PARAMS } from './docs/pdf.js';
import { OPS as LNK_OPS, PARAMS as LNK_PARAMS } from './docs/lnk.js';
import { OPS as EML_OPS, PARAMS as EML_PARAMS } from './docs/eml.js';
import { OPS as ELF_DEEP_OPS } from './binary/elfDeep.js';
import { OPS as MACHO_DEEP_OPS } from './binary/machoDeep.js';
import { OPS as API_HASH_OPS } from './binary/apiHash.js';
import { OPS as DRIVER_OPS } from './binary/driverTriage.js';
import { OPS as ART_SQLITE_OPS, PARAMS as ART_SQLITE_PARAMS } from './artifacts/sqlite.js';
import { OPS as ART_EVTX_OPS, PARAMS as ART_EVTX_PARAMS } from './artifacts/evtx.js';
import { OPS as ART_REGF_OPS, PARAMS as ART_REGF_PARAMS } from './artifacts/regf.js';
import { OPS as ART_PREFETCH_OPS, PARAMS as ART_PREFETCH_PARAMS } from './artifacts/prefetch.js';
import { OPS as ART_MFT_OPS, PARAMS as ART_MFT_PARAMS } from './artifacts/mft.js';
import { OPS as ART_JUMPLIST_OPS, PARAMS as ART_JUMPLIST_PARAMS } from './artifacts/jumplist.js';
import { OPS as ART_MINIDUMP_OPS, PARAMS as ART_MINIDUMP_PARAMS } from './artifacts/minidump.js';
import { OPS as ART_UTMP_OPS, PARAMS as ART_UTMP_PARAMS } from './artifacts/utmp.js';
import { OPS as WIN_CAPS_OPS } from './binary/winCapabilities.js';
import { OPS as UTIL_OPS, PARAMS as UTIL_PARAMS } from './utilpack/index.js';
import { OPS as COMPRESS_OPS, PARAMS as COMPRESS_PARAMS } from './compress/compressOps.js';
import { OPS as X0_OPS, PARAMS as X0_PARAMS } from './viewers/asn1View.js';
import { OPS as X1_OPS } from './viewers/bplist.js';
import { OPS as X2_OPS } from './viewers/bsonAvroBencode.js';
import { OPS as X3_OPS } from './viewers/cborMsgpack.js';
import { OPS as X4_OPS } from './viewers/javaSer.js';
import { OPS as X5_OPS, PARAMS as X5_PARAMS } from './viewers/jose.js';
import { OPS as X6_OPS, PARAMS as X6_PARAMS } from './viewers/jwtViewer.js';
import { OPS as X7_OPS, PARAMS as X7_PARAMS } from './viewers/kerberos.js';
import { OPS as X8_OPS, PARAMS as X8_PARAMS } from './viewers/nrbf.js';
import { OPS as X9_OPS, PARAMS as X9_PARAMS } from './viewers/ntlm.js';
import { OPS as X10_OPS } from './viewers/pgpPackets.js';
import { OPS as X11_OPS } from './viewers/phpSer.js';
import { OPS as X12_OPS } from './viewers/pickle.js';
import { OPS as X13_OPS, PARAMS as X13_PARAMS } from './viewers/pki.js';
import { OPS as X14_OPS, PARAMS as X14_PARAMS } from './viewers/protoThrift.js';
import { OPS as X15_OPS } from './viewers/rubyMarshal.js';
import { OPS as X16_OPS } from './viewers/saml.js';
import { OPS as X17_OPS, PARAMS as X17_PARAMS } from './viewers/signFiles.js';
import { OPS as X18_OPS, PARAMS as X18_PARAMS } from './viewers/ssh.js';
import { OPS as X19_OPS } from './viewers/textFormats.js';
import { OPS as X20_OPS, PARAMS as X20_PARAMS } from './viewers/tokens.js';
import { OPS as X21_OPS, PARAMS as X21_PARAMS } from './disasm/report.js';
import { OPS as STEGPX_OPS, PARAMS as STEGPX_PARAMS } from './stegpixel/ops.js';
import { OPS as PCAP_OPS, PARAMS as PCAP_PARAMS } from './pcap/pcapOps.js';
import { OPS as STEGAUDIO_OPS, PARAMS as STEGAUDIO_PARAMS } from './stegaudio/index.js';
import { OPS as STEGJPEG_OPS, PARAMS as STEGJPEG_PARAMS } from './stegjpeg/ops.js';
import { OPS as WINAPI_OPS } from './binary/winapiOps.js';
import { OPS as OFFICE_OPS, PARAMS as OFFICE_PARAMS } from './docs/officeTriage.js';

export const MODULE_PATHS = ['./binary/peDeep.js', './binary/authenticode.js', './binary/dotnetMeta.js', './docs/pdf.js', './docs/lnk.js', './docs/eml.js', './docs/officeTriage.js', './artifacts/sqlite.js', './artifacts/evtx.js', './artifacts/regf.js', './artifacts/prefetch.js', './artifacts/mft.js', './artifacts/jumplist.js', './artifacts/minidump.js', './artifacts/utmp.js', './utilpack/index.js', './compress/compressOps.js', './viewers/asn1View.js', './viewers/bplist.js', './viewers/bsonAvroBencode.js', './viewers/cborMsgpack.js', './viewers/javaSer.js', './viewers/jose.js', './viewers/jwtViewer.js', './viewers/kerberos.js', './viewers/nrbf.js', './viewers/ntlm.js', './viewers/pgpPackets.js', './viewers/phpSer.js', './viewers/pickle.js', './viewers/pki.js', './viewers/protoThrift.js', './viewers/rubyMarshal.js', './viewers/saml.js', './viewers/signFiles.js', './viewers/ssh.js', './viewers/textFormats.js', './viewers/tokens.js', './disasm/report.js', './stegpixel/ops.js', './pcap/pcapOps.js', './stegaudio/index.js', './stegjpeg/ops.js', './binary/winapiOps.js', './binary/winCapabilities.js', './binary/driverTriage.js', './binary/apiHash.js', './binary/elfDeep.js', './binary/machoDeep.js'];

export const MODULES = [
  { ops: PE_DEEP_OPS, params: null },
  { ops: AUTHENTICODE_OPS, params: null },
  { ops: DOTNET_OPS, params: null },
  { ops: PDF_OPS, params: PDF_PARAMS },
  { ops: LNK_OPS, params: LNK_PARAMS },
  { ops: EML_OPS, params: EML_PARAMS },
  { ops: OFFICE_OPS, params: OFFICE_PARAMS },
  { ops: ART_SQLITE_OPS, params: ART_SQLITE_PARAMS },
  { ops: ART_EVTX_OPS, params: ART_EVTX_PARAMS },
  { ops: ART_REGF_OPS, params: ART_REGF_PARAMS },
  { ops: ART_PREFETCH_OPS, params: ART_PREFETCH_PARAMS },
  { ops: ART_MFT_OPS, params: ART_MFT_PARAMS },
  { ops: ART_JUMPLIST_OPS, params: ART_JUMPLIST_PARAMS },
  { ops: ART_MINIDUMP_OPS, params: ART_MINIDUMP_PARAMS },
  { ops: ART_UTMP_OPS, params: ART_UTMP_PARAMS },
  { ops: UTIL_OPS, params: UTIL_PARAMS },
  { ops: COMPRESS_OPS, params: COMPRESS_PARAMS },
  { ops: X0_OPS, params: X0_PARAMS },
  { ops: X1_OPS, params: null },
  { ops: X2_OPS, params: null },
  { ops: X3_OPS, params: null },
  { ops: X4_OPS, params: null },
  { ops: X5_OPS, params: X5_PARAMS },
  { ops: X6_OPS, params: X6_PARAMS },
  { ops: X7_OPS, params: X7_PARAMS },
  { ops: X8_OPS, params: X8_PARAMS },
  { ops: X9_OPS, params: X9_PARAMS },
  { ops: X10_OPS, params: null },
  { ops: X11_OPS, params: null },
  { ops: X12_OPS, params: null },
  { ops: X13_OPS, params: X13_PARAMS },
  { ops: X14_OPS, params: X14_PARAMS },
  { ops: X15_OPS, params: null },
  { ops: X16_OPS, params: null },
  { ops: X17_OPS, params: X17_PARAMS },
  { ops: X18_OPS, params: X18_PARAMS },
  { ops: X19_OPS, params: null },
  { ops: X20_OPS, params: X20_PARAMS },
  { ops: X21_OPS, params: X21_PARAMS },
  { ops: STEGPX_OPS, params: STEGPX_PARAMS },
  { ops: PCAP_OPS, params: PCAP_PARAMS },
  { ops: STEGAUDIO_OPS, params: STEGAUDIO_PARAMS },
  { ops: STEGJPEG_OPS, params: STEGJPEG_PARAMS },
  { ops: WINAPI_OPS, params: null },
  { ops: WIN_CAPS_OPS, params: null },
  { ops: DRIVER_OPS, params: null },
  { ops: API_HASH_OPS, params: null },
  { ops: ELF_DEEP_OPS, params: null },
  { ops: MACHO_DEEP_OPS, params: null },
];

const seen = new Set();
export const EXTENSION_OPS = [];
export const EXTENSION_PARAMS = {};

for (const mod of MODULES) {
  for (const op of mod.ops || []) {
    if (!op || !op.id || typeof op.func !== 'function' || seen.has(op.id)) continue;
    seen.add(op.id);
    const names = op.params || [];
    EXTENSION_OPS.push({
      id: op.id,
      name: op.name,
      type: op.type || 'analysis',
      category: op.category || 'binary_analysis',
      // The catalogue calls func(input, ...positional parameter values).
      func: op.func,
      params: names,
      mod: MODULES.indexOf(mod),
    });
  }
  Object.assign(EXTENSION_PARAMS, mod.params || {});
}
