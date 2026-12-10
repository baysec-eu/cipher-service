// Kernel driver triage test. Run: node tests/driverTriage.test.mjs
//
// Embedded fixtures (gzip+base64) are minimal MinGW-built PE files that only
// IMPORT chosen kernel routines and contain chosen UTF-16 strings and opcode
// pattern bytes stored as data in the code section. They implement nothing and
// are not loadable drivers. Built by the scratch script fix/build.sh:
//   phys_open.sys      x64: MmMapIoSpace, MmUnmapIoSpace, MmGetPhysicalAddress, ZwOpenSection,
//                      ZwMapViewOfSection, IoCreateDevice, IoCreateSymbolicLink, IofCompleteRequest;
//                      strings \Device\BaysecTestPhys, \DosDevices\BaysecTestPhys, \Device\PhysicalMemory;
//                      bytes: wrmsr idiom with mov ecx,0xC0000082, rdmsr idiom with mov ecx,0x1B,
//                      in al,dx after movzx edx,cx, out dx,al after mov dx,0x70, two cmp eax,IOCTL + jcc
//   phys_secure.sys    same imports + ZwSetSecurityObject, SDDL D:P(A;;GA;;;SY)(A;;GA;;;BA), no opcode bytes
//   phys_everyone.sys  same imports as phys_open, SDDL D:P(A;;GA;;;SY)(A;;GRGW;;;WD), no opcode bytes
//   rootkitish32.sys   x86: PsLookupProcessByProcessId, PsReferencePrimaryToken, ZwDuplicateToken,
//                      ZwSetInformationProcess, ZwOpenProcess, ZwTerminateProcess, KeStackAttachProcess,
//                      KeUnstackDetachProcess, ObUnRegisterCallbacks, PsRemoveLoadImageNotifyRoutine,
//                      CmUnRegisterCallback, KeServiceDescriptorTable (data), MmGetSystemRoutineAddress,
//                      IoCreateDevice, IoCreateSymbolicLink, ZwLoadDriver, KdDisableDebugger,
//                      HAL READ_PORT_UCHAR / WRITE_PORT_UCHAR, FLTMGR FltEnumerateFilters;
//                      bytes: CR0 write-protect clear sequence (x86)
//   minifilter.sys     FltRegisterFilter, FltStartFiltering, FltUnregisterFilter, FltCreateFile,
//                      PsSetCreateProcessNotifyRoutineEx, ObRegisterCallbacks, ObUnRegisterCallbacks,
//                      CmRegisterCallbackEx, CmUnRegisterCallback, ZwCreateFile, ZwWriteFile, ZwSetValueKey
//   netfilter.sys      NDIS NdisFRegisterFilterDriver, NdisAllocateNetBufferListPool; fwpkclnt
//                      FwpsCalloutRegister0, FwpsInjectNetworkSendAsync0, FwpmBfeStateGet0; WDFLDR
//                      WdfVersionBind; NETIO WskRegister
//   kbdfilter.sys      IoAttachDeviceToDeviceStack, IoCreateDevice, IoDeleteDevice; \Device\KeyboardClass0
//   display.sys        win32k.sys EngAllocMem
//   noimports.sys      native, no imports, INIT section
//   nativeapp.exe      native subsystem, imports ntdll.dll only (user-mode native program)
//   userapp.exe        console program importing KERNEL32.dll
// Optional checks run on real drivers and user-mode samples when present locally
// (paths below, override with DRIVER_SAMPLES / USER_SAMPLES).
import { gunzipSync } from 'zlib';
import { webcrypto } from 'crypto';
import { readFileSync, existsSync } from 'fs';
if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
if (!globalThis.btoa) globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
if (!globalThis.atob) globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const M = await import('../src/lib/binary/driverTriage.js');
const { parsePE } = await import('../src/lib/binary/peParser.js');
const W = await import('../src/lib/winapi/winapiData.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `want=${JSON.stringify(want)} got=${JSON.stringify(got)}`); }

const FIX = {
  'phys_open.sys': 'H4sIAAAAAAACE+1Wz2sTQRR+SRv7yzZ78NDiwa1Y6EFCyMmDhaStuIHGhqZ6KD1ku5m2a7M76+72101aEUGU4NXL4l/gQbT21B8XkRTqzaP0JCLSY2/x7e7LNrU1KiiizQez38w337yZtwzDy0yUoAkAmrFVKgBr4CMJP8ZdbF0X1rvgRdtO71poZKd3fFa1RMPkM6asiYqs69wWp5hozuuiqovDozlR4wUW6+xsv0QxstcACvcj8Phpz1w17j7Ewh3h8GXvUK0kitgE/2ghoH7YP7eLiDtwkfeTydwGCEE+5C8M1h52hMM8hNqkMPEHoTpJZwG64ddhYFypznzMZks28vOa3ILkIEgtn76RHnf756r/xPWdOepDOR8zC7ItY9/NJU6+1qM+PFIypvo+L+ck+dpP8JmsyBXKPUu+s8d8g9DAP4VK3zO8HaVSpe8J8QqxSTxFPEY8SJzweKBZvAh2ZKADKXrPjVj24pajr9593i5PrxvwZbt8uF/59Xn8RhPS5p4odWzVTtH8CsCG9HBL2vwkRuPH5hv4vVjda5EeRV7iiyOtXt0N9Wxsl0qNv3J6MAnDwGABVFCQJ/Fpn4VlsLyxDEXIoKoBBxPV763n6K+NYqE6iKvdOAyVcU+zg9j19v/ZdVV0C349IBCLQlAfeNxKfIU4TtxPXCEE7+E34/8d/TWF3lLKr1NOwhrpb4n3iA+IhRTVHsQJYin1Z+I0QZoPmUy22TBbUBXmFktVJbesTfGiqoyo+pxbHKX59BDXjCKz2Ri7M88sLLRaIKNdZ3Z2dtlSFbmYKhRMZuEVa0M9IxtpnjNkN2o7jm/qWo0ShYlFdNxS2eLodI4ptsp197pNLI4aTA+EJNRtus2tOVMvxtgS+6sXIO7XdBvOG2fXee98cD46+86B03gZTwe+AusVxxUADgAA',
  'phys_secure.sys': 'H4sIAAAAAAACE+1WQWsTURCepMam0bYreGhB6BYspCAheCrWwyaNtIHGhCaKhh6y2byaNdl9cXfTJDex4k0JXj2t+Aukh+JJ8OKl4Nmjv0AEvcbZ7CRZMWktKFKaLzy+N19mJm9mH5tJ5dswAQDncHU6AAfgQoLj8RjXzMK7GdifOlw88G0eLubKqinWDP7AkDVRkXWdW2KRiUZdF1VdTKSzosZLLDI9HbpKOTK3AErPAvDi1Xyll/crRPwX/P5r3UOdJ1HEJbhH8wHt/e65HQQcw0HBLeZ7GcAHBZ8b2I8dbIRBHYK3KCx833dE0RmAK3ByNKVu6EhELNa0gHyotn5xgxYUkreTOWd/udcTv6dHHr+IUZItGZ+RU0uU/IK/+uGRpIjq+nVrlsgvNMTPYFWuUO0Z8rv4m18cxjhV6Cy9xdvRbneWXhO/JH5CbBAXibeI48TXuzy78HTczFOIvS+TG88DP/CNs7F385Nv/v2HdnvclbODBNzA13kYYrCKn3XiVcjCfVgeosdxt+yJ38YMDHZBBQV5G3OVoQVm15ahCilUNeBgoDoMTjxHf28WE9U4Rjt5GCq5rmbhmRyrjrnYyN//07j+f6XgzhNzxGHiILFALBGvEEeF/hwiHTUudAij7P+NsGfQexNz55Rh+Ej6Z+JvxMEY9ZE4Shwnvkdcjv3bfBOQ5GsGky2WYLuqwpzhqadkW1qRV1VlU9UrzrCU5DtrXKtVmcW22KM6M3HwmoSUts6sTLllqopcjZVKBjNNgCnUU3ItybM12ckaQvuOrnmUWcg30OOuyhrpnSxTLJXrzrXIN9I1pveES2hnmYVm3VCtVrr4EL/oDdrHLN3iZsXQqxHWZH/9AkRpprODtmDP2aIdtqP2ii3Z43fjWcBP8pZ89wAOAAA=',
  'phys_everyone.sys': 'H4sIAAAAAAACE+1WQW8SURAeqFiKtu7BGHpym9iEJoaQnhrrAShNISlCAG0kHFiWV9nA7sPdbYGbsYnxoiFePa2/wQPxZOLNpIm/ob/Ak/GGs7sDrEpQD0ab8m1evve+nZl9M/vyMtlyHxYA4BKO4RBgAC7i8Gs8wbFy890KvF06XRv49k/XSg3FENs6f6RLqihLmsZNscZE/UgTFU1M5YqiyussurwcukUx8rsA9WcBePl6tTmK+xmi/it+/21nU5dJFHEI7tZ8QHO/u28bAXtho+omU7kB4IOqz3Uc+04mwiQPwZsUJv7cNyPpPEAY/hxtjJue8T5qsq45qjvlNk5uUoJq5l6mZM+vj2ri99TIYxfV65IpgVMBiJFd8Hs7/FY8qrh2Ts5xsgtNsdNZi8uUe57srv5kl4Q5zhWG62/wdPT7w/VXxE+JdeIacYE4Sbzp8LyC5xsnZ4vpF4EveOOkT+5+8q2+/zD/pxcJKbiD13kEErCNzx7xNhThIWx49AKOA3p3gF4b5F/BOYNjUEBGrmCsBvTAcNYStCCLqgocdFSnwfbnaO+NYqCaRG87DkOl5Ggm7KIFcyJx0HA27fu/6zdCWHD7CYFYFMb9hcNB4i3iGHGEeEgY36c/rP93RDyNXjfh9inTMCD9I/EZ8VdiIUG9B/EmcTrxd+IsQIbv6EwyWYodKzKzm6WRUuypNd5S5H1Fa9rNUYYf7nC13WImK7DHR8zARmsRsuoeM/ONnqHIUitRr+vMMACWUM9K7QwvtiU7agjX9zXVo1yDcgctHiiskzssMtlUuGYfl3In12baWIjDzKGZ3GjqWivKuuyfHoAY9XRW0BKssCVaEStmbVnzm/Fi4ButJEFdAA4AAA==',
  'rootkitish32.sys': 'H4sIAAAAAAACE+2XT4gbdRTHX3Zb3W73T6g9WCk6LS4UkfDqSYqHSTLZbtxsd5jMYrts6U6S32bHzJ/wm0m68bSoSG1FgiiU1YOCB5E99LDIKh4Cu4cetiLSgwcPe1DowUOFQnsQ45vML9msXauigpU8+OT7m/d7783vTSB5MzVbh34A2Ec0mwDrEJoMf2zLxMhTX4zA2oEbx9YjmRvH9EXTk8rcLXLDlvKG47i+lGMSrziS6UjKdFay3QKLDQ8PPi1qqCmATGQ/vP3+kVK77jaM9B+M9D3bOtSgcEpEFHZOF6z7wnNHxPlbNh9ebNYDvxxpJbbyop38aHcTVErtf0CTKoAFf91Wqe7cA/ZjPlvySa+1D9TX3USnlfn0mbQerI+2n0EQ98juOHLPx3jB8A2A24EDRdzA7jg6khwzw7hWz7K45+AecZxZbl70rop6I/fFJaBnD7V99LUswxXYaI5BXIZ6vTn2sxzqPaF3hN4W+qPQW0K/F7ot9Duh3wq9KXRL6HWhm0IbQteFrgldbenWqNQYazZ/aY4eb2xs9b6vf9pmTn7z+WHSN3+4kho6f/en1154bxlliBxpbNR7T+f/b3OggAsefTKoggl5Uo+8CTCgRitGHr3l80GD0p75O5l/Pq/zHxKV4XniBBElHicGiHniLDFBILFMqMQSUSYkYpGoE5eIq9G9J5ZmM5hqdrRnvxlvuh7bdiKcW852+e6Qb42uC10+OQnQ+J0BcSAe6pOkKNYK6RzhEG8QK8RnxFfELWIf3eMocYrQiSpxmVghPiU2E/9+bYBxy085FZtxw2fjpuUz7pFXS8WVC+q0pl+YSU7ENZopX9LSeqrbRZa0ZxyNFU2PspKGZeWMfCmYP9NukjOqp7CqmWfBENX2ZGt2zrXMfMZ0KLIfJguK6Rk5i0JzlWKRcRrMJlmW8SBRYV6em2Xf5XoQArA/2PPpJnGfPhdV7uaZ5wWD4SSbcbxgR2G7dh6FKfs087M1OqKtuRXfdFi8UODB5gBM5+4/vwcHQPUyrluqlEWZRE0s0oVgaFQ9jS0wzpw8U7lpG7ymuyXmwMHWju1WWcY1CmnbKLIzrm8u1MR9AYZg9qJSKVP/9CjCJBgmXxCvcLNK7dOwOXtxusycdgujdJ1lftpZcLlt+Kbb2YnSjs64bTpUrdNxOKCOZ/Sp01osey4LcFgOmYhnYgXLghO0/rs4vuuVuGPF2BJ7KH8AouHrQgQH8RA+gcfxGXwOT2ECX0QNZzGHLyPHV/BVvIzv4AoGLxtDFP8Yhu8ZgSzj63gJ38I6votX8QP8ED/GT3AVr+EaruOX2MBNvI6939r/ov0KNRK8XAAQAAA=',
  'minifilter.sys': 'H4sIAAAAAAACE+2Xz08TQRTHX6sQBIsb9QCJiUsiCQezKRfDwcNi+VFigWULisRDt+0Im253yewQ4WY0IfGg6VkTM2dPHjggJxJuRhLiyfgnGA94MvFSZztva38IxhME95tMP/PevpmdeZvdvpleqsA5ADgvWrUKsA1SOvxdT0Trvb7TC1sX9ge2Y5n9gfkV21dXqbdMrbJasFzXY2qeqHTNVW1XHZvNqmWvSLREovsGzmGMAxQ3O+Hl6/5SOO8haPGeePwmdAqjC51J0RS5tBhgPy7XHagjMAKtys1kbgHEICdCVelXwtmVFrupKxYE4MSP2XSuPuM/6Z0hl3aUNEbWmZy+vrf65lDivjljdHIcwksqxnW2x03NTM0H/Wth7uINuWyI02jRYpZ8lrWHHsR1N8cJt67ZMq6WGwMXcPEPcZQ4XgFzlMP5lLa4OxDpVKg62D0KUKlUB3/qkl+RX5AfkDvIt8hXyKdIiswjzRqjDJ9uDe/uRc/oP1b6+cH74DM+/Cn943v6Rce3S8L37PZBrH93L8rO2ZehyHoqjdSRi8g+5BBSRY4gk0hFqddlNXYhq6j6/02LHelkpRu/+0lT1qkrDb6HwvfZOHq8OodjkWPIxbnmOBftTeQb5BbyI/IwHGdibW6e7P0AJhyWosRiZMJ2iDhTCNsky7bPCBUe8StKXOHLMosy6bDdZXGmEr4FlzZHAqTK4eCU5Th5q1AaXw9OKqnygtt6BaAHZvOtXl+U3bP59mgfEmD4WYKrNahXIL4/4zH70YbprTHbJeJWvbD0uGE7cFnYYsw9y1kjd8kGXBH2fWqHl2Wt39AmMvPTk6aWfZAFuGoc31zm+SXqOhpZJ9Gbdlo/AHhW411c4X1c5UM8yUe4ztPc4Is8StDZ1i8Hd5hdABIAAA==',
  'netfilter.sys': 'H4sIAAAAAAACE+1WQWsTURCexEZjpekePKQgdAsWeijLeu8hiduYQExDN7TqKenuS7tmsxt2X4y9iYroQclZQdareBDxUHsqeLVQ8gtEPHpQEPQW38tO0jS1FS9iyX4w+d58M2/2zWPJztUbLTgFAGPMOh2ALfCRgD/jDrPY9HYM3p7dndkK5XZnihuGK9Yde90p10StbFk2FdeI6DQs0bBEZUkVa7ZOpImJ8YtYo7AIoD+IwJNnU9Ve3a8ghc+Fw/PdQ0VRFJkJ/tFCgOuwf26OCHc4Sn4zL1YAQlAK+Rv7e/cXwn4fwmBTrHEhfEzTBYA4/D12WN1rx8QlSm5Tv3y/t35z+1dQyuazRb6+0LsTnnf6cJ7k6GVa9q8DZMyLHsxjR0pIhp/X7TmBzxz/TZ5DTFvD3gtYL3YoLwUBThQ6s5/Y29FqdWbbyNvIL5Gfdnly+j7mt4f8Nwf8ACcLmUd7784wvtTO/PiWeRz5Msm0ewt7oamd98HtjAAE/3saRY4jC8gisoycQO7/fyCO8gP839gYGPQ+JP055eGA9plpH5nvDWjfmfaT+a8HtDH25Y8mj35OHGPzyMpQ7hr6d4f050P+q+S/qQuQbtZrqQpRaZmSK4TKfJ5kmnu5bJp2gy6TdcOlxJH5KMT1rHWTaDRPaNN2qiqx9KS7aWl89MrrhptkmzRWicVTjUqFODm2u2DbJqvK4+levbRhsl/FMW4Rh+1ddau9CPf0ygpxXMO2Uoal9wd1tEqzXtVMi0rupstD5xO+5ZWsKqnXVa7NcX+xmF1CYYH5q0o6pyz3MgKMFGSc6b2oJ3hxT/TmPNkLrmVU8AskcrzUABAAAA==',
  'kbdfilter.sys': 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDZWhr7Zktkwcz8w6DFxMzHpgB3FBhVUAGIBiNMYGaBsJoi7QYAVxAGBBIhn1JwYGBgZEhghGuF6EQwBhD8EkD0F9PgJfJ4OQFNPJPBwgLsEK9ArSa0ogXoT5je45xBBkODp5xkCYsvAwoQJKYyQ1OkVpSSWJELiiMEAqo4DVR3QSQ56mRB1J2CRDlLHhUVdUWpOfjLU7wFQdTwY6pwYRsGQAv9Vg4CpY8KE/6pOUNoITPPLt4wGzggAHp0XdoLKf8NLHt8/evSyygAzuEezzQVGyQOHR0Nn+IMYBheGVIYyhkyGZCAdw+ANJCsZkhjyGRIZihhSGJwZcoCsYiA0gNSVApD6l0MAXg9DaFzlCxTg4o+CgQUaSA29HQ6Qdgo2kAEVb4PSMxxIk2di8Mx3LClJTM5wSS3LTE4NyYfQwUChbGAL1DPfuSg1sSQVIgpqz3kCVeSkIkSg7RMozivJL84uysvRS61IHY1FCoABpE1nsMBigcOC0eAYaQAAJPfsYgAOAAA=',
  'display.sys': 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWhr7Zktkwcz8w6DFxMzHpMDABOWxQQQEoBjqNEcZngrgbBFjBikEGQjyzToGBgZEhAahUAaEfmSGA8IcAsqcMGBgy8HkaGDA8DKQDCwM0e9CAXklqRQkD1LVQv8E9BwVAuQS9opTEkkSwMyGKkcMI4UQHvUyIugyon8DqOLCoK0rNyU+G+skBqo4LQ50TwygYlsDwwOEJyOC/qhIwVU2YwC/fMho4IwAICEDLUyj4DwW4+KNgeAENAwQ7xgBST2EDHgb4+QwMrnnpjjnAusQ3NRda55Rn5hkbZesVVxaPhvOgBQrQun/BaFCMRAAAIoZEIwAMAAA=',
  'noimports.sys': 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDZmhr7Zktkwcz8w6DFxMzHpMDABOUxQQQG4tQ6MMD4TxN0gwApT6ADxTPwnBgZGhgSgUgU0/QLo5iEzGRgMGBgkGOgPPP08Q0A0D5Lf4J6DAqBPEvSKUhJLEqG+UoCqY0NVBwwCB71MiDoJqJ/A6jgw1TGMghENDA94WF7kn3rg+43DE0ZDY+SB/1CAiz8KRsEoGL4AAENYiQoACgAA',
  'nativeapp.exe': 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWhr7Zktkwcz8w6DFxMzHpMDABOWxQQQEoBjqNEcZngrgbBFjBikEGQjyzu4KBgZEhAahUAaEfmSGA8IcAsqcMGBim4PM0MGB4GEgHDkBzJfDI65WkVpQwQF0L9Rvcc1AAlEvQK0pJLEkEOxOiGDmMEE500MuEqJsC9RNYHQcWdUWpOfnJUD85QNVxYahzYhgFwxIcnoAK/qsaAVMViFYC06MhNLyBgACkPJWA0v+hACaPzh8FwwtoGCDYHQaQegobiICKZxkQJ87A4FfikllckJNYGVxSlJmXDqyN/UpCUotyM/MSS1IDivKTU4uLoXUTEOeVpOTk6AHxaJTQFyhA6/4FHAtGA2PkAQDbHbpGAAwAAA==',
  'userapp.exe': 'H4sIAAAAAAACE/ONmsDAzMDAwALE//8zMOxggAAHBsKgAYj55HfxMWzhPKu4g9HnrGJIRmaxQkFRfnpRYq5CcmJeXn6JQlKqQlFpnkJmnoKLf7BCbn5Kqh4vL5cK1IwAVwaGlDYWhr7Zktkwcz8w6DFxMzHpMDABOWxQQQEoBjqNEcZngrgbBFjBikEGQjxjn8QA9FcCUKkCQj8yQwDhDwFkTxkwMEzA52lgwPAwkA4cgOZK4JHXK0mtKGGAuhbqN7jnoAAol6BXlJJYkgjxJlgxchghnOiglwlRNwHqJ7A6DizqilJz8pOhfnKAquPCUOfEMAqGJTg8ARX8VzUCpioQrQSmR0NoeAMJAUh5KgCl3Z2drRQ03P1CNRUMTfUM9QzQ1P+HAlz8UTC0gAZSBDcYQOopbCACKp5mQJw4A4NrRWZJQFF+cmpxMQMjg3tqSXBJikdiXkpOKqyeBWFv1yA/Vx9jI72UnJzR2BgAoACt+xdwLBgNjJEHABs6uNMADAAA',
};
const fx = (n) => new Uint8Array(gunzipSync(Buffer.from(FIX[n], 'base64')));
const cap = (a, id) => (a.capabilities.find((g) => g.id === id) || { imports: [] }).imports.map((x) => x.name);
const finding = (a, re) => a.findings.find((f) => re.test(f.title));
const findingsWith = (a, id) => a.findings.filter((f) => f.attack && f.attack.id === id);

// ---------------------------------------------------------------------------
// 1. Every function name in the tables exists in the WinAPI dataset (except the
//    documented exceptions, which must really be absent).
// ---------------------------------------------------------------------------
{
  const ex = await W.loadExports();
  const names = M.tableFunctionNames();
  const missing = names.filter((n) => !M.DATASET_EXCEPTIONS[n] && ex.modulesOf(n).length === 0);
  ok('table names: all present in dataset (' + (names.length - Object.keys(M.DATASET_EXCEPTIONS).length) + ' checked)', missing.length === 0, 'missing: ' + missing.join(', '));
  const presentExceptions = Object.keys(M.DATASET_EXCEPTIONS).filter((n) => ex.modulesOf(n).length > 0);
  ok('table names: every exception is really absent from the dataset', presentExceptions.length === 0, 'present: ' + presentExceptions.join(', '));
  const unused = Object.keys(M.DATASET_EXCEPTIONS).filter((n) => !names.includes(n));
  ok('table names: every exception is used by a table', unused.length === 0, unused.join(', '));
  const kernelOnly = names.filter((n) => !M.DATASET_EXCEPTIONS[n] && !ex.modulesOf(n).some((m) => m.endsWith('.sys') || m === 'ntoskrnl.exe' || m === 'hal.dll'));
  ok('table names: names listed only under ntdll.dll are Zw*/Rtl* twins of kernel exports', kernelOnly.every((n) => /^(Zw|Rtl)/.test(n)), kernelOnly.filter((n) => !/^(Zw|Rtl)/.test(n)).join(', '));
}

// ---------------------------------------------------------------------------
// 2. Synthetic drivers
// ---------------------------------------------------------------------------
{
  const a = await M.analyzeDriver(fx('phys_open.sys'));
  eq('phys_open: isDriver', a.isDriver, true);
  eq('phys_open: confidence high', a.confidence, 'high');
  eq('phys_open: PE32+', a.file.format, 'PE32+');
  ok('phys_open: evidence native + kernel imports + INIT', a.detection.evidence.some((e) => /NATIVE/.test(e)) && a.detection.evidence.some((e) => /ntoskrnl\.exe/.test(e)) && a.detection.evidence.some((e) => /INIT/.test(e)));
  ok('phys_open: model WDM', a.models[0].id === 'wdm');
  const pm = cap(a, 'physical_memory');
  for (const n of ['MmMapIoSpace', 'MmUnmapIoSpace', 'MmGetPhysicalAddress', 'ZwOpenSection', 'ZwMapViewOfSection']) ok('phys_open: physical memory group has ' + n, pm.includes(n));
  ok('phys_open: device group', cap(a, 'device').includes('IoCreateDevice') && cap(a, 'device').includes('IoCreateSymbolicLink'));
  ok('phys_open: IofCompleteRequest is an other import', a.otherImports.some((o) => o.name === 'IofCompleteRequest'));
  const dn = a.device.names.map((n) => n.kind + ':' + n.text);
  ok('phys_open: device name extracted', dn.includes('device:\\Device\\BaysecTestPhys'), dn.join(' '));
  ok('phys_open: DOS device name extracted', dn.includes('dos-device:\\DosDevices\\BaysecTestPhys'));
  ok('phys_open: physical memory section name extracted', dn.includes('device:\\Device\\PhysicalMemory'));
  eq('phys_open: device access none-visible', a.deviceAccess.state, 'none-visible');
  const hi = finding(a, /^Maps physical memory and creates a device object without a restrictive security descriptor/);
  ok('phys_open: HIGH physical memory + open device finding', hi && hi.severity === 'high');
  ok('phys_open: that finding carries T1068', hi && hi.attack && hi.attack.id === 'T1068');
  ok('phys_open: rationale in plain language', hi && /typical of drivers abused for kernel read\/write/.test(hi.rationale));
  const ins = a.instructions.patterns;
  const w = ins.wrmsr.hits.filter((h) => h.context);
  ok('phys_open: wrmsr with context found once', w.length === 1, JSON.stringify(ins.wrmsr.hits));
  ok('phys_open: wrmsr MSR named LSTAR and sensitive', w[0] && /LSTAR/.test(w[0].msrName) && w[0].sensitive === true);
  ok('phys_open: HIGH sensitive wrmsr finding', !!finding(a, /^wrmsr bytes next to a load of a system-call/));
  const r = ins.rdmsr.hits.filter((h) => h.context);
  ok('phys_open: rdmsr with context, APIC base', r.length === 1 && /APIC_BASE/.test(r[0].msrName));
  eq('phys_open: port I/O matches', ins.portIo.count, 2);
  ok('phys_open: constant port 0x70 recognised', ins.portIo.hits.some((h) => h.port === '0x70'));
  ok('phys_open: port I/O finding is medium (not all ports fixed)', (finding(a, /^Port I\/O or bus configuration access/) || {}).severity === 'medium');
  const io = a.ioctlCandidates.map((x) => x.code);
  ok('phys_open: IOCTL 0x00222004 found', io.includes('0x00222004'), io.join(' '));
  ok('phys_open: IOCTL 0x0022200b found', io.includes('0x0022200b'));
  const i1 = a.ioctlCandidates.find((x) => x.code === '0x00222004');
  ok('phys_open: IOCTL decode', i1 && i1.function === '0x801' && i1.method === 'METHOD_BUFFERED' && i1.access === 'FILE_ANY_ACCESS');
  eq('phys_open: METHOD_NEITHER decode', (a.ioctlCandidates.find((x) => x.code === '0x0022200b') || {}).method, 'METHOD_NEITHER');
  ok('phys_open: unsigned noted', !a.signing.signed && !!finding(a, /^No embedded Authenticode signature/));
  const mm = a.capabilities.find((g) => g.id === 'physical_memory').imports.find((x) => x.name === 'MmMapIoSpace');
  ok('phys_open: MmMapIoSpace prototype from the dataset', mm.signature && /MmMapIoSpace\(/.test(mm.signature.prototype), JSON.stringify(mm.signature));
  const zo = a.capabilities.find((g) => g.id === 'physical_memory').imports.find((x) => x.name === 'ZwOpenSection');
  ok('phys_open: ZwOpenSection prototype (dataset lists it under ntdll.dll)', zo.signature && /ZwOpenSection\(/.test(zo.signature.prototype) && /ntdll/i.test(zo.signature.module));
  const rep = M.formatDriverReport(a);
  ok('phys_open: report title and rule', rep.startsWith('Kernel Driver Triage\n' + '='.repeat(60)));
  ok('phys_open: report lists device names', rep.includes('\\Device\\BaysecTestPhys') && rep.includes('\\DosDevices\\BaysecTestPhys'));
  ok('phys_open: report states the false-positive caveat', /not disassembly/.test(rep) && /Chance rates measured on/.test(rep));
  ok('phys_open: report shows ATT&CK id', rep.includes('ATT&CK T1068'));
  ok('phys_open: report has no em/en dashes', !/[–—]/.test(rep));
}
{
  const a = await M.analyzeDriver(fx('phys_secure.sys'));
  eq('phys_secure: access sddl-restrictive', a.deviceAccess.state, 'sddl-restrictive');
  ok('phys_secure: SDDL parsed (SY, BA)', a.deviceAccess.sddl.length === 1 && a.deviceAccess.sddl[0].aces.map((x) => x.sid).join(',') === 'SY,BA');
  ok('phys_secure: ZwSetSecurityObject in IOCTL/access group', cap(a, 'ioctl_security').includes('ZwSetSecurityObject'));
  ok('phys_secure: no HIGH finding', !a.findings.some((f) => f.severity === 'high'), a.findings.map((f) => f.title).join(' | '));
  ok('phys_secure: medium physical memory + device finding', (finding(a, /^Maps physical memory and exposes a device/) || {}).severity === 'medium');
  ok('phys_secure: no T1068', findingsWith(a, 'T1068').length === 0);
  ok('phys_secure: no instruction hits (no opcode bytes)', a.instructions.patterns.wrmsr.count === 0 && a.instructions.patterns.portIo.count === 0);
}
{
  const a = await M.analyzeDriver(fx('phys_everyone.sys'));
  eq('phys_everyone: access sddl-permissive', a.deviceAccess.state, 'sddl-permissive');
  ok('phys_everyone: broad group Everyone', a.deviceAccess.broad.some((x) => x.sidName === 'Everyone'));
  const f = finding(a, /^Maps physical memory and creates a device object whose SDDL grants access to Everyone/);
  ok('phys_everyone: HIGH with T1068', f && f.severity === 'high' && f.attack.id === 'T1068');
}
{
  const a = await M.analyzeDriver(fx('rootkitish32.sys'));
  eq('rootkitish32: isDriver', a.isDriver, true);
  eq('rootkitish32: PE32', a.file.format, 'PE32');
  ok('rootkitish32: HAL port routines in hardware group', ['READ_PORT_UCHAR', 'WRITE_PORT_UCHAR'].every((n) => cap(a, 'hardware_io').includes(n)));
  ok('rootkitish32: token group', ['PsReferencePrimaryToken', 'ZwDuplicateToken'].every((n) => cap(a, 'token').includes(n)));
  ok('rootkitish32: process group', ['PsLookupProcessByProcessId', 'ZwOpenProcess', 'ZwTerminateProcess', 'KeStackAttachProcess', 'ZwSetInformationProcess'].every((n) => cap(a, 'process_thread').includes(n)));
  ok('rootkitish32: removal group', ['ObUnRegisterCallbacks', 'PsRemoveLoadImageNotifyRoutine', 'CmUnRegisterCallback'].every((n) => cap(a, 'callback_remove').includes(n)));
  ok('rootkitish32: SSDT reference in introspection', cap(a, 'introspection').includes('KeServiceDescriptorTable'));
  ok('rootkitish32: HIGH token replacement', (finding(a, /^Can copy or replace process tokens/) || {}).severity === 'high');
  const t = findingsWith(a, 'T1562.001');
  ok('rootkitish32: process termination + open device -> T1562.001', t.length === 1 && t[0].severity === 'high');
  const r = findingsWith(a, 'T1014');
  ok('rootkitish32: CR0 write-protect clear + SSDT -> T1014', r.length === 1 && /CR0 write-protect/.test(r[0].title));
  eq('rootkitish32: CR0 idiom recognised once', a.instructions.idioms.length, 1);
  const rm = finding(a, /^Removes kernel callbacks of a kind it never registers/);
  ok('rootkitish32: callback removal without registration (3 routines)', rm && rm.evidence.length === 3, rm ? rm.evidence.join(',') : '');
  ok('rootkitish32: filter enumeration finding', !!finding(a, /^Enumerates other drivers filters/));
  ok('rootkitish32: loads other drivers', !!finding(a, /^Loads other drivers/));
  ok('rootkitish32: kernel debugger', !!finding(a, /^Changes kernel debugger state/));
  ok('rootkitish32: port finding medium (HAL port imports + open device)', (finding(a, /^Port I\/O or bus configuration access/) || {}).severity === 'medium');
  ok('rootkitish32: model notes Filter Manager use without registration', a.models.some((m) => m.id === 'fltmgr' && /not FltRegisterFilter/.test(m.note)));
  ok('rootkitish32: findings sorted high first', a.findings[0].severity === 'high');
}
{
  const a = await M.analyzeDriver(fx('minifilter.sys'));
  ok('minifilter: model minifilter', a.models.some((m) => m.name === 'File system minifilter'));
  ok('minifilter: no WDM entry when a framework model exists', !a.models.some((m) => m.id === 'wdm'));
  ok('minifilter: callback registration group', ['PsSetCreateProcessNotifyRoutineEx', 'ObRegisterCallbacks', 'CmRegisterCallbackEx', 'FltRegisterFilter', 'FltStartFiltering'].every((n) => cap(a, 'callback_register').includes(n)));
  ok('minifilter: removal paired, no removal-only finding', !finding(a, /^Removes kernel callbacks/));
  ok('minifilter: file and registry groups', cap(a, 'file').includes('ZwCreateFile') && cap(a, 'file').includes('FltCreateFile') && cap(a, 'registry').includes('ZwSetValueKey'));
  ok('minifilter: registers callbacks finding is info', (finding(a, /^Registers kernel callbacks/) || {}).severity === 'info');
  ok('minifilter: no HIGH', !a.findings.some((f) => f.severity === 'high'));
  ok('minifilter: PAGE and INIT in evidence', a.detection.evidence.some((e) => /PAGE/.test(e) && /INIT/.test(e)));
  eq('minifilter: no device', a.deviceAccess.state, 'no-device');
}
{
  const a = await M.analyzeDriver(fx('netfilter.sys'));
  const ids = a.models.map((m) => m.name);
  ok('netfilter: WFP callout model', ids.includes('WFP callout driver'), ids.join(' | '));
  ok('netfilter: NDIS lightweight filter model', ids.includes('NDIS lightweight filter driver'));
  ok('netfilter: WSK model', a.models.some((m) => m.id === 'wsk'));
  ok('netfilter: KMDF model', a.models.some((m) => m.id === 'kmdf'));
  const net = cap(a, 'network');
  ok('netfilter: network group has 6 imports', net.length === 6 && ['NdisFRegisterFilterDriver', 'NdisAllocateNetBufferListPool', 'FwpsCalloutRegister0', 'FwpsInjectNetworkSendAsync0', 'FwpmBfeStateGet0', 'WskRegister'].every((n) => net.includes(n)), net.join(','));
  eq('netfilter: KMDF access state framework', a.deviceAccess.state, 'framework');
  ok('netfilter: KMDF caveat finding', !!finding(a, /^KMDF driver/));
}
{
  const a = await M.analyzeDriver(fx('kbdfilter.sys'));
  ok('kbdfilter: filter model', a.models.some((m) => m.id === 'filter'));
  ok('kbdfilter: keyboard stack finding', (finding(a, /^Attaches to the keyboard or mouse device stack/) || {}).severity === 'medium');
}
{
  const a = await M.analyzeDriver(fx('display.sys'));
  ok('display: display model', a.isDriver && a.models.some((m) => m.id === 'display'));
}
{
  const a = await M.analyzeDriver(fx('noimports.sys'));
  ok('noimports: driver with low confidence', a.isDriver && a.confidence === 'low');
  ok('noimports: anomaly finding', !!finding(a, /^Driver without imports/));
}
{
  const a = await M.analyzeDriver(fx('nativeapp.exe'));
  ok('nativeapp: not a driver (native user-mode program)', a.isDriver === false && /Native-subsystem user-mode program/.test(a.reason), a.reason);
  const b = await M.analyzeDriver(fx('userapp.exe'));
  ok('userapp: not a driver', b.isDriver === false && /WINDOWS_CUI/.test(b.reason), b.reason);
  const rep = await M.driverTriageReport(Buffer.from(fx('userapp.exe')).toString('hex'));
  ok('userapp: report says NOT a kernel driver', /Result: NOT a kernel driver/.test(rep));
}

// ---------------------------------------------------------------------------
// 3. Robustness
// ---------------------------------------------------------------------------
{
  eq('empty input', (await M.analyzeDriver(new Uint8Array(0))).isDriver, false);
  ok('not a PE', /Not a PE/.test((await M.analyzeDriver(new Uint8Array(200).fill(7))).reason));
  ok('non-Uint8Array', (await M.analyzeDriver('abc')).isDriver === false);
  const base = fx('phys_open.sys');
  let threw = 0, nonObj = 0;
  for (const cut of [64, 200, 400, 600, 1024, 1500, 2048, 3000]) {
    try { const r = await M.analyzeDriver(base.slice(0, cut)); if (!r || typeof r !== 'object') nonObj++; } catch (e) { threw++; }
  }
  let seed = 12345;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 4294967296;
  for (let i = 0; i < 150; i++) {
    const m = base.slice();
    for (let k = 0; k < 8; k++) m[Math.floor(rnd() * m.length)] = Math.floor(rnd() * 256);
    try { const r = await M.analyzeDriver(m); if (!r || typeof r !== 'object') nonObj++; else if (r.isDriver) M.formatDriverReport(r); } catch (e) { threw++; }
  }
  ok('truncated and mutated drivers never throw (158 cases)', threw === 0 && nonObj === 0, `threw=${threw} nonObj=${nonObj}`);
  ok('report on empty input is an Error string', (await M.driverTriageReport('')).startsWith('Error: '));
  const viaB64 = await M.driverTriageReport(Buffer.from(fx('phys_open.sys')).toString('base64'));
  ok('report accepts base64 input', viaB64.startsWith('Kernel Driver Triage'));
}

// ---------------------------------------------------------------------------
// 4. Scanner units (hand-made code sections)
// ---------------------------------------------------------------------------
function fakePE(code) {
  const bytes = new Uint8Array(code.length + 16);
  bytes.set(code, 16);
  return { bytes, pe: { sections: [{ name: '.text', characteristics: 0x60000020, rawPointer: 16, rawSize: code.length, virtualSize: code.length, virtualAddress: 0x1000 }] } };
}
{
  const { bytes, pe } = fakePE([0xcc, 0x44, 0x0f, 0x20, 0xc0, 0xc3, 0xcc, 0x0f, 0x20, 0xc0, 0x48, 0x25, 0xff, 0xff, 0xfe, 0xff, 0x0f, 0x22, 0xc0, 0xc3]);
  const s = M.scanPrivilegedInstructions(bytes, pe);
  eq('scan: mov rax,cr8 goes to the CR8 bucket', s.patterns.cr8.count, 1);
  eq('scan: CR8 hit reported at the REX prefix', s.patterns.cr8.hits[0].offset, 17);
  eq('scan: CR0 read counted', s.patterns.movFromCr.count, 1);
  eq('scan: x64 CR0 write-protect clear idiom', s.idioms.length, 1);
  eq('scan: RVA computed', s.patterns.movFromCr.hits[0].rva, 0x1000 + 7);
}
{
  const { bytes, pe } = fakePE([0x0f, 0x20, 0xc8, 0x0f, 0x20, 0x00, 0x0f, 0x22, 0xe8, 0x8b, 0xe5, 0x5d, 0xc3, 0x0f, 0xba, 0xe0, 0x0b, 0x0f, 0x83, 0xef, 0x00, 0x00, 0x00]);
  const s = M.scanPrivilegedInstructions(bytes, pe);
  ok('scan: CR1/CR5 and memory-form ModRM ignored', s.patterns.movFromCr.count === 0 && s.patterns.movToCr.count === 0);
  eq('scan: epilogue E5 5D C3 and bt/jae bytes are not port I/O', s.patterns.portIo.count, 0);
}
{
  const { bytes, pe } = fakePE([0xcc, 0x0f, 0x32, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
  const s = M.scanPrivilegedInstructions(bytes, pe);
  ok('scan: bare 0F 32 is a raw, low-confidence match', s.patterns.rdmsr.count === 1 && s.patterns.rdmsr.contextual === 0);
}
{
  const { bytes, pe } = fakePE([0xb9, 0x82, 0x04, 0x00, 0x00, 0x0f, 0x32, 0x85, 0xd2]);
  const s = M.scanPrivilegedInstructions(bytes, pe);
  ok('scan: x86 rdmsr after mov ecx,0x482 has context (VMX MSR named)', s.patterns.rdmsr.contextual === 1 && /VMX_PROCBASED/.test(s.patterns.rdmsr.hits[0].msrName));
}
{
  const { bytes, pe } = fakePE([0xba, 0xc8, 0x03, 0x00, 0x00, 0xee, 0xba, 0xc9, 0x03, 0x00, 0x00, 0x41, 0x0f, 0xb6, 0xc0, 0xee]);
  const s = M.scanPrivilegedInstructions(bytes, pe);
  ok('scan: port run (mov edx,0x3c8; out; mov edx,0x3c9; movzx; out) gives 2 matches with ports', s.patterns.portIo.count === 2 && s.patterns.portIo.hits.map((h) => h.port).join(',') === '0x3c8,0x3c9', JSON.stringify(s.patterns.portIo.hits));
}
{
  const { bytes, pe } = fakePE([0x3d, 0x3c, 0x00, 0x35, 0x83, 0x74, 0x02, 0x3d, 0x40, 0x00, 0x35, 0x83, 0x75, 0x02, 0x3d, 0x44, 0x00, 0x22, 0x00, 0x90, 0x2d, 0x05, 0x00, 0x8b, 0x83, 0x74, 0x01]);
  const io = M.scanIoctlCandidates(bytes, pe).map((x) => x.code);
  ok('ioctl: clustered vendor codes kept, 0x22 code without jcc dropped, opcode look-alike dropped', io.join(',') === '0x8335003c,0x83350040', io.join(','));
}
{
  const p = M.parseSddl('D:P(A;;GA;;;SY)(A;;GRGW;;;WD)(A;;GA;;;BA)');
  ok('sddl: three ACEs, Everyone broad, not restrictive', p.aces.length === 3 && p.broad.length === 1 && p.broad[0].sidName === 'Everyone' && !p.restrictive);
  ok('sddl: SY+BA restrictive', M.parseSddl('D:P(A;;GA;;;SY)(A;;GA;;;BA)').restrictive);
  const d = M.decodeIoctl(0x8335003c);
  ok('ioctl decode 0x8335003C', d.deviceType === '0x8335' && d.function === '0xf' && d.method === 'METHOD_BUFFERED' && d.access === 'FILE_ANY_ACCESS');
}
{
  const s = new TextEncoder();
  const u16 = (t) => { const b = new Uint8Array(t.length * 2); for (let i = 0; i < t.length; i++) b[i * 2] = t.charCodeAt(i); return b; };
  const buf = new Uint8Array([...u16('\\??\\'), 0, 0, ...u16('\\DosDevices\\Global\\Foo1'), 0, 0, ...s.encode('\\\\.\\Bar2'), 0]);
  const r = M.extractDriverStrings(buf);
  const t = r.names.map((n) => n.kind + ':' + n.text);
  ok('strings: bare prefix ignored, Global DOS name and Win32 device path found', !t.some((x) => x.endsWith(':\\??\\')) && t.includes('dos-device:\\DosDevices\\Global\\Foo1') && t.includes('win32-device-path:\\\\.\\Bar2'), t.join(' '));
}

// ---------------------------------------------------------------------------
// 5. Module contract
// ---------------------------------------------------------------------------
{
  eq('OPS: one op', M.OPS.length, 1);
  const o = M.OPS[0];
  ok('OPS: driver_triage shape', o.id === 'driver_triage' && o.name === 'Kernel Driver Triage' && o.category === 'binary_analysis' && typeof o.func === 'function' && Array.isArray(o.params) && o.params.length === 0);
  const src = readFileSync(new URL('../src/lib/binary/driverTriage.js', import.meta.url), 'utf8');
  ok('source has no em or en dashes', !/[–—]/.test(src));
}

// ---------------------------------------------------------------------------
// 6. Optional: user-mode samples and real drivers present on this machine
// ---------------------------------------------------------------------------
const SCRATCH = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad';
const USER = process.env.USER_SAMPLES || SCRATCH + '/bin';
const DRV = process.env.DRIVER_SAMPLES || SCRATCH + '/impl/driverTriage';
for (const f of ['sample.exe', 'glew32.dll', 'dotnet.dll', 'hello-linux', 'ls-macho']) {
  const p = USER + '/' + f;
  if (!existsSync(p)) { console.log('SKIP  ' + f + ' (not present)'); continue; }
  const a = await M.analyzeDriver(new Uint8Array(readFileSync(p)));
  ok('user-mode ' + f + ': isDriver false', a.isDriver === false, a.reason);
}
async function real(rel, fn) {
  const p = DRV + '/' + rel;
  if (!existsSync(p)) { console.log('SKIP  ' + rel + ' (not present)'); return; }
  await fn(await M.analyzeDriver(new Uint8Array(readFileSync(p))), new Uint8Array(readFileSync(p)));
}
await real('real/winpmem_x64.sys', async (a) => {
  ok('real winpmem_x64: physical memory group', ['MmMapIoSpace', 'MmGetPhysicalMemoryRanges', 'ZwMapViewOfSection'].every((n) => cap(a, 'physical_memory').includes(n)));
  eq('real winpmem_x64: restrictive SDDL', a.deviceAccess.state, 'sddl-restrictive');
  ok('real winpmem_x64: medium (secured) physical memory finding, no T1068', !!finding(a, /^Maps physical memory and exposes a device/) && findingsWith(a, 'T1068').length === 0);
  ok('real winpmem_x64: Microsoft hardware signature + vendor signer', a.signing.microsoftHardwareSigned && a.signing.signatures.some((s) => /Binalyze/.test(s.signer)));
  ok('real winpmem_x64: CR3 read and three CR8 accesses', a.instructions.patterns.movFromCr.hits.some((h) => h.register === 'CR3') && a.instructions.patterns.cr8.count === 3);
});
await real('real/mimidrv64.sys', async (a) => {
  ok('real mimidrv64: token replacement HIGH', (finding(a, /^Can copy or replace process tokens/) || {}).severity === 'high');
  ok('real mimidrv64: filter enumeration', !!finding(a, /^Enumerates other drivers filters/));
  ok('real mimidrv64: version info company', /gentilkiwi/.test(a.versionInfo.strings.CompanyName));
});
await real('real/mimidrv32.sys', async (a) => {
  ok('real mimidrv32: KeServiceDescriptorTable reference', cap(a, 'introspection').includes('KeServiceDescriptorTable') && !!finding(a, /^References the system service dispatch table/));
});
await real('real/WinDivert64.sys', async (a) => {
  ok('real WinDivert64: NDIS + WFP callout + KMDF models', ['ndis', 'wfp', 'kmdf'].every((id) => a.models.some((m) => m.id === id)) && a.models.some((m) => m.name === 'WFP callout driver'));
});
await real('real/ctrl2cap.amd.sys', async (a) => {
  ok('real ctrl2cap: device filter model', a.models.some((m) => m.id === 'filter'));
});
await real('embedded/Coreinfo_f44d0_x64.sys', async (a) => {
  const r = a.instructions.patterns.rdmsr;
  ok('real Coreinfo x64: 4 rdmsr, all with context (disassembler reference: 4)', r.count === 4 && r.contextual === 4);
});
await real('embedded/Coreinfo_ff828_x86.sys', async (a) => {
  const r = a.instructions.patterns.rdmsr;
  ok('real Coreinfo x86: 4 rdmsr after mov ecx,imm (disassembler reference: 4)', r.count === 4 && r.contextual === 4);
});
await real('embedded/Dbgview_77d78_x86.sys', async (a) => {
  ok('real Dbgview x86: CR0 write-protect clear sequence (confirmed by disassembly)', a.instructions.idioms.length === 1 && !!finding(a, /^Clears the CR0 write-protect bit/));
  eq('real Dbgview x86: three CR0 writes (disassembler reference: 3)', a.instructions.patterns.movToCr.count, 3);
});
await real('embedded/notmyfault_415b0_x64.sys', async (a) => {
  const p = a.instructions.patterns.portIo;
  ok('real notmyfault: VGA palette ports 0x3c8/0x3c9 found, all real per disassembly', p.count === 34 && !!finding(a, /^Port I\/O on fixed port numbers 0x3c8, 0x3c9/));
});
await real('embedded/procexp_42f7d0_x64.sys', async (a) => {
  ok('real PROCEXP152 x64: device name and restrictive SDDL', a.device.names.some((n) => n.text === '\\Device\\PROCEXP152') && a.deviceAccess.state === 'sddl-restrictive');
});
await real('embedded/Coreinfo_f44d0_x64.sys', async (a, bytes) => {
  // signature transplant: the Coreinfo certificate table appended to a synthetic driver
  const pe = parsePE(bytes);
  const dd = pe.dataDirs[4];
  const cert = bytes.slice(dd.va, dd.va + dd.size);
  const base = fx('phys_open.sys');
  const off = (base.length + 7) & ~7;
  const out = new Uint8Array(off + cert.length);
  out.set(base); out.set(cert, off);
  const p2 = parsePE(base);
  const dv = new DataView(out.buffer);
  const dirOff = p2.eLfanew + 24 + (p2.isPE32Plus ? 112 : 96) + 4 * 8;
  dv.setUint32(dirOff, off, true); dv.setUint32(dirOff + 4, cert.length, true);
  const a2 = await M.analyzeDriver(out);
  ok('transplanted Microsoft signature: signed, digest mismatch HIGH', a2.signing.signed && a2.signing.signatures[0].fileDigestMatches === false && (finding(a2, /^Signature does not match the file/) || {}).severity === 'high');
});

console.log(`\ndriverTriage.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
