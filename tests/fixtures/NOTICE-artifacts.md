# Third-party test data in tests/artifactsPack.test.mjs

`tests/artifactsPack.test.mjs` embeds small pieces of public parser test corpora (deflated and
base64-encoded in the `REAL` object) so the forensic-artifact ops are tested against real on-disk
layouts. They are test data only: none of them ships in the application. Each one stays under its
original licence, and this notice has to stay with the test file.

| Fixture (`REAL` key / name) | Source | Copyright | Licence | Changes |
|---|---|---|---|---|
| `evtx` - single 64 KiB chunks of `E_Windows_system32_winevt_logs_Microsoft-Windows-CAPI2_Operational.evtx`, `system.evtx`, `sample-with-irregular-bool-values.evtx`, `E_Windows_system32_winevt_logs_Microsoft-Windows-Shell-Core_Operational.evtx`, `Archive-ForwardedEvents-test.evtx`, `Microsoft-Windows-HelloForBusiness_Operational.evtx`, `Application_no_crc32.evtx` | omerbenamram/evtx, `samples/` (https://github.com/omerbenamram/evtx) | Copyright (c) 2019 Omer Ben-Amram | MIT or Apache-2.0 (dual), used under MIT | one 64 KiB chunk cut from each file; the file's own 4096-byte header is prepended and patched: chunk count set to 1 and the header CRC32 recomputed (except for the log flagged as written without checksums) |
| `jl` - `Win7_1b4dd67f29cb1962.automaticDestinations-ms`, `Win10_f01b4d95cf55d32a.automaticDestinations-ms` | EricZimmerman/JumpList, `TestFiles/` (https://github.com/EricZimmerman/JumpList) | Copyright (c) Eric R. Zimmerman 2027 (the line as the upstream LICENSE writes it) | MIT | unmodified |
| `pf` - `Win10_CALC.EXE-3FBEF7FD.pf`, `Win10_DCODEDCODEDCODEDCODEDCODEDCOD-E65B9FE8.pf`, `XPPro_CMD.EXE-087B4001.pf` | EricZimmerman/Prefetch, `TestFiles/` (https://github.com/EricZimmerman/Prefetch) | Copyright (c) 2016 Eric (the copyright line as the upstream LICENSE writes it) | MIT | unmodified |
| `utmp` - `utmp_aarch64`, `utmp_s390` | log2timeline/plaso, `test_data/` (https://github.com/log2timeline/plaso) | The Plaso Project Authors (upstream lists them in its AUTHORS file; its LICENSE carries no copyright line) | Apache-2.0 | unmodified |
| `md` - `linux-mini.dmp` | rust-minidump/rust-minidump, `testdata/` (https://github.com/rust-minidump/rust-minidump) | Copyright (c) 2015-2023 rust-minidump contributors | MIT | unmodified |
| `md` - `test.dmp` | rust-minidump/rust-minidump `testdata/test.dmp`, originally Breakpad `src/processor/testdata/minidump2.dmp` (https://chromium.googlesource.com/breakpad/breakpad) | Copyright 2006 Google LLC | BSD-3-Clause (text below) | unmodified |
| `mft` - `entry_45647_hard_links` | omerbenamram/mft `testdata/win11/`, cut from the "Bart" Windows 11 Pro disk image: Nuno Mourinho, Mario Candeias and Rogerio Bravo (Instituto Politecnico de Beja), *Bart*, Zenodo record 10070982, https://doi.org/10.5281/zenodo.10070982 | (c) Nuno Mourinho, Mario Candeias and Rogerio Bravo | CC-BY-4.0, https://creativecommons.org/licenses/by/4.0/ | unmodified 1024-byte record |
| `mft` - `entry_single_file` | omerbenamram/mft, `samples/` (https://github.com/omerbenamram/mft) | Copyright (c) 2019 Omer Ben-Amram | Apache-2.0 (the repository is dual MIT or Apache-2.0) | unmodified 1024-byte record |

The expected values next to the fixtures were produced by reference parsers and by the XML Windows
itself rendered (omerbenamram/evtx `samples/windows/*.jsonl`); they are facts about the files, embedded
as data.

## MIT licence (evtx samples, JumpList and Prefetch test files, rust-minidump test data)

Copyright (c) 2019 Omer Ben-Amram
Copyright (c) Eric R. Zimmerman 2027
Copyright (c) 2016 Eric
Copyright (c) 2015-2023 rust-minidump contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Apache License 2.0 (plaso test data, mft sample)

Plaso: The Plaso Project Authors. mft sample: Copyright (c) 2019 Omer Ben-Amram.
The licence text follows in full (section 4(a) asks for a copy of it to go with the files).

```
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS
```

## BSD-3-Clause (test.dmp, Breakpad minidump2.dmp)

Copyright 2006 Google LLC

Redistribution and use in source and binary forms, with or without modification, are permitted
provided that the following conditions are met:

    * Redistributions of source code must retain the above copyright notice, this list of
      conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright notice, this list of
      conditions and the following disclaimer in the documentation and/or other materials provided
      with the distribution.
    * Neither the name of Google LLC nor the names of its contributors may be used to endorse or
      promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## CC-BY-4.0 (entry_45647_hard_links)

The "Bart" image by Nuno Mourinho, Mario Candeias and Rogerio Bravo is licensed under the Creative
Commons Attribution 4.0 International licence, https://creativecommons.org/licenses/by/4.0/, which
provides it as-is, without warranties (section 5 of the licence). The record is copied out unmodified.
