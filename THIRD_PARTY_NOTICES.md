# Third-party notices

tdb-linux-c's original source, documentation and packaging are licensed under
the MIT License in `LICENSE`. This does not replace the following third-party
licenses or copyright notices.

## elfutils libelf and libdw

tdb-linux-c dynamically links the system's libelf and libdw libraries. These
libraries are not bundled in the `.deb`; APT installs their runtime packages.
tdb-linux-c uses them under the GNU Lesser General Public License, version 3 or
later (LGPL-3.0-or-later). elfutils also offers a GPL-2.0-or-later alternative.

Copyright holders and component-specific notices for the verified elfutils
0.190 distribution are preserved in `licenses/elfutils-copyright.txt`.
The full LGPLv3 and GPLv3 texts are included in `licenses/LGPL-3.0.txt` and
`licenses/GPL-3.0.txt` respectively. The libraries remain covered by their own
licenses; they have not been relicensed under MIT.

The executable uses normal shared-library loading and does not prevent the
use of interface-compatible modified libraries. Modification and reverse
engineering for debugging modifications to these libraries are permitted.
Library source and upstream releases are available at
https://sourceware.org/elfutils/ftp/ . For distribution-specific patches and
source matching an installed runtime package, consult that distribution's
source package repository (`apt source elfutils` when source repositories
are enabled). If library binaries are redistributed separately, their own
source-provision obligations must also be satisfied.

## GNU Bison generated parser skeleton

When Bison and Flex are available, tdb-linux-c compiles generated command and
expression parsers. The verified Bison 3.8.2 skeleton is copyrighted by the
Free Software Foundation and licensed under GPL-3.0-or-later with the Bison
special exception (Bison-exception-2.2). The exception permits distribution
of this application under MIT. Its original notice and exception are
preserved in `licenses/Bison-exception.txt`; GPLv3 is also included.
Generated source notices must be retained. Bison itself is a build tool and
is not bundled in the binary package.

## Flex generated scanners

The verified Flex 2.6.4 distribution explicitly permits use of generated
scanners without imposing Flex's own copyright license on their output.
Its exact copyright and generated-scanner statement are preserved in
`licenses/flex-copyright.txt`. Flex itself is not bundled in the binary package.

When changing dependency or generator versions, review the corresponding
notices and update the copies here as needed.
