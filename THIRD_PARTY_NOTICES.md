# Third-party notices

This repository is distributed under GPL-3.0-only. See `LICENSE`.

No Nintendo firmware, console keys, game dumps, save files, packet captures,
or serialized player profiles are distributed in this repository.

The Tomodachi Life LDN profile and CLTP interoperability behavior were
researched with reference to [sbjessee/LDN-TL-LTD](https://github.com/sbjessee/LDN-TL-LTD),
a GPL-3.0 fork of [kinnay/LDN](https://github.com/kinnay/LDN). Tested revision:
`06c92bdae510b995f8256049388c2109c9dfb5a8`. No source files from either
repository are vendored here; compatibility changes are distributed as patch
files under `patches/`.

`patches/python-netlink-trio022.patch` targets `python-netlink` 0.0.15, which
is GPLv3. Its source is not vendored.

The experimental Rust host is a clean port guided by the pinned GPL-3.0
`LDN-TL-LTD` behavior and is distributed under this repository's GPL-3.0-only
license. Upstream source files are not vendored.
