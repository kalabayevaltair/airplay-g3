# PlayFair Attribution and Provenance

The files in this directory (`hand_garble.c`, `modified_md5.c`, `omg_hax.c`,
`omg_hax.h`, `playfair.c`, `playfair.h`, `sap_hash.c`) are vendored from
[FDH2/UxPlay](https://github.com/FDH2/UxPlay) (`lib/playfair/`), which itself
carries the implementation from:

- **PlayFair** (original FairPlay SAP v3 white-box decryption research / C port)
  by `espes` and contributors.
- **RPiPlay** (`lib/playfair/`) by Florian Draschbacher (`FD-`) and
  Juho Vähä-Herttua (GPL-3.0).
- **UxPlay** (`lib/playfair/`) by `FDH2` and contributors (GPL-3.0).

## License

This component is distributed under GPL-3.0-compatible terms as part of
`airplay-g3`. See the repository root `LICENSE` (GNU General Public License
Version 3) for full terms.

Any local modifications made strictly to eliminate C99 undefined behavior
(e.g., signed-to-unsigned shifts or fixed-width `uint32_t` types for 64-bit
portability on `x86_64` and `aarch64`) preserve the exact original algorithm
and tables.
