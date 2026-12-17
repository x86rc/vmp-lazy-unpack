# vmp-lazy-unpack<br>[![@x86rc](https://img.shields.io/badge/%40x86rc-000000?style=flat&logo=x&logoColor=white)](https://x.com/x86rc)

An emulation-based unpacker and import resolver for Windows (x64, x32) VMProtect 3.x binaries.

The project started as a script used to unpack VMProtect 3 in our devirtualization pipeline. It does this without the need to attach a debugger or dump live.

## How

The project uses [x86rc-emu](https://github.com/x86rc/x86rc-emu), our purpose built blazing fast x86 emulator, to emulate VMProtect's unpacker and import resolver.

- The project ships with a catalog of Windows dll exports pinned to a specific Windows build.
- The binary is mapped with a simulated Windows process.
- Emulation starts at the entry point, handling api and syscalls while tracking restored code and resolved imports.
- We stop emulation when execution enters restored code.
- The IAT is rebuilt from collected meta, recognized import stubs are patched, exception tables are fixed.
- The unpacked, emulated process is then dumped from memory to disk.

## Building

To build install the rust toolchain then run:

```powershell
.\build.ps1
```

Optionally put vmp-unpack on your path globally:

```powershell
cargo install --path .
```

## Building with GitHub Actions

`.github/workflows/build.yml` builds `vmp-unpack.exe` on `windows-latest` without any local toolchain:
`build-windows` uses the default MSVC toolchain (primary artifact `vmp-unpack-win-x64`),
and `build-windows-gnu` additionally builds with the GNU toolchain (`x86_64-pc-windows-gnu` + MSYS2 UCRT64 gcc,
artifact `vmp-unpack-win-x64-gnu`).

1. Push to `main` or run the `build-vmp-unpack` workflow manually (Actions -> Run workflow).
2. Download the `vmp-unpack-win-x64` artifact (zip containing `vmp-unpack.exe` and `catalog/`).
3. Extract it and run `vmp-unpack.exe` **from the extracted folder** (it looks for `catalog/` in the current directory first).
   By default the unpacked output is written to `.\output\` under the current directory; pass an explicit path if preferred, e.g.
   `vmp-unpack.exe "C:\path\file.exe" ".\out\file_unpacked.exe" --32bit`.
4. Pushing a `v*` tag also creates a GitHub Release with the MSVC zip.

## Usage

For normal unpacking + import fixups run:

```powershell
vmp-unpack "C:\path\file.exe"
```

For 32bit use:

```powershell
vmp-unpack "C:\path\file.exe" --32bit
```

To fix imports on an already unpacked bin:

```powershell
vmp-unpack "C:\path\file.bin" --imports_only
```

To choose output name/path:

```powershell
vmp-unpack "C:\path\input.exe" "C:\path\output.bin"
```

## Notes

- Only supports Windows x86 (64-bit, 32-bit). Tested against VMProtect 3.4, 3.9, 3.10, 3.11 and 3.12.
- This will not devirtualize code.
- This will not resolve external calls inside virtualized functions automatically. These recovered imports are included in IAT for later lifting.
- The original slower python version can be found on `python-legacy` branch.

---

<p align="center">
  Want to chat about deobfuscation or reverse engineering?<br><br>
  <a href="https://discord.gg/Dvcj2qQVsg">
    <img src="https://img.shields.io/badge/Find%20us%20here%20too-5865F2?style=for-the-badge&amp;logo=discord&amp;logoColor=white" alt="Find us here too">
  </a>
</p>
