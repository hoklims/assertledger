# AssertLedger Zero-Postinstall npm Binary Wrapper

This directory contains the generator (`generate.mjs`) for publishing the pure-Rust `assertledger` binary to npm using the **zero-`postinstall` optional-dependency binary-wrapper pattern** (the same pattern used by esbuild, Biome, and Oxc):

- **100% `--ignore-scripts` safe**: no `install` or `postinstall` lifecycle scripts, no runtime downloads during `npm install`.
- **Zero TypeScript / JS runtime**: npm installs only the single platform-specific native Rust binary matching the user's `os` and `cpu`.
- **Tiny ~25-line shim**: `bin/assertledger.js` resolves the installed platform package and delegates directly to the native binary (`assertledger` and legacy alias `testforge`).

## Generated Packages

| Package | `os` | `cpu` | Release Target |
| --- | --- | --- | --- |
| `assertledger` | any | any | Meta-package (`optionalDependencies` + shim) |
| `@assertledger/cli-linux-x64` | `linux` | `x64` | `x86_64-unknown-linux-gnu` |
| `@assertledger/cli-linux-arm64` | `linux` | `arm64` | `aarch64-unknown-linux-gnu` |
| `@assertledger/cli-darwin-arm64` | `darwin` | `arm64` | `aarch64-apple-darwin` |
| `@assertledger/cli-win32-x64` | `win32` | `x64` | `x86_64-pc-windows-msvc` |

## Usage

Generate package manifests and shim for a release version:

```sh
node packaging/npm/generate.mjs --version 3.16.0 --out dist-npm
```

Optionally stage extracted release binaries automatically (expects `<artifacts-dir>/<target>/assertledger[.exe]`):

```sh
node packaging/npm/generate.mjs --version 3.16.0 --out dist-npm --artifacts-dir release-binaries
```

Publish the 4 platform packages first (with `--access public`), then publish the `assertledger` meta-package.
