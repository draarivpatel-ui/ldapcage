# Contributing

Contributions are welcome when they preserve the package's security-first and zero-dependency design.

## Ground rules

- Node.js 18 or newer must remain supported.
- Do not add runtime or development dependencies.
- Keep the ESM implementation in `src/` authoritative.
- Regenerate `cjs/index.cjs` with `node scripts/build-cjs.mjs`.
- Add deterministic tests for every security change.
- Do not weaken default presets to accommodate a convenience feature.
- Do not include real directory data, credentials, internal host names, or personal information in tests or documentation.

## Verification

Before submitting a change, run:

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/cli-smoke.mjs
npm pack --dry-run
node scripts/check-pack.mjs
```

All commands must pass without warnings. The generated CommonJS bundle must be current and the package tarball must not contain tests, scripts, CI configuration, or local machine paths.
