# WorkPass live preview

Run `bun run dev:live` from the repository root and open [localhost:5175](http://localhost:5175).
Vite updates the UI on save. After Wrangler reloads the local Worker, open tabs refetch their active queries and route data.

This command uses `.dev.vars`, overrides the auth and fingerprint origins for port 5175, and stores local data in `.wrangler/live`.
For a fresh database, follow [local operator setup](../docs/api/backend-api-v1.md#local-operator-setup-no-ui) using `bun run dev:live` and `http://localhost:5175` for all steps.
OPAQUE registrations are tied to the origin. When copying a test database from another port, run the migration and re-enroll the test accounts in the copy.
Use separate browser profiles when signing in to multiple localhost instances because they share cookies across ports.

## React + TypeScript + Vite

This template provides a minimal setup to get React working in Vite with HMR and some Oxlint rules.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Oxc](https://oxc.rs)
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the Oxlint configuration

If you are developing a production application, we recommend enabling type-aware lint rules by installing `oxlint-tsgolint` and editing `.oxlintrc.json`:

```json
{
  "$schema": "./node_modules/oxlint/configuration_schema.json",
  "plugins": ["react", "typescript", "oxc"],
  "options": {
    "typeAware": true
  },
  "rules": {
    "react/rules-of-hooks": "error",
    "react/only-export-components": ["warn", { "allowConstantExport": true }]
  }
}
```

See the [Oxlint rules documentation](https://oxc.rs/docs/guide/usage/linter/rules) for the full list of rules and categories.
