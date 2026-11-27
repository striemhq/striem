# StrIEM UI

The StrIEM management interface: a [Next.js](https://nextjs.org) app that the
API server serves as a static export.

## Development

```bash
npm install
npm run dev
```

`npm run dev` expects the StrIEM API at `http://localhost:9009` (see
`package.json`).

## Build

```bash
npm run build
```

The build writes a static export that the API serves under `/ui` (see the
top-level [README](../README.md)).
